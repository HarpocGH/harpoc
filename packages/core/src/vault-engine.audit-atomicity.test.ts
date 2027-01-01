import { createServer } from "node:http";
import type { Server } from "node:http";
import { mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  agentSocketCaller,
  AuditEventType,
  ErrorCode,
  PrincipalType,
  SecretStatus,
} from "@harpoc/shared";
import type { CallerContext, OAuthProviderConfig } from "@harpoc/shared";
import { VaultEngine } from "./vault-engine.js";
import {
  nonReadAuditCount,
  registerAgents,
  registryOf,
  storeOf,
} from "./__fixtures__/engine-seams.js";
import { expectUnwritten, UNWRITTEN_TEXT } from "./__fixtures__/unwritten-row.js";
import { STDIO_CONFIG } from "./injection/__fixtures__/mcp-downstream.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { expectAbsent, expectVaultError, isAlive } from "@harpoc/test-utils";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

// Fail-closed audit: every durable-state mutation commits in the same
// SQLite transaction as its audit row. These tests force the audit INSERT to
// fail and assert the paired state write rolled back — and that the vault
// stays healthy for a retry once the audit log is writable again.

const MARKER = "zq-foreign-text-marker";

let tempDir: string;
let engine: VaultEngine;

// Loopback token endpoint for the OAuth refresh fault-injection test.
let tokenServer: Server;
let tokenServerUrl: string;

beforeAll(async () => {
  tokenServer = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        access_token: "refreshed-access-token",
        refresh_token: "refreshed-refresh-token",
        expires_in: 3600,
      }),
    );
  });
  await new Promise<void>((resolve) => {
    tokenServer.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = tokenServer.address() as { port: number };
  tokenServerUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(() => {
  tokenServer.close();
});

function providerConfig(overrides?: Partial<OAuthProviderConfig>): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: "https://github.com/login/oauth/access_token",
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "client-id",
    client_secret: "client-secret",
    ...overrides,
  };
}

function liveStore(): SqliteStore {
  return storeOf(engine);
}

function failNextAuditInsert(): void {
  vi.spyOn(liveStore(), "insertAuditEvent").mockImplementationOnce(() => {
    throw new Error("audit unavailable");
  });
}

function auditCount(eventType: AuditEventType, success?: boolean): number {
  return engine.queryAudit({ eventType, success }).length;
}

function rawStatus(secretId: string): string | undefined {
  return liveStore().getSecret(secretId)?.status;
}

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-atom-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  registerAgents(engine, "agent-1", "user-1");
});

afterEach(async () => {
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("fail-closed audit: secret CRUD", () => {
  it("createSecret rolls back the insert when the audit write fails", async () => {
    failNextAuditInsert();

    await expectUnwritten(() => engine.createSecret({ name: "atomic-key", type: "api_key" }));

    expect(engine.listSecrets()).toHaveLength(0);
    expect(auditCount(AuditEventType.SECRET_CREATE)).toBe(0);

    // The name is reusable — nothing was written.
    const result = await engine.createSecret({ name: "atomic-key", type: "api_key" });
    expect(result.status).toBe("pending");
    expect(auditCount(AuditEventType.SECRET_CREATE)).toBe(1);
  });

  it("setSecretValue rolls back the ACTIVE transition when the audit write fails", async () => {
    await engine.createSecret({ name: "pending-key", type: "api_key" });
    failNextAuditInsert();

    const err = await expectVaultError(
      () => engine.setSecretValue("secret://pending-key", new Uint8Array(Buffer.from("v1"))),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe(UNWRITTEN_TEXT);

    expect((await engine.getSecretInfo("secret://pending-key")).status).toBe(SecretStatus.PENDING);
    // Successful rows only: the rolled-back attempt writes its own denial row.
    expect(auditCount(AuditEventType.SECRET_CREATE, true)).toBe(1); // the create only

    await engine.setSecretValue("secret://pending-key", new Uint8Array(Buffer.from("v1")));
    expect((await engine.getSecretInfo("secret://pending-key")).status).toBe(SecretStatus.ACTIVE);
    expect(auditCount(AuditEventType.SECRET_CREATE, true)).toBe(2);
  });

  it("rotateSecret rolls back value and version when the audit write fails", async () => {
    await engine.createSecret({
      name: "rotate-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("old-value")),
    });
    failNextAuditInsert();

    const err = await expectVaultError(
      () => engine.rotateSecret("secret://rotate-key", new Uint8Array(Buffer.from("new-value"))),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe(UNWRITTEN_TEXT);

    expect((await engine.getSecretInfo("secret://rotate-key")).version).toBe(1);
    expect(Buffer.from(await engine.getSecretValue("secret://rotate-key")).toString()).toBe(
      "old-value",
    );
    // Successful rows only: the rolled-back attempt writes its own denial row.
    expect(auditCount(AuditEventType.SECRET_ROTATE, true)).toBe(0);
    expect(auditCount(AuditEventType.SECRET_ROTATE, false)).toBe(1);

    await engine.rotateSecret("secret://rotate-key", new Uint8Array(Buffer.from("new-value")));
    expect((await engine.getSecretInfo("secret://rotate-key")).version).toBe(2);
    expect(auditCount(AuditEventType.SECRET_ROTATE, true)).toBe(1);
  });

  it("revokeSecret rolls back the status change when the audit write fails", async () => {
    await engine.createSecret({
      name: "revoke-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    failNextAuditInsert();

    const err = await expectVaultError(
      () => engine.revokeSecret("secret://revoke-key"),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe(UNWRITTEN_TEXT);

    expect((await engine.getSecretInfo("secret://revoke-key")).status).toBe(SecretStatus.ACTIVE);
    // Successful rows only: the rolled-back attempt writes its own denial row.
    expect(auditCount(AuditEventType.SECRET_REVOKE, true)).toBe(0);

    await engine.revokeSecret("secret://revoke-key");
    expect(auditCount(AuditEventType.SECRET_REVOKE, true)).toBe(1);
  });
});

describe("fail-closed audit: lazy expiry", () => {
  it("assertUsable rolls back the EXPIRED transition when the audit write fails", async () => {
    await engine.createSecret({
      name: "expiring-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
      expiresAt: Date.now() - 1000,
    });
    const secretId = await engine.resolveSecretId("secret://expiring-key");
    failNextAuditInsert();

    const err = await expectVaultError(
      () => engine.getSecretValue("secret://expiring-key"),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe(UNWRITTEN_TEXT);

    expect(rawStatus(secretId)).toBe(SecretStatus.ACTIVE);
    expect(auditCount(AuditEventType.SECRET_EXPIRE)).toBe(0);

    // Audit writable again: the transition commits exactly once, access denied.
    await expect(engine.getSecretValue("secret://expiring-key")).rejects.toMatchObject({
      code: ErrorCode.SECRET_EXPIRED,
    });
    expect(rawStatus(secretId)).toBe(SecretStatus.EXPIRED);
    expect(auditCount(AuditEventType.SECRET_EXPIRE)).toBe(1);
  });

  it("OAuth access-token path rolls back the EXPIRED transition when the audit write fails", async () => {
    const { secretId } = await engine.createOAuthSecret("oauth-expiring", providerConfig());
    liveStore().updateSecret(secretId, { expires_at: Date.now() - 1000 });
    failNextAuditInsert();

    await expectUnwritten(() => engine["getOAuthAccessToken"](secretId));

    expect(rawStatus(secretId)).toBe(SecretStatus.PENDING);
    expect(auditCount(AuditEventType.SECRET_EXPIRE)).toBe(0);

    await expect(engine["getOAuthAccessToken"](secretId)).rejects.toMatchObject({
      code: ErrorCode.SECRET_EXPIRED,
    });
    expect(rawStatus(secretId)).toBe(SecretStatus.EXPIRED);
    expect(auditCount(AuditEventType.SECRET_EXPIRE)).toBe(1);
  });
});

describe("chain integrity across transactional audit writes", () => {
  it("keeps the HMAC chain linear and anchorable through a mixed lifecycle", async () => {
    await engine.createSecret({
      name: "life-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v1")),
    });
    await engine.setInjectionPolicy(
      "secret://life-key",
      { command_allowlist: [process.execPath] },
      { acknowledge_interpreters: true },
    );
    await engine.rotateSecret("secret://life-key", new Uint8Array(Buffer.from("v2")));
    // A denied read (single-insert path) interleaved with transactional rows.
    await expectVaultError(
      () => engine.getSecretValue("secret://missing"),
      ErrorCode.SECRET_NOT_FOUND,
    );
    await engine.revokeSecret("secret://life-key");
    await engine.changePassword("password", "newpassword1");

    const report = engine.verifyAuditChain();
    expect(report.valid).toBe(true);

    // Anchor round-trip: the tail moved past the multi-row transactions.
    const anchor = engine.getAuditChainTail();
    expect(anchor).not.toBeNull();
    const anchored = engine.verifyAuditChain({ anchor: anchor as NonNullable<typeof anchor> });
    expect(anchored.valid).toBe(true);

    // Every event's detail still decrypts (row-bound AAD unaffected).
    const unreadable = engine.queryAudit().filter((e) => e.detail_unreadable);
    expect(unreadable).toHaveLength(0);
  });
});

describe("fail-closed audit: policy and config writes", () => {
  it("setInjectionPolicy rolls back the policy (and acknowledged-interpreter row) when the audit write fails", async () => {
    await engine.createSecret({ name: "policy-key", type: "api_key" });
    failNextAuditInsert();

    await expectUnwritten(() =>
      engine.setInjectionPolicy(
        "secret://policy-key",
        { command_allowlist: [process.execPath] },
        { acknowledge_interpreters: true },
      ),
    );

    expect((await engine.getInjectionPolicy("secret://policy-key")).command_allowlist).toEqual([]);
    expect(auditCount(AuditEventType.POLICY_GRANT)).toBe(0);
    expect(auditCount(AuditEventType.POLICY_INTERPRETER_ACKNOWLEDGED)).toBe(0);

    // Grant + acknowledgement commit together and the chain stays linear.
    await engine.setInjectionPolicy(
      "secret://policy-key",
      { command_allowlist: [process.execPath] },
      { acknowledge_interpreters: true },
    );
    expect(auditCount(AuditEventType.POLICY_GRANT)).toBe(1);
    expect(auditCount(AuditEventType.POLICY_INTERPRETER_ACKNOWLEDGED)).toBe(1);
    expect(engine.verifyAuditChain().valid).toBe(true);
  });

  it("setMcpServerConfig rolls back the config when the audit write fails", async () => {
    await engine.createSecret({ name: "mcp-key", type: "api_key" });
    failNextAuditInsert();

    await expectUnwritten(() =>
      engine.setMcpServerConfig("secret://mcp-key", {
        server_name: "test-mcp",
        transport: "http",
        protocol: "2025-11-25",
        url: "https://mcp.example.com/mcp",
      }),
    );

    expect(await engine.getMcpServerConfig("secret://mcp-key")).toBeUndefined();
    expect(auditCount(AuditEventType.POLICY_GRANT)).toBe(0);
  });

  it("deleteMcpServerConfig rolls back the delete when the audit write fails", async () => {
    await engine.createSecret({ name: "mcp-del", type: "api_key" });
    await engine.setMcpServerConfig("secret://mcp-del", {
      server_name: "test-mcp",
      transport: "http",
      protocol: "2025-11-25",
      url: "https://mcp.example.com/mcp",
    });
    failNextAuditInsert();

    await expectUnwritten(() => engine.deleteMcpServerConfig("secret://mcp-del"));

    expect(await engine.getMcpServerConfig("secret://mcp-del")).toBeDefined();
    expect(auditCount(AuditEventType.POLICY_REVOKE)).toBe(0);

    expect(await engine.deleteMcpServerConfig("secret://mcp-del")).toBe(true);
    expect(auditCount(AuditEventType.POLICY_REVOKE)).toBe(1);
  });

  it("deleteMcpServerConfig: a delete whose audit write fails leaves the live child running and writes no mcp.terminate", async () => {
    await engine.createSecret({
      name: "mcp-live",
      type: "api_key",
      value: new Uint8Array(Buffer.from("mcp-live-value")),
    });
    await engine.setInjectionPolicy(
      "secret://mcp-live",
      { command_allowlist: [process.execPath] },
      { acknowledge_interpreters: true },
    );
    await engine.setMcpServerConfig("secret://mcp-live", STDIO_CONFIG);
    await engine.useSecret("secret://mcp-live", { type: "mcp", server: "test-mcp", tool: "echo" });
    const secretId = await engine.resolveSecretId("secret://mcp-live");
    const pid = registryOf(engine).get(secretId)?.stdioTransport?.pid;
    if (pid === undefined) throw new Error("expected a live stdio downstream child");
    failNextAuditInsert();

    await expectUnwritten(() => engine.deleteMcpServerConfig("secret://mcp-live"));

    expect(registryOf(engine).get(secretId)).toBeDefined();
    expect(isAlive(pid)).toBe(true);
    expect(auditCount(AuditEventType.MCP_TERMINATE)).toBe(0);
    expect(auditCount(AuditEventType.POLICY_REVOKE)).toBe(0);
    expect(await engine.getMcpServerConfig("secret://mcp-live")).toBeDefined();
  });

  it("setConnectionConfig rolls back the config when the audit write fails", async () => {
    await engine.createSecret({ name: "conn-key", type: "api_key" });
    failNextAuditInsert();

    await expectUnwritten(() =>
      engine.setConnectionConfig("secret://conn-key", { database: { tls_mode: "require" } }),
    );

    expect(await engine.getConnectionConfig("secret://conn-key")).toBeUndefined();
    expect(auditCount(AuditEventType.POLICY_GRANT)).toBe(0);
  });

  it("deleteConnectionConfig rolls back the delete when the audit write fails", async () => {
    await engine.createSecret({ name: "conn-del", type: "api_key" });
    await engine.setConnectionConfig("secret://conn-del", { database: { tls_mode: "require" } });
    failNextAuditInsert();

    await expectUnwritten(() => engine.deleteConnectionConfig("secret://conn-del"));

    expect(await engine.getConnectionConfig("secret://conn-del")).toBeDefined();
    expect(auditCount(AuditEventType.POLICY_REVOKE)).toBe(0);
  });

  it("grantPolicy rolls back the access policy when the audit write fails", async () => {
    await engine.createSecret({ name: "acl-key", type: "api_key" });
    const secretId = await engine.resolveSecretId("secret://acl-key");
    failNextAuditInsert();

    await expectUnwritten(() =>
      engine.grantPolicy(
        { secretId, principalType: "agent", principalId: "agent-1", permissions: ["read"] },
        "admin",
      ),
    );

    expect(engine.listPolicies(secretId)).toHaveLength(0);
    expect(auditCount(AuditEventType.POLICY_GRANT)).toBe(0);
  });

  it("revokePolicy rolls back the revocation when the audit write fails", async () => {
    await engine.createSecret({ name: "acl-rev", type: "api_key" });
    const secretId = await engine.resolveSecretId("secret://acl-rev");
    const policy = engine.grantPolicy(
      { secretId, principalType: "agent", principalId: "agent-1", permissions: ["read"] },
      "admin",
    );
    failNextAuditInsert();

    await expectUnwritten(() => engine.revokePolicy(policy.id));

    expect(engine.listPolicies(secretId)).toHaveLength(1);
    expect(auditCount(AuditEventType.POLICY_REVOKE)).toBe(0);
  });
});

describe("fail-closed audit: tokens, OAuth flow, password change", () => {
  it("createToken rolls back the issued-token row when the audit write fails", async () => {
    failNextAuditInsert();

    await expectUnwritten(() => engine.createToken("user-1", ["read"]));

    expect(engine.listIssuedTokens({ status: "all" })).toHaveLength(0);
    expect(auditCount(AuditEventType.TOKEN_CREATE)).toBe(0);

    engine.createToken("user-1", ["read"]);
    expect(engine.listIssuedTokens()).toHaveLength(1);
    expect(auditCount(AuditEventType.TOKEN_CREATE)).toBe(1);
  });

  it("revokeToken rolls back the revocation when the audit write fails", async () => {
    const token = engine.createToken("user-1", ["read"]);
    const jti = engine.verifyToken(token).jti;
    failNextAuditInsert();

    await expectUnwritten(() => engine.revokeToken(jti));

    expect(() => engine.verifyToken(token)).not.toThrow();
    expect(auditCount(AuditEventType.TOKEN_REVOKE)).toBe(0);

    engine.revokeToken(jti);
    await expectVaultError(() => engine.verifyToken(token), ErrorCode.TOKEN_REVOKED);
    expect(auditCount(AuditEventType.TOKEN_REVOKE)).toBe(1);
  });

  it("createOAuthSecret rolls the base row back with the OAuth row and the audit row", async () => {
    vi.spyOn(liveStore(), "insertOAuthToken").mockImplementationOnce(() => {
      throw new Error("oauth row unavailable");
    });

    const err = await expectVaultError(
      () => engine.createOAuthSecret("oauth-atomic", providerConfig()),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe("the OAuth setup failed unexpectedly");

    // Base row, OAuth row and the success audit row roll back together — no
    // PENDING secret is left without its OAuth row. What survives is the denial
    // row the outer catch writes after the rollback: a raw failure reads
    // INTERNAL_ERROR.
    expect(auditCount(AuditEventType.OAUTH_AUTHORIZE, true)).toBe(0);
    const denied = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(denied).toHaveLength(1);
    expect(denied[0]?.success).toBe(false);
    expect(denied[0]?.detail?.error).toBe(ErrorCode.INTERNAL_ERROR);
    expect(denied[0]?.secret_id).toBeNull();
    await expect(engine.resolveSecretId("secret://oauth-atomic")).rejects.toMatchObject({
      code: ErrorCode.SECRET_NOT_FOUND,
    });

    // A retry is a fresh create, not a resume.
    const second = await engine.createOAuthSecret("oauth-atomic", providerConfig());
    expect(liveStore().getOAuthToken(second.secretId)).toBeDefined();
    const [row] = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE, success: true });
    expect(row?.detail?.resumed).toBeUndefined();
  });

  it("a failed re-insert on the resume path keeps the previous OAuth row", async () => {
    const first = await engine.createOAuthSecret("oauth-resume", providerConfig());
    vi.spyOn(liveStore(), "insertOAuthToken").mockImplementationOnce(() => {
      throw new Error("oauth row unavailable");
    });

    const err = await expectVaultError(
      () => engine.createOAuthSecret("oauth-resume", providerConfig()),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe("the OAuth setup failed unexpectedly");

    // The delete + re-insert + audit row roll back together, so the
    // previous provider row and the original create's audit row both stand.
    expect(liveStore().getOAuthToken(first.secretId)).toBeDefined();
    expect(auditCount(AuditEventType.OAUTH_AUTHORIZE, true)).toBe(1);

    // The resumed secret outlives the rollback, so its denial row names it.
    const denied = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE, success: false });
    expect(denied).toHaveLength(1);
    expect(denied[0]?.secret_id).toBe(first.secretId);
  });

  it("createOAuthSecret rolls the base row back when the audit write fails", async () => {
    failNextAuditInsert();

    await expectUnwritten(() => engine.createOAuthSecret("oauth-audit", providerConfig()));

    // Same rollback shape as the OAuth-row failure: nothing durable survives.
    // Successful rows only: the rolled-back attempt writes its own denial row.
    expect(auditCount(AuditEventType.OAUTH_AUTHORIZE, true)).toBe(0);
    await expect(engine.resolveSecretId("secret://oauth-audit")).rejects.toMatchObject({
      code: ErrorCode.SECRET_NOT_FOUND,
    });

    // Re-running connect creates the secret from scratch.
    const second = await engine.createOAuthSecret("oauth-audit", providerConfig());
    expect(liveStore().getOAuthToken(second.secretId)).toBeDefined();
    expect(auditCount(AuditEventType.OAUTH_AUTHORIZE, true)).toBe(1);
  });

  it("completeOAuthFlow rolls back tokens and ACTIVE transition when the audit write fails", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("oauth-flow", providerConfig());
    failNextAuditInsert();

    await expectUnwritten(() =>
      engine.completeOAuthFlow(
        secretId,
        "access-token",
        "refresh-token",
        Date.now() + 3600_000,
        flowMark,
      ),
    );

    expect(rawStatus(secretId)).toBe(SecretStatus.PENDING);
    expect(liveStore().getOAuthToken(secretId)?.access_token_encrypted).toBeNull();
    expect(auditCount(AuditEventType.OAUTH_CALLBACK, true)).toBe(0);
    expect(auditCount(AuditEventType.OAUTH_CALLBACK, false)).toBe(1);

    await engine.completeOAuthFlow(secretId, "access-token", "refresh-token", undefined, flowMark);
    expect(rawStatus(secretId)).toBe(SecretStatus.ACTIVE);
    expect(auditCount(AuditEventType.OAUTH_CALLBACK, true)).toBe(1);
  });

  it("refreshOAuthToken rolls back the rotated tokens when the audit write fails", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "oauth-refresh",
      providerConfig({ token_endpoint: tokenServerUrl }),
    );
    await engine.completeOAuthFlow(secretId, "old-access", "old-refresh", undefined, flowMark);
    const before = liveStore().getOAuthToken(secretId);
    failNextAuditInsert();

    await expectUnwritten(() => engine.refreshOAuthToken(secretId));

    const after = liveStore().getOAuthToken(secretId);
    expect(Buffer.from(after?.access_token_encrypted ?? new Uint8Array())).toEqual(
      Buffer.from(before?.access_token_encrypted ?? new Uint8Array()),
    );
    // Successful rows only: the rolled-back attempt writes its own denial row.
    expect(auditCount(AuditEventType.OAUTH_REFRESH, true)).toBe(0);

    await engine.refreshOAuthToken(secretId);
    const rotated = liveStore().getOAuthToken(secretId);
    expect(Buffer.from(rotated?.access_token_encrypted ?? new Uint8Array())).not.toEqual(
      Buffer.from(before?.access_token_encrypted ?? new Uint8Array()),
    );
    expect(auditCount(AuditEventType.OAUTH_REFRESH, true)).toBe(1);
  });

  it("changePassword rolls back all key metas when the audit write fails (torn-KEK pin)", async () => {
    await engine.createSecret({
      name: "kept-secret",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    failNextAuditInsert();

    await expectUnwritten(() => engine.changePassword("password", "newpassword1"));

    expect(auditCount(AuditEventType.VAULT_PASSWORD_CHANGE)).toBe(0);

    // Salt and wrapped KEK rolled back as one generation: the old password
    // still unlocks a fresh engine against the same database.
    const engine2 = new VaultEngine({
      dbPath: join(tempDir, "test.vault.db"),
      sessionPath: join(tempDir, "session2.json"),
    });
    try {
      await engine2.unlock("password");
      expect(Buffer.from(await engine2.getSecretValue("secret://kept-secret")).toString()).toBe(
        "v",
      );
    } finally {
      await engine2.destroy();
    }

    // Audit writable again: the change commits, old password stops working.
    await engine.changePassword("password", "newpassword1");
    expect(auditCount(AuditEventType.VAULT_PASSWORD_CHANGE)).toBe(1);
    const engine3 = new VaultEngine({
      dbPath: join(tempDir, "test.vault.db"),
      sessionPath: join(tempDir, "session3.json"),
    });
    try {
      await engine3.unlock("newpassword1");
      expect(Buffer.from(await engine3.getSecretValue("secret://kept-secret")).toString()).toBe(
        "v",
      );
    } finally {
      await engine3.destroy();
    }
  });
});

describe("fail-closed audit: every row a method writes outside the use path", () => {
  const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
  const cert = (name: string): string => readFileSync(join(CERTS, name), "utf8");
  const CSR = cert("rsa-request.pem");
  const HANDLE = "secret://row-key";
  const value = (text: string): Uint8Array => new Uint8Array(Buffer.from(text));
  const MCP_HTTP = {
    server_name: "test-mcp",
    transport: "http",
    protocol: "2025-11-25",
    url: "https://mcp.example.com/mcp",
  } as const;
  const DATABASE = { database: { tls_mode: "require" } } as const;
  const PROXY_CA = {
    certPem: cert("proxy-ca-intermediate.pem"),
    keyPem: cert("proxy-ca-intermediate-key.pem"),
    rootPem: cert("proxy-ca-root.pem"),
    hosts: ["api.github.com"],
  };

  const PQ_PROXY_CA = {
    certPem: cert("proxy-ca-pq-intermediate.pem"),
    keyPem: cert("proxy-ca-pq-intermediate-key.pem"),
    rootPem: cert("proxy-ca-pq-root.pem"),
    hosts: ["api.github.com"],
  };
  const CLASSICAL_PROXY_CA = {
    certPem: cert("proxy-ca-classical-intermediate.pem"),
    keyPem: cert("proxy-ca-classical-intermediate-key.pem"),
    rootPem: cert("proxy-ca-classical-root.pem"),
    hosts: ["api.github.com"],
    classical: true,
  };

  let fresh: VaultEngine | undefined;

  afterEach(async () => {
    await fresh?.destroy();
    fresh = undefined;
  });

  type Call = () => unknown;

  async function keySecret(withValue = true): Promise<string> {
    await engine.createSecret({
      name: "row-key",
      type: "api_key",
      ...(withValue ? { value: value("v1") } : {}),
    });
    return engine.resolveSecretId(HANDLE);
  }

  function oauthStart(): ReturnType<VaultEngine["createOAuthSecret"]> {
    return engine.createOAuthSecret("row-oauth", providerConfig());
  }

  async function oauthSecret(): Promise<string> {
    return (await oauthStart()).secretId;
  }

  async function certificate(): Promise<string> {
    return (
      await engine.importCertificate("row-cert", cert("rsa-key.pem"), {
        certificatePem: cert("rsa-cert.pem"),
      })
    ).secretId;
  }

  function tableRows(tables: readonly string[]): unknown[] {
    return tables.map((table) => liveStore().db.prepare(`SELECT * FROM ${table}`).all());
  }

  const backups = (): string => join(tempDir, "backups");

  const METHODS: {
    method: string;
    tables?: readonly string[];
    target?: () => string;
    arrange: () => Call | Promise<Call>;
  }[] = [
    {
      method: "initVault",
      arrange: () => {
        const other = new VaultEngine({
          dbPath: join(tempDir, "fresh.vault.db"),
          sessionPath: join(tempDir, "fresh-session.json"),
        });
        fresh = other;
        return () => other.initVault("password");
      },
    },
    {
      method: "unlock",
      arrange: async () => {
        await engine.lock();
        return () => engine.unlock("password");
      },
    },
    {
      method: "unlockWithKey",
      arrange: async () => {
        const key = await engine.enrollUnlockKey();
        await engine.lock();
        return () => engine.unlockWithKey(key);
      },
    },
    { method: "lock", arrange: () => () => engine.lock() },
    {
      method: "createSecret",
      tables: ["secrets"],
      arrange: () => () => engine.createSecret({ name: "row-key", type: "api_key" }),
    },
    {
      method: "getSecretInfo",
      arrange: async () => {
        await keySecret();
        return () => engine.getSecretInfo(HANDLE);
      },
    },
    {
      method: "getSecretValue",
      arrange: async () => {
        await keySecret();
        return () => engine.getSecretValue(HANDLE);
      },
    },
    {
      method: "resolveSecretId",
      arrange: () => () => engine.resolveSecretId("secret://absent"),
    },
    { method: "listSecrets", arrange: () => () => engine.listSecrets() },
    {
      method: "setSecretValue",
      tables: ["secrets"],
      arrange: async () => {
        await keySecret(false);
        return () => engine.setSecretValue(HANDLE, value("v1"));
      },
    },
    {
      method: "rotateSecret",
      tables: ["secrets"],
      arrange: async () => {
        await keySecret();
        return () => engine.rotateSecret(HANDLE, value("v2"));
      },
    },
    { method: "secretNameTaken", arrange: () => () => engine.secretNameTaken("row-key") },
    {
      method: "refuseTakenSecretName",
      arrange: () => () => engine.refuseTakenSecretName("row-key"),
    },
    {
      method: "revokeSecret",
      tables: ["secrets"],
      arrange: async () => {
        await keySecret();
        return () => engine.revokeSecret(HANDLE);
      },
    },
    {
      method: "listAgentSocketIdentities",
      arrange: () => () => engine.listAgentSocketIdentities(agentSocketCaller("agent-1"), null),
    },
    {
      method: "setInjectionPolicy",
      tables: ["injection_policies"],
      arrange: async () => {
        await keySecret();
        return () => engine.setInjectionPolicy(HANDLE, { host_allowlist: ["db.example.com"] });
      },
    },
    {
      method: "getInjectionPolicy",
      arrange: async () => {
        await keySecret();
        return () => engine.getInjectionPolicy(HANDLE);
      },
    },
    {
      method: "setMcpServerConfig",
      tables: ["mcp_servers"],
      arrange: async () => {
        await keySecret();
        return () => engine.setMcpServerConfig(HANDLE, MCP_HTTP);
      },
    },
    {
      method: "getMcpServerConfig",
      arrange: async () => {
        await keySecret();
        await engine.setMcpServerConfig(HANDLE, MCP_HTTP);
        return () => engine.getMcpServerConfig(HANDLE);
      },
    },
    {
      method: "deleteMcpServerConfig",
      tables: ["mcp_servers"],
      arrange: async () => {
        await keySecret();
        await engine.setMcpServerConfig(HANDLE, MCP_HTTP);
        return () => engine.deleteMcpServerConfig(HANDLE);
      },
    },
    {
      method: "setConnectionConfig",
      tables: ["connection_configs"],
      arrange: async () => {
        await keySecret();
        return () => engine.setConnectionConfig(HANDLE, DATABASE);
      },
    },
    {
      method: "getConnectionConfig",
      arrange: async () => {
        await keySecret();
        await engine.setConnectionConfig(HANDLE, DATABASE);
        return () => engine.getConnectionConfig(HANDLE);
      },
    },
    {
      method: "deleteConnectionConfig",
      tables: ["connection_configs"],
      arrange: async () => {
        await keySecret();
        await engine.setConnectionConfig(HANDLE, DATABASE);
        return () => engine.deleteConnectionConfig(HANDLE);
      },
    },
    {
      method: "createOAuthSecret",
      tables: ["secrets", "oauth_tokens"],
      arrange: () => () => engine.createOAuthSecret("row-oauth", providerConfig()),
    },
    {
      method: "assertFlowPending of a refusal",
      arrange: async () => {
        const secretId = await oauthSecret();
        return () => engine.assertFlowPending(secretId, "");
      },
    },
    {
      method: "completeOAuthFlow",
      tables: ["secrets", "oauth_tokens"],
      arrange: async () => {
        const { secretId, flowMark } = await oauthStart();
        return () => engine.completeOAuthFlow(secretId, "access", "refresh", undefined, flowMark);
      },
    },
    {
      method: "getOAuthTokenStatus",
      arrange: async () => {
        const secretId = await oauthSecret();
        return () => engine.getOAuthTokenStatus(secretId);
      },
    },
    {
      method: "getExpiringOAuthTokenStatuses",
      arrange: () => () => engine.getExpiringOAuthTokenStatuses(3600_000),
    },
    {
      method: "assertCertificateImportable",
      arrange: () => () => engine.assertCertificateImportable({ name: "row-cert" }),
    },
    {
      method: "assertCertificateImportable of a refusal",
      arrange: () => () => engine.assertCertificateImportable({ name: "no name" }),
    },
    {
      method: "importCertificate",
      tables: ["secrets", "certificates"],
      arrange: () => () =>
        engine.importCertificate("row-cert", cert("rsa-key.pem"), {
          certificatePem: cert("rsa-cert.pem"),
        }),
    },
    {
      method: "assertCertificateUpdatable",
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.assertCertificateUpdatable(secretId, {});
      },
    },
    {
      method: "assertCertificateUpdatable of a refusal",
      arrange: () => () => engine.assertCertificateUpdatable("no-secret", { rekey: true }),
    },
    {
      method: "updateCertificate",
      tables: ["secrets", "certificates"],
      arrange: async () => {
        const { secretId } = await engine.importCertificate("row-cert", cert("rsa-key.pem"), {
          csrPem: CSR,
          subject: "CN=row.example.com",
        });
        return () => engine.updateCertificate(secretId, cert("rsa-cert.pem"));
      },
    },
    {
      method: "updateCertificate of a re-key",
      tables: ["secrets", "certificates"],
      arrange: async () => {
        const secretId = await certificate();
        return () =>
          engine.updateCertificate(secretId, cert("p384-cert.pem"), undefined, {
            renewed: true,
            rekey: {
              privateKeyPem: cert("p384-key.pem"),
              csrPem: cert("p384-request.pem"),
              acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
            },
          });
      },
    },
    {
      method: "getCertificateStatus",
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getCertificateStatus(secretId);
      },
    },
    {
      method: "getCertificatePem",
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getCertificatePem(secretId);
      },
    },
    {
      method: "getCertificatePrivateKey",
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getCertificatePrivateKey(secretId);
      },
    },
    {
      method: "getAcmeAccount",
      arrange: async () => {
        const { secretId } = await engine.importCertificate("row-cert", cert("rsa-key.pem"), {
          certificatePem: cert("rsa-cert.pem"),
          acmeIssued: true,
          acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
        });
        return () => engine.getAcmeAccount(secretId);
      },
    },
    {
      method: "getExpiringCertificateStatuses",
      arrange: () => () => engine.getExpiringCertificateStatuses(),
    },
    {
      method: "auditGovernanceRefusal",
      arrange: () => () => engine.auditGovernanceRefusal(undefined, "registerAgent"),
    },
    {
      method: "auditScopeRefusal",
      arrange: () => () => engine.auditScopeRefusal(undefined, "GET /api/v1/secrets", "permission"),
    },
    {
      method: "auditProxyRefusal",
      arrange: () => () =>
        engine.auditProxyRefusal(undefined, "CONNECT api.example.com:443", ErrorCode.ACCESS_DENIED),
    },
    {
      method: "auditProxyPass",
      arrange: () => () => engine.auditProxyPass(undefined, "CONNECT api.example.com:443"),
    },
    {
      method: "registerAgent",
      tables: ["agents"],
      arrange: () => () => engine.registerAgent({ name: "alpha" }),
    },
    { method: "getAgent", arrange: () => () => engine.getAgent("agent-1") },
    { method: "listAgents", arrange: () => () => engine.listAgents() },
    {
      method: "updateAgent",
      tables: ["agents"],
      arrange: () => () => engine.updateAgent("agent-1", { description: "new" }),
    },
    {
      method: "activateAgent",
      tables: ["agents"],
      arrange: () => {
        engine.deactivateAgent("agent-1");
        return () => engine.activateAgent("agent-1");
      },
    },
    {
      method: "deactivateAgent",
      tables: ["agents", "issued_tokens", "revoked_tokens"],
      arrange: () => {
        engine.createToken("agent-1", ["read"]);
        return () => engine.deactivateAgent("agent-1");
      },
    },
    {
      method: "deleteAgent",
      tables: ["agents", "issued_tokens", "revoked_tokens", "access_policies"],
      arrange: () => {
        engine.createToken("agent-1", ["read"]);
        return () => engine.deleteAgent("agent-1");
      },
    },
    {
      method: "grantPolicy",
      tables: ["access_policies"],
      arrange: async () => {
        const secretId = await keySecret();
        return () =>
          engine.grantPolicy(
            { secretId, principalType: "agent", principalId: "agent-1", permissions: ["read"] },
            "admin",
          );
      },
    },
    {
      method: "revokePolicy",
      tables: ["access_policies"],
      arrange: async () => {
        const secretId = await keySecret();
        const policy = engine.grantPolicy(
          { secretId, principalType: "agent", principalId: "agent-1", permissions: ["read"] },
          "admin",
        );
        return () => engine.revokePolicy(policy.id);
      },
    },
    { method: "listPolicies", arrange: () => () => engine.listPolicies() },
    {
      method: "setAgentPermissions",
      tables: ["access_policies"],
      arrange: async () => {
        const secretId = await keySecret();
        return () => engine.setAgentPermissions("agent-1", secretId, ["use"], undefined, "admin");
      },
    },
    { method: "listAgentPolicies", arrange: () => () => engine.listAgentPolicies("agent-1") },
    { method: "queryAudit", arrange: () => () => engine.queryAudit() },
    {
      method: "auditServerStart",
      arrange: () => () => engine.auditServerStart({ transport: "rest", tokenless: false }),
    },
    {
      method: "auditServerStop",
      arrange: () => () =>
        engine.auditServerStop({
          transport: "rest",
          tokenless: false,
          uptimeMs: 1,
          trigger: "SIGTERM",
        }),
    },
    {
      method: "auditOAuthFlowFailure",
      arrange: async () => {
        const secretId = await oauthSecret();
        return () => engine.auditOAuthFlowFailure(secretId, "exchange", new Error("exchange"));
      },
    },
    {
      method: "auditCertificateFailure of an issuance",
      arrange: () => () =>
        engine.auditCertificateFailure({ kind: "issue", name: "web" }, new Error("order")),
    },
    {
      method: "auditCertificateFailure of a renewal",
      arrange: async () => {
        const secretId = await certificate();
        return () =>
          engine.auditCertificateFailure({ kind: "renew", secretId }, new Error("order"));
      },
    },
    {
      method: "auditCertRenewFailure",
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.auditCertRenewFailure(secretId, new Error("renewal"));
      },
    },
    { method: "getAuditChainTail", arrange: () => () => engine.getAuditChainTail() },
    { method: "verifyAuditChain", arrange: () => () => engine.verifyAuditChain() },
    {
      method: "createToken",
      tables: ["issued_tokens"],
      arrange: () => () => engine.createToken("user-1", ["read"]),
    },
    {
      method: "revokeToken",
      tables: ["issued_tokens", "revoked_tokens"],
      arrange: () => {
        const { jti } = engine.verifyToken(engine.createToken("user-1", ["read"]));
        return () => engine.revokeToken(jti);
      },
    },
    { method: "listIssuedTokens", arrange: () => () => engine.listIssuedTokens() },
    {
      method: "changePassword",
      tables: ["vault_meta"],
      arrange: () => () => engine.changePassword("password", "newpassword1"),
    },
    {
      method: "revokeUnlockKey",
      tables: ["vault_meta"],
      arrange: async () => {
        await engine.enrollUnlockKey();
        return () => engine.revokeUnlockKey();
      },
    },
    { method: "unlockKeyStatus", arrange: () => () => engine.unlockKeyStatus() },
    {
      method: "backupToDirectory",
      target: backups,
      arrange: () => () => engine.backupToDirectory(backups(), { keep: 1, label: "backup" }),
    },
    {
      method: "backupToFile",
      target: backups,
      arrange: () => () => engine.backupToFile(join(backups(), "row-copy.db")),
    },
    {
      method: "createProxyCa",
      tables: ["secrets", "certificates", "vault_meta"],
      arrange: () => () => engine.createProxyCa(PROXY_CA),
    },
    {
      method: "createProxyCa of a classical CA",
      tables: ["secrets", "certificates", "vault_meta"],
      arrange: async () => {
        await engine.createProxyCa(PQ_PROXY_CA);
        return () => engine.createProxyCa(CLASSICAL_PROXY_CA);
      },
    },
    {
      method: "loadProxyCa",
      arrange: async () => {
        await engine.createProxyCa(PROXY_CA);
        return () => engine.loadProxyCa();
      },
    },
    { method: "proxyCaCertificate", arrange: () => () => engine.proxyCaCertificate() },
    {
      method: "proxyCaStatus",
      arrange: async () => {
        await engine.createProxyCa(PROXY_CA);
        return () => engine.proxyCaStatus();
      },
    },
    {
      method: "planClassicalProxyCa",
      arrange: async () => {
        await engine.createProxyCa(PQ_PROXY_CA);
        return () => engine.planClassicalProxyCa();
      },
    },
    {
      method: "planClassicalProxyCa of a refusal",
      arrange: () => () => engine.planClassicalProxyCa(),
    },
  ];

  it.each(METHODS)(
    "$method answers INTERNAL_ERROR with the fixed text when its row cannot be written, its own tables unchanged",
    async ({ tables = [], target, arrange }) => {
      if (target) mkdirSync(target(), { mode: 0o700 });
      const call = await arrange();
      const before = tableRows(tables);
      vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementation(() => {
        throw new Error("audit unavailable");
      });

      await expectUnwritten(call);

      expect(tableRows(tables)).toStrictEqual(before);
      if (target) expect(readdirSync(target())).toEqual([]);
    },
  );

  type Statement =
    | "getSecretsByNameHmac"
    | "getSecret"
    | "getOAuthToken"
    | "getCertificate"
    | "listPoliciesByPrincipal";

  const AGENT: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "agent-1",
    interface: "rest",
  };
  const CERT_READ = "the certificate read failed unexpectedly";
  const PROXY_CA_READ = "the proxy CA read failed unexpectedly";

  function failNext(statement: Statement): void {
    vi.spyOn(
      liveStore() as unknown as Record<Statement, () => never>,
      statement,
    ).mockImplementationOnce(() => {
      throw new Error(MARKER);
    });
  }

  async function csrCertificate(): Promise<string> {
    return (
      await engine.importCertificate("row-cert", cert("rsa-key.pem"), {
        csrPem: CSR,
        subject: "CN=row.example.com",
      })
    ).secretId;
  }

  // `rows`: the non-read rows the same fault wrote at 85321b0, before the net.
  const NETS: {
    method: string;
    text: string;
    statement: Statement;
    rows: number;
    arrange: () => Call | Promise<Call>;
  }[] = [
    {
      method: "createOAuthSecret",
      text: "the OAuth setup failed unexpectedly",
      statement: "getSecretsByNameHmac",
      rows: 1,
      arrange: () => () => engine.createOAuthSecret("row-oauth", providerConfig()),
    },
    {
      method: "assertFlowPending",
      text: "the OAuth flow check failed unexpectedly",
      statement: "getSecret",
      rows: 0,
      arrange: async () => {
        const { secretId, flowMark } = await oauthStart();
        return () => engine.assertFlowPending(secretId, flowMark);
      },
    },
    {
      method: "completeOAuthFlow",
      text: "the OAuth completion failed unexpectedly",
      statement: "getSecret",
      rows: 1,
      arrange: async () => {
        const { secretId, flowMark } = await oauthStart();
        return () => engine.completeOAuthFlow(secretId, "access", "refresh", undefined, flowMark);
      },
    },
    {
      method: "refreshOAuthToken",
      text: "the token refresh failed unexpectedly",
      statement: "getOAuthToken",
      rows: 1,
      arrange: async () => {
        const secretId = await oauthSecret();
        return () => engine.refreshOAuthToken(secretId);
      },
    },
    {
      method: "assertCertificateImportable",
      text: "the certificate issuance check failed unexpectedly",
      statement: "getSecretsByNameHmac",
      rows: 1,
      arrange: () => () => engine.assertCertificateImportable({ name: "row-cert" }),
    },
    {
      method: "importCertificate",
      text: "the certificate import failed unexpectedly",
      statement: "getSecretsByNameHmac",
      rows: 1,
      arrange: () => () =>
        engine.importCertificate("row-cert", cert("rsa-key.pem"), {
          certificatePem: cert("rsa-cert.pem"),
        }),
    },
    {
      method: "assertCertificateUpdatable",
      text: "the certificate renewal check failed unexpectedly",
      statement: "getCertificate",
      rows: 1,
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.assertCertificateUpdatable(secretId, {});
      },
    },
    {
      method: "updateCertificate",
      text: "the certificate update failed unexpectedly",
      statement: "getCertificate",
      rows: 1,
      arrange: async () => {
        const secretId = await csrCertificate();
        return () => engine.updateCertificate(secretId, cert("rsa-cert.pem"));
      },
    },
    {
      method: "getCertificatePrivateKey",
      text: CERT_READ,
      statement: "getCertificate",
      rows: 0,
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getCertificatePrivateKey(secretId);
      },
    },
    {
      method: "getAcmeAccount",
      text: CERT_READ,
      statement: "getCertificate",
      rows: 0,
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getAcmeAccount(secretId);
      },
    },
    {
      method: "createProxyCa",
      text: "the proxy CA creation failed unexpectedly",
      statement: "getSecretsByNameHmac",
      rows: 1,
      arrange: () => () => engine.createProxyCa(PROXY_CA),
    },
    {
      method: "loadProxyCa",
      text: PROXY_CA_READ,
      statement: "getSecretsByNameHmac",
      rows: 0,
      arrange: async () => {
        await engine.createProxyCa(PROXY_CA);
        return () => engine.loadProxyCa();
      },
    },
    {
      method: "proxyCaCertificate",
      text: PROXY_CA_READ,
      statement: "getSecretsByNameHmac",
      rows: 0,
      arrange: () => () => engine.proxyCaCertificate(),
    },
    {
      method: "proxyCaStatus",
      text: PROXY_CA_READ,
      statement: "getSecretsByNameHmac",
      rows: 0,
      arrange: () => () => engine.proxyCaStatus(),
    },
    {
      method: "planClassicalProxyCa",
      text: PROXY_CA_READ,
      statement: "getSecretsByNameHmac",
      rows: 1,
      arrange: () => () => engine.planClassicalProxyCa(),
    },
  ];

  it.each(NETS)(
    "$method answers INTERNAL_ERROR with its fixed text when its first read ($statement) throws a foreign error, its rows as before",
    async ({ text, statement, rows, arrange }) => {
      const call = await arrange();
      const before = nonReadAuditCount(engine);
      failNext(statement);

      const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(text);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      expect(nonReadAuditCount(engine) - before).toBe(rows);
    },
  );

  // The reads that stood before a method's own catch, and the gates of the two methods without one.
  const UNCAUGHT: {
    site: string;
    text: string;
    statement: Statement;
    rows: number;
    arrange: () => Call | Promise<Call>;
  }[] = [
    {
      site: "refreshOAuthToken's gate",
      text: "the token refresh failed unexpectedly",
      statement: "listPoliciesByPrincipal",
      rows: 0,
      arrange: async () => {
        const secretId = await oauthSecret();
        return () => engine.refreshOAuthToken(secretId, AGENT);
      },
    },
    {
      site: "assertCertificateUpdatable's gate",
      text: "the certificate renewal check failed unexpectedly",
      statement: "listPoliciesByPrincipal",
      rows: 0,
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.assertCertificateUpdatable(secretId, {}, AGENT);
      },
    },
    {
      site: "updateCertificate's gate",
      text: "the certificate update failed unexpectedly",
      statement: "listPoliciesByPrincipal",
      rows: 0,
      arrange: async () => {
        const secretId = await csrCertificate();
        return () =>
          engine.updateCertificate(secretId, cert("rsa-cert.pem"), undefined, undefined, AGENT);
      },
    },
    {
      site: "loadProxyCa's certificate read",
      text: PROXY_CA_READ,
      statement: "getCertificate",
      rows: 0,
      arrange: async () => {
        await engine.createProxyCa(PROXY_CA);
        return () => engine.loadProxyCa();
      },
    },
    {
      site: "proxyCaStatus's certificate read",
      text: PROXY_CA_READ,
      statement: "getCertificate",
      rows: 0,
      arrange: async () => {
        await engine.createProxyCa(PROXY_CA);
        return () => engine.proxyCaStatus();
      },
    },
    {
      site: "planClassicalProxyCa's certificate read",
      text: PROXY_CA_READ,
      statement: "getCertificate",
      rows: 1,
      arrange: async () => {
        await engine.createProxyCa(PQ_PROXY_CA);
        return () => engine.planClassicalProxyCa();
      },
    },
    {
      site: "getCertificatePrivateKey's gate",
      text: CERT_READ,
      statement: "listPoliciesByPrincipal",
      rows: 0,
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getCertificatePrivateKey(secretId, AGENT);
      },
    },
    {
      site: "getAcmeAccount's gate",
      text: CERT_READ,
      statement: "listPoliciesByPrincipal",
      rows: 0,
      arrange: async () => {
        const secretId = await certificate();
        return () => engine.getAcmeAccount(secretId, AGENT);
      },
    },
  ];

  it.each(UNCAUGHT)(
    "$site: a foreign error ($statement) answers INTERNAL_ERROR with the method's fixed text, its rows as before",
    async ({ text, statement, rows, arrange }) => {
      const call = await arrange();
      const before = nonReadAuditCount(engine);
      failNext(statement);

      const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(text);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      expect(nonReadAuditCount(engine) - before).toBe(rows);
    },
  );

  it("assertCertificateUpdatable's own read of the stored key: a foreign error (its second getCertificate) answers INTERNAL_ERROR with the check's text and one failed cert.renew row", async () => {
    const secretId = await certificate();
    const real = liveStore().getCertificate.bind(liveStore());
    vi.spyOn(liveStore(), "getCertificate")
      .mockImplementationOnce(real)
      .mockImplementationOnce(() => {
        throw new Error(MARKER);
      });
    const before = nonReadAuditCount(engine);

    const err = await expectVaultError(
      () => engine.assertCertificateUpdatable(secretId, {}),
      ErrorCode.INTERNAL_ERROR,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("the certificate renewal check failed unexpectedly");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
    expect(nonReadAuditCount(engine) - before).toBe(1);
    const failed = engine.queryAudit({ eventType: AuditEventType.CERT_RENEW, success: false });
    expect(failed.map((row) => [row.secret_id, row.detail])).toStrictEqual([
      [secretId, { action: "acme_renew", error: ErrorCode.INTERNAL_ERROR }],
    ]);
  });

  it("updateCertificate's own read of the stored key: a foreign error (its second getCertificate) answers INTERNAL_ERROR with the update's text, its rows as before", async () => {
    const secretId = await csrCertificate();
    const real = liveStore().getCertificate.bind(liveStore());
    vi.spyOn(liveStore(), "getCertificate")
      .mockImplementationOnce(real)
      .mockImplementationOnce(() => {
        throw new Error(MARKER);
      });
    const before = nonReadAuditCount(engine);

    const err = await expectVaultError(
      () => engine.updateCertificate(secretId, cert("rsa-cert.pem")),
      ErrorCode.INTERNAL_ERROR,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("the certificate update failed unexpectedly");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
    expect(nonReadAuditCount(engine) - before).toBe(1);
    const failed = engine.queryAudit({ eventType: AuditEventType.CERT_ISSUE, success: false });
    expect(failed.map((row) => [row.event_type, row.success, row.detail])).toStrictEqual([
      [
        AuditEventType.CERT_ISSUE,
        false,
        { action: "update_certificate", error: ErrorCode.INTERNAL_ERROR },
      ],
    ]);
  });
});
