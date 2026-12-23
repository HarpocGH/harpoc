import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, Permission, PrincipalType } from "@harpoc/shared";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { VaultEngine } from "./vault-engine.js";
import {
  makeSecretWith,
  registerAgents,
  storeOf,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import { agent, internals } from "./__fixtures__/render-suite.js";
import { expectVaultError, nonReadAuditCount } from "@harpoc/test-utils";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

let tempDir: string;
let engine: VaultEngine;

const VALUE = new Uint8Array(Buffer.from("lifecycle-secret", "utf8"));
const CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
const STORE_FAULT = "SQLITE_IOERR: disk I/O error";

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-ve-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function grant(secretId: string, principalId: string, permissions: Permission[]): void {
  registerAgents(engine, principalId);
  engine.grantPolicy(
    {
      secretId,
      principalType: "agent" as PrincipalType,
      principalId,
      permissions,
    },
    "test",
  );
}

function readsFor(secretId: string) {
  return engine.queryAudit({ eventType: AuditEventType.SECRET_READ, secretId });
}

// The config getters audited only the denial; getSecretInfo audits the
// grant too. Every read that audits a denial as `secret.read { config }` now
// audits the grant — the same row, unconditionally (a caller-less read leaves
// the NULL-principal trace `harpoc secret info` leaves).
describe("a granted configuration read is audited", () => {
  interface ReadCase {
    name: string;
    config: string;
    read: (handle: string, secretId: string, caller?: CallerContext) => Promise<unknown>;
  }
  const CASES: ReadCase[] = [
    {
      name: "getInjectionPolicy",
      config: "injection",
      read: (h, _id, c) => engine.getInjectionPolicy(h, c),
    },
    {
      name: "getMcpServerConfig",
      config: "mcp_server",
      read: (h, _id, c) => engine.getMcpServerConfig(h, c),
    },
    {
      name: "getConnectionConfig",
      config: "connection",
      read: (h, _id, c) => engine.getConnectionConfig(h, c),
    },
    {
      name: "listPolicies",
      config: "access_policies",
      read: (h, id, c) => Promise.resolve(engine.listPolicies(id, c, h)),
    },
  ];

  it.each(CASES)(
    "$name: one success row naming the config, attributed to the reader",
    async ({ config, read }) => {
      const id = await makeSecretWith(engine, VALUE, `cfg-${config}`);
      grant(id, "alice", ["read"]);

      await read(`secret://cfg-${config}`, id, agent("alice"));

      const rows = readsFor(id).filter((r) => r.success);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.principal_id).toBe("alice");
      expect(rows[0]?.detail).toMatchObject({ config, interface: "rest" });
      expect(rows[0]?.detail?.action).toBeUndefined();
      expect(rows[0]?.detail?.required_permission).toBeUndefined();
    },
  );

  it.each(CASES)(
    "$name: the trusted path leaves the same row with a NULL principal",
    async ({ config, read }) => {
      const id = await makeSecretWith(engine, VALUE, `cfg-local-${config}`);

      await read(`secret://cfg-local-${config}`, id, undefined);

      const rows = readsFor(id).filter((r) => r.success);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.principal_type).toBeNull();
      expect(rows[0]?.detail).toMatchObject({ config });
      expect(rows[0]?.detail?.interface).toBeUndefined();
    },
  );

  it.each(CASES)("$name: a refused read writes only the denial", async ({ config, read }) => {
    const id = await makeSecretWith(engine, VALUE, `cfg-refused-${config}`);
    grant(id, "alice", ["list"]);

    await expectVaultError(
      () => read(`secret://cfg-refused-${config}`, id, agent("alice")),
      ErrorCode.ACCESS_DENIED,
    );

    expect(readsFor(id).filter((r) => r.success)).toHaveLength(0);
    expect(readsFor(id).filter((r) => !r.success)).toHaveLength(1);
  });

  it("the success detail is the denial detail minus required_permission and error", async () => {
    const id = await makeSecretWith(engine, VALUE, "cfg-shape");
    grant(id, "alice", ["read"]);
    await engine.getInjectionPolicy("secret://cfg-shape", agent("alice"));
    grant(id, "bob", ["list"]);
    await expectVaultError(
      () => engine.getInjectionPolicy("secret://cfg-shape", agent("bob")),
      ErrorCode.ACCESS_DENIED,
    );

    const success = readsFor(id).find((r) => r.success);
    const denial = readsFor(id).find((r) => !r.success);
    expect(success?.detail).toEqual({
      handle: "secret://cfg-shape",
      config: "injection",
      interface: "rest",
    });
    expect(denial?.detail).toEqual({
      handle: "secret://cfg-shape",
      config: "injection",
      required_permission: "read",
      error: ErrorCode.ACCESS_DENIED,
      interface: "rest",
    });
  });

  it("getOAuthTokenStatus: the row follows a successful status read", async () => {
    const { secretId } = await engine.createOAuthSecret("oauth-cfg", {
      provider: "github",
      grant_type: "authorization_code",
      token_endpoint: "https://example.invalid/token",
      auth_endpoint: "https://example.invalid/authorize",
      client_id: "client-id",
      client_secret: "client-secret",
      scopes: ["repo"],
    });
    grant(secretId, "alice", ["read"]);

    engine.getOAuthTokenStatus(secretId, agent("alice"), "secret://oauth-cfg");

    const rows = readsFor(secretId).filter((r) => r.success);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      config: "oauth_status",
      interface: "rest",
    });
  });

  it("a read that throws after the gate writes no success row", async () => {
    const id = await makeSecretWith(engine, VALUE, "no-cert");
    grant(id, "alice", ["read"]);

    await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.getCertificateStatus(id, agent("alice"), "secret://no-cert"),
        ),
      ErrorCode.CERT_NOT_CONFIGURED,
    );
    await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.getCertificatePem(id, agent("alice"), "secret://no-cert"),
        ),
      ErrorCode.CERT_NOT_CONFIGURED,
    );

    expect(readsFor(id).filter((r) => r.success)).toHaveLength(0);
  });

  it.each([
    {
      config: "oauth_status",
      code: ErrorCode.OAUTH_NOT_CONFIGURED,
      read: (id: string, c?: CallerContext) =>
        Promise.resolve().then(() => engine.getOAuthTokenStatus(id, c, "secret://not-set")),
    },
    {
      config: "certificate_status",
      code: ErrorCode.CERT_NOT_CONFIGURED,
      read: (id: string, c?: CallerContext) =>
        Promise.resolve().then(() => engine.getCertificateStatus(id, c, "secret://not-set")),
    },
    {
      config: "certificate_pem",
      code: ErrorCode.CERT_NOT_CONFIGURED,
      read: (id: string, c?: CallerContext) =>
        Promise.resolve().then(() => engine.getCertificatePem(id, c, "secret://not-set")),
    },
    {
      config: "certificate_private_key",
      code: ErrorCode.CERT_NOT_CONFIGURED,
      read: (id: string, c?: CallerContext) =>
        engine.getCertificatePrivateKey(id, c, "secret://not-set"),
    },
    {
      config: "acme_account",
      code: ErrorCode.CERT_NOT_CONFIGURED,
      read: (id: string, c?: CallerContext) => engine.getAcmeAccount(id, c, "secret://not-set"),
    },
  ])(
    "$config: $code after the gate writes one failed secret.read row — the secret's id, the config kind, the error",
    async ({ config, code, read }) => {
      const id = await makeSecretWith(engine, VALUE, "not-set");
      grant(id, "alice", ["read"]);

      await expectVaultError(() => read(id, agent("alice")), code);
      await expectVaultError(() => read(id), code);

      expect(JSON.stringify(readsFor(id).filter((r) => !r.success)).includes("not-set")).toBe(
        false,
      );
      expect(
        readsFor(id)
          .filter((r) => !r.success)
          .map((r) => [r.secret_id, r.principal_id, r.detail]),
      ).toEqual([
        [id, null, { config, error: code }],
        [id, "alice", { config, error: code, interface: "rest" }],
      ]);
      expect(readsFor(id).filter((r) => r.success)).toHaveLength(0);
    },
  );
});

describe("a configuration read that meets a fault or a lock", () => {
  const HANDLE = "secret://cfg";
  const GETTERS = [
    {
      name: "getInjectionPolicy",
      config: "injection",
      load: "getInjectionPolicy" as const,
      words: "the injection policy read failed unexpectedly",
      read: (c?: CallerContext): Promise<unknown> => engine.getInjectionPolicy(HANDLE, c),
      store: () => engine.setInjectionPolicy(HANDLE, { url_allowlist: ["https://a.example/*"] }),
    },
    {
      name: "getMcpServerConfig",
      config: "mcp_server",
      load: "getMcpServer" as const,
      words: "the MCP server config read failed unexpectedly",
      read: (c?: CallerContext): Promise<unknown> => engine.getMcpServerConfig(HANDLE, c),
      store: () =>
        engine.setMcpServerConfig(HANDLE, {
          server_name: "test-mcp",
          transport: "http",
          url: "https://mcp.example/mcp",
        }),
    },
    {
      name: "getConnectionConfig",
      config: "connection",
      load: "getConnectionConfig" as const,
      words: "the connection config read failed unexpectedly",
      read: (c?: CallerContext): Promise<unknown> => engine.getConnectionConfig(HANDLE, c),
      store: () => engine.setConnectionConfig(HANDLE, { http: { ca_pem: CA_PEM } }),
    },
  ];
  const ALICE = agent("alice");
  const FAULTS = GETTERS.flatMap((getter) => [
    { ...getter, at: "the grant read", method: "listPoliciesByPrincipal" as const, caller: ALICE },
    { ...getter, at: "its own store read", method: getter.load, caller: ALICE },
    {
      ...getter,
      at: "its own store read, without a caller",
      method: getter.load,
      caller: undefined,
    },
  ]);

  let id: string;

  beforeEach(async () => {
    id = await makeSecretWith(engine, VALUE, "cfg");
    grant(id, "alice", ["read"]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each(FAULTS)(
    "$name: a raw store error at $at leaves as INTERNAL_ERROR in the read's words after one failed row on the secret's id",
    async ({ config, words, read, method, caller }) => {
      vi.spyOn(storeOf(engine), method).mockImplementation(() => {
        throw Object.assign(new Error(STORE_FAULT), { code: "SQLITE_IOERR" });
      });

      const err = await expectVaultError(() => read(caller), ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe(words);
      vi.restoreAllMocks();
      const rows = engine.queryAudit({ eventType: AuditEventType.SECRET_READ });
      expect(rows.map((r) => [r.success, r.secret_id, r.principal_id, r.detail])).toEqual([
        [
          false,
          id,
          caller ? "alice" : null,
          {
            handle: HANDLE,
            config,
            error: ErrorCode.INTERNAL_ERROR,
            ...(caller ? { interface: "rest" } : {}),
          },
        ],
      ]);
    },
  );

  it.each(
    GETTERS.flatMap((getter) => [
      { ...getter, wait: "the handle's resolution", method: "resolveHandle" },
      { ...getter, wait: "the resolution's return", method: "resolveForConfig" },
    ]),
  )(
    "$name: a lock during $wait answers VAULT_LOCKED and writes no row",
    async ({ read, store, method }) => {
      await store();
      const target =
        method === "resolveHandle"
          ? internals<{ secretManager: object }>(engine).secretManager
          : engine;
      wipeDuring(target, method, () => engine.lock());
      const count = nonReadAuditCount(engine);

      await expectVaultError(() => read(ALICE), ErrorCode.VAULT_LOCKED);

      await engine.unlock("password");
      expect(nonReadAuditCount(engine)).toBe(count + 2);
      expect(readsFor(id)).toHaveLength(0);
    },
  );
});

// `listPolicies(secretId)` writes a row on every call, so the
// caller-less membership guard the REST and CLI revoke paths ran left a
// NULL-principal `secret.read` row beside their attributed `policy.revoke`.
// The check moved into the engine, where the expected secret id is a parameter.
describe("revokePolicy's membership check is inside the engine", () => {
  async function policyOn(name: string): Promise<{ secretId: string; policyId: string }> {
    const secretId = await makeSecretWith(engine, VALUE, name);
    registerAgents(engine, "alice");
    const policy = engine.grantPolicy(
      {
        secretId,
        principalType: "agent" as PrincipalType,
        principalId: "alice",
        permissions: ["read"] as Permission[],
      },
      "test",
    );
    return { secretId, policyId: policy.id };
  }

  it("a cross-secret expected id refuses exactly like an unknown policy id", async () => {
    const { secretId: idA, policyId } = await policyOn("policy-scope-a");
    const idB = await makeSecretWith(engine, VALUE, "policy-scope-b");

    await expectVaultError(
      () => Promise.resolve().then(() => engine.revokePolicy(policyId, undefined, idB)),
      ErrorCode.POLICY_NOT_FOUND,
    );
    expect(engine.listPolicies(idA).some((p) => p.id === policyId)).toBe(true);
  });

  it("a caller admin on its own secret probing another secret's policy id is refused before the caller check, with one failed policy.revoke row on the probed policy's own secret — a reader scoped to the caller's secret finds it no more than an unknown id's", async () => {
    const { secretId: idA, policyId } = await policyOn("policy-scope-probed");
    const idB = await makeSecretWith(engine, VALUE, "policy-scope-own");
    grant(idB, "mallory", ["admin"]);
    const failedForOwnReader = () =>
      engine.queryAudit(
        { eventType: AuditEventType.POLICY_REVOKE, success: false },
        { secrets: ["policy-scope-own"] },
      );

    const err = await expectVaultError(
      () => Promise.resolve().then(() => engine.revokePolicy(policyId, agent("mallory"), idB)),
      ErrorCode.POLICY_NOT_FOUND,
    );
    expect(err.message).toBe(`Policy not found: ${policyId}`);
    expect(failedForOwnReader()).toEqual([]);
    await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.revokePolicy("refused-policy-id", agent("mallory"), idB),
        ),
      ErrorCode.POLICY_NOT_FOUND,
    );
    expect(failedForOwnReader()).toEqual([]);

    const revokes = engine.queryAudit({ eventType: AuditEventType.POLICY_REVOKE });
    const serialized = JSON.stringify(revokes.map((r) => r.detail));
    expect(serialized.includes(policyId)).toBe(false);
    expect(serialized.includes(idB)).toBe(false);
    expect(revokes.map((r) => [r.success, r.secret_id, r.principal_id, r.detail])).toEqual([
      [false, null, "mallory", { error: ErrorCode.POLICY_NOT_FOUND, interface: "rest" }],
      [false, idA, "mallory", { error: ErrorCode.POLICY_NOT_FOUND, interface: "rest" }],
    ]);
    expect(engine.listPolicies(idA).some((p) => p.id === policyId)).toBe(true);
  });

  it.each([
    ["with no expected secret", false],
    ["with an expected secret", true],
  ])(
    "an unknown policy id %s is POLICY_NOT_FOUND with one failed policy.revoke row: no secret id, not the id",
    async (_label, expected) => {
      const idB = await makeSecretWith(engine, VALUE, "policy-scope-unknown");
      grant(idB, "mallory", ["admin"]);
      const unknown = "refused-policy-id";

      await expectVaultError(
        () =>
          Promise.resolve().then(() =>
            engine.revokePolicy(unknown, agent("mallory"), expected ? idB : undefined),
          ),
        ErrorCode.POLICY_NOT_FOUND,
      );

      const revokes = engine.queryAudit({ eventType: AuditEventType.POLICY_REVOKE });
      expect(revokes.map((r) => [r.success, r.secret_id, r.principal_id, r.detail])).toEqual([
        [false, null, "mallory", { error: ErrorCode.POLICY_NOT_FOUND, interface: "rest" }],
      ]);
      expect(JSON.stringify(revokes[0]).includes(unknown)).toBe(false);
    },
  );

  it("the matching expected id revokes", async () => {
    const { secretId: idA, policyId } = await policyOn("policy-scope-match");

    engine.revokePolicy(policyId, undefined, idA);

    expect(engine.listPolicies(idA).some((p) => p.id === policyId)).toBe(false);
  });

  it("the parameter is optional — an unexpecting caller still revokes", async () => {
    const { secretId: idA, policyId } = await policyOn("policy-scope-optional");

    engine.revokePolicy(policyId, undefined);

    expect(engine.listPolicies(idA).some((p) => p.id === policyId)).toBe(false);
  });
});
