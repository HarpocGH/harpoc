import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, it, expect, vi } from "vitest";
import {
  AuditEventType,
  ENCRYPTED_KEY_IMPORT_REFUSAL,
  ErrorCode,
  HARPOC_VERSION,
  VaultError,
  VaultState,
} from "@harpoc/shared";
import type { ConnectionConfig, McpServerConfigInput, UseSecretAction } from "@harpoc/shared";
import { VaultEngine } from "@harpoc/core";
import type { AuditQueryOptions } from "@harpoc/core";
import { DirectClient } from "./direct-client.js";
import type { VaultClient } from "./client.js";
import {
  CHAIN_PEM,
  ENCRYPTED_KEY_PEM,
  FULL_POLICY,
  LEAF_PEM,
  PLAIN_KEY_PEM,
  createFakeCertManager,
  createFakeOAuthManager,
  createMockEngine,
} from "./__fixtures__/direct-client-fixtures.js";
import { expectAbsent, expectVaultError, storeDbOf } from "@harpoc/test-utils";

const MARKER = "zq-foreign-text-marker";

afterEach(() => {
  vi.restoreAllMocks();
});

// A valid action per v1.3 context, every
// schema default spelled out — the client sends what it is given, no more.
// Every host is a loopback literal; nothing connects.
const V13_ACTIONS: UseSecretAction[] = [
  {
    type: "smtp",
    host: "127.0.0.1",
    port: 2525,
    security: "starttls",
    from: "ops@example.com",
    to: ["dev@example.com"],
    cc: ["audit@example.com"],
    subject: "deploy report",
    text: "deploy finished",
  },
  {
    type: "imap",
    host: "127.0.0.1",
    port: 993,
    mailbox: "INBOX",
    operation: { kind: "fetch", uids: [7], parts: "envelope" },
  },
  {
    type: "websocket",
    url: "ws://127.0.0.1:8080/feed",
    injection: { type: "header", header_name: "X-Api-Key" },
    message: "ping",
  },
  {
    type: "sftp",
    host: "127.0.0.1",
    user: "deploy",
    port: 2222,
    operation: "download",
    remote_path: "/srv/app/report.txt",
    local_path: "/var/tmp/report.txt",
  },
  {
    type: "docker_registry",
    operation: "pull",
    image: "127.0.0.1:5000/team/app:1.0",
    timeout_ms: 300_000,
  },
];

// M6: the git operations fetch (with its refspecs) and ls-remote.
const GIT_FETCH_LS_REMOTE_ACTIONS: UseSecretAction[] = [
  {
    type: "git",
    operation: "fetch",
    repository: "https://127.0.0.1/team/repo.git",
    refspecs: ["+refs/heads/*", "refs/tags/v1"],
    args: ["--prune", "--depth=1", "--tags"],
    working_directory: "/var/tmp/git-work",
  },
  {
    type: "git",
    operation: "ls-remote",
    repository: "https://127.0.0.1/team/repo.git",
    args: ["--symref"],
  },
];

// The three connection-config groups the SDK
// had never sent, one config apiece (no group carries a schema default).
const CONFIG_GROUPS: { group: string; config: ConnectionConfig }[] = [
  {
    group: "mail",
    config: {
      mail: { tls: { ca: "-----BEGIN CERTIFICATE-----\nmail-ca\n-----END CERTIFICATE-----" } },
    },
  },
  {
    group: "git",
    config: { git: { ca_pem: "-----BEGIN CERTIFICATE-----\ngit-ca\n-----END CERTIFICATE-----" } },
  },
  {
    group: "http",
    config: { http: { ca_pem: "-----BEGIN CERTIFICATE-----\nhttp-ca\n-----END CERTIFICATE-----" } },
  },
];

describe("DirectClient", () => {
  it("listSecrets delegates to engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const result = await client.listSecrets("proj");
    expect(result).toHaveLength(1);
    expect(engine.listSecrets).toHaveBeenCalledWith("proj");
  });

  // The in-process client is the trusted local path — it must forward no
  // caller, or enumeration would start filtering for embedders that never
  // authenticated through a token in the first place.
  it("listSecrets forwards no caller (trusted local path)", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    await client.listSecrets();
    const call = engine.listSecrets.mock.calls[0] as unknown[];
    expect(call.length).toBeLessThanOrEqual(1);
    expect(call[1]).toBeUndefined();
  });

  it("getSecretInfo delegates to engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const info = await client.getSecretInfo("secret://key");
    expect(info.name).toBe("key");
    expect(engine.getSecretInfo).toHaveBeenCalledWith("secret://key");
  });

  it("getSecretValue delegates to engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const value = await client.getSecretValue("secret://key");
    expect(Buffer.from(value).toString()).toBe("Hello");
    expect(engine.getSecretValue).toHaveBeenCalledWith("secret://key");
  });

  it("getSecretValue hands back the engine's own buffer, no copy", async () => {
    const engine = createMockEngine();
    const held = new Uint8Array([1, 2, 3]);
    engine.getSecretValue.mockResolvedValueOnce(held);
    const client = new DirectClient(engine as never);

    const value = await client.getSecretValue("secret://key");
    expect(Object.is(value, held)).toBe(true);
  });

  it("createSecret maps the wire shape to the engine input", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const result = await client.createSecret({ name: "k", type: "api_key", expires_at: 123 });
    expect(result.handle).toBe("secret://k");
    expect(engine.createSecret).toHaveBeenCalledWith({
      name: "k",
      type: "api_key",
      project: undefined,
      value: undefined,
      expiresAt: 123,
    });
  });

  it("rotateSecret delegates to engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    await client.rotateSecret("secret://key", new Uint8Array([1, 2, 3]));
    expect(engine.rotateSecret).toHaveBeenCalledWith("secret://key", new Uint8Array([1, 2, 3]));
  });

  it("rotateSecret to an empty value is refused by a real engine with INVALID_INPUT, the value kept", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harpoc-sdk-rotate-"));
    const engine = new VaultEngine({
      dbPath: join(dir, "vault.db"),
      sessionPath: join(dir, "session.json"),
    });
    try {
      await engine.initVault("password");
      const client = new DirectClient(engine);
      await client.createSecret({
        name: "k",
        type: "api_key",
        value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
      });

      await expectVaultError(
        () => client.rotateSecret("secret://k", new Uint8Array(0)),
        ErrorCode.INVALID_INPUT,
      );
      expect((await client.getSecretInfo("secret://k")).version).toBe(1);
      expect(Buffer.from(await client.getSecretValue("secret://k")).toString()).toBe(
        "S3CRET-TOKEN-xyz",
      );
    } finally {
      await engine.destroy();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("revokeSecret delegates to engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    expect(await client.revokeSecret("secret://key")).toStrictEqual({});
    expect(engine.revokeSecret).toHaveBeenCalledWith("secret://key");
  });

  it("revokeSecret hands on the engine's answer that the classical CA went with the secret", async () => {
    const engine = createMockEngine();
    engine.revokeSecret.mockResolvedValue({ classicalRevoked: true });
    const client = new DirectClient(engine as never);

    expect(await client.revokeSecret("secret://harpoc-ca")).toStrictEqual({
      classicalRevoked: true,
    });
  });

  it("useSecret delegates the action to the engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const action = {
      type: "http" as const,
      method: "GET" as const,
      url: "https://api.example.com",
      injection: { type: "bearer" as const },
      follow_redirects: "none" as const,
    };
    const result = await client.useSecret("secret://key", action);

    expect(result.type).toBe("http");
    expect(engine.useSecret).toHaveBeenCalledWith("secret://key", action);
  });

  it("useSecret delegates a process action to the engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const action = {
      type: "process" as const,
      command: "gh",
      args: ["api", "/user"],
      env_var: "GH_TOKEN",
    };
    await client.useSecret("secret://key", action);
    expect(engine.useSecret).toHaveBeenCalledWith("secret://key", action);
  });

  it.each(V13_ACTIONS)(
    "useSecret forwards a $type action to the engine verbatim",
    async (action) => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.useSecret("secret://key", action);

      expect(engine.useSecret).toHaveBeenCalledTimes(1);
      expect(engine.useSecret.mock.calls[0]).toStrictEqual(["secret://key", action]);
    },
  );

  it.each(GIT_FETCH_LS_REMOTE_ACTIONS)(
    "useSecret forwards a git $operation action to the engine verbatim",
    async (action) => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.useSecret("secret://key", action);

      expect(engine.useSecret).toHaveBeenCalledTimes(1);
      expect(engine.useSecret.mock.calls[0]).toStrictEqual(["secret://key", action]);
    },
  );

  it("setInjectionPolicy and getInjectionPolicy delegate to the engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const policy = {
      ...FULL_POLICY,
      url_allowlist: ["https://api.github.com/*"],
      command_allowlist: ["gh"],
    };
    await client.setInjectionPolicy("secret://key", policy);
    expect(engine.setInjectionPolicy).toHaveBeenCalledWith("secret://key", policy, undefined);

    const got = await client.getInjectionPolicy("secret://key");
    expect(engine.getInjectionPolicy).toHaveBeenCalledWith("secret://key");
    expect(got.command_allowlist).toEqual([]);
  });

  it("setInjectionPolicy forwards the interpreter acknowledgement to the engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const policy = { ...FULL_POLICY, command_allowlist: ["python"] };
    await client.setInjectionPolicy("secret://key", policy, { acknowledge_interpreters: true });
    expect(engine.setInjectionPolicy).toHaveBeenCalledWith("secret://key", policy, {
      acknowledge_interpreters: true,
    });
  });

  it("setMcpServerConfig and getMcpServerConfig delegate to the engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const config = {
      server_name: "github-mcp",
      transport: "stdio" as const,
      command: "node",
      args: ["server.js"],
      env_var: "GITHUB_TOKEN",
    };
    await client.setMcpServerConfig("secret://key", config);
    expect(engine.setMcpServerConfig).toHaveBeenCalledWith("secret://key", {
      ...config,
      protocol: "2025-11-25",
    });

    const got = await client.getMcpServerConfig("secret://key");
    expect(engine.getMcpServerConfig).toHaveBeenCalledWith("secret://key");
    expect(got).toBeUndefined();
  });

  it("setMcpServerConfig refuses an unsupported transport through the shared schema", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const error = await expectVaultError(
      () =>
        client.setMcpServerConfig("secret://key", {
          server_name: "github-mcp",
          transport: "sse",
          command: "node",
          env_var: "GITHUB_TOKEN",
        } as unknown as McpServerConfigInput),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(error.message).toContain("transport: must be one of stdio, http");
    expect(engine.setMcpServerConfig).toHaveBeenCalledTimes(0);
  });

  it("mcp-server config delete delegates to the engine with no caller, through the VaultClient interface", async () => {
    const engine = createMockEngine();
    const client: VaultClient = new DirectClient(engine as never);

    await expect(client.deleteMcpServerConfig("secret://key")).resolves.toBe(true);

    expect(engine.deleteMcpServerConfig.mock.calls).toStrictEqual([["secret://key"]]);
    expect(engine.deleteConnectionConfig).toHaveBeenCalledTimes(0);
  });

  it("connection-config methods delegate to the engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const config = { database: { tls_mode: "require" as const }, ssh: { known_hosts: ["h k v"] } };
    await client.setConnectionConfig("secret://key", config);
    expect(engine.setConnectionConfig).toHaveBeenCalledWith("secret://key", config);

    await client.getConnectionConfig("secret://key");
    expect(engine.getConnectionConfig).toHaveBeenCalledWith("secret://key");

    const deleted = await client.deleteConnectionConfig("secret://key");
    expect(engine.deleteConnectionConfig).toHaveBeenCalledWith("secret://key");
    expect(deleted).toBe(true);
  });

  it("setConnectionConfig refuses an unknown key through the shared schema before the engine sees it", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const error = await expectVaultError(
      () =>
        client.setConnectionConfig("secret://key", {
          database: { tls_mode: "require" },
          stray: 1,
        } as never),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(error.message).toBe('<root>: Unrecognized key: "stray"');
    expect(engine.setConnectionConfig).toHaveBeenCalledTimes(0);
  });

  it.each(CONFIG_GROUPS)(
    "setConnectionConfig hands the engine the $group group verbatim",
    async ({ config }) => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.setConnectionConfig("secret://key", config);

      expect(engine.setConnectionConfig).toHaveBeenCalledTimes(1);
      expect(engine.setConnectionConfig.mock.calls[0]).toStrictEqual(["secret://key", config]);
    },
  );

  it("passes no caller on the config and policy operations (trusted local path)", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    // In-process SDK callers authenticate by master password / session file
    // and are exempt from per-secret policies (thesis §4.7). A caller argument
    // appearing here would silently subject them to the engine's gate.
    await client.getInjectionPolicy("secret://key");
    await client.getMcpServerConfig("secret://key");
    await client.getConnectionConfig("secret://key");
    await client.deleteConnectionConfig("secret://key");
    await client.listPolicies("secret://key");

    expect(engine.getInjectionPolicy).toHaveBeenCalledWith("secret://key");
    expect(engine.getMcpServerConfig).toHaveBeenCalledWith("secret://key");
    expect(engine.getConnectionConfig).toHaveBeenCalledWith("secret://key");
    expect(engine.deleteConnectionConfig).toHaveBeenCalledWith("secret://key");
    expect(engine.listPolicies).toHaveBeenCalledWith("uuid-1");
  });

  it("grantPolicy resolves secret ID and delegates", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const policy = await client.grantPolicy("secret://key", {
      principal_type: "agent",
      principal_id: "a1",
      permissions: ["read"],
    });

    expect(policy.id).toBe("p1");
    expect(engine.resolveSecretId).toHaveBeenCalledWith(
      "secret://key",
      undefined,
      AuditEventType.POLICY_GRANT,
    );
    expect(engine.grantPolicy).toHaveBeenCalledWith(
      {
        secretId: "uuid-1",
        principalType: "agent",
        principalId: "a1",
        permissions: ["read"],
        expiresAt: undefined,
      },
      "sdk-direct",
    );
  });

  it("revokePolicy hands the engine the secret id it resolved (REST parity)", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    await client.revokePolicy("secret://key", "p1");
    expect(engine.resolveSecretId).toHaveBeenCalledWith(
      "secret://key",
      undefined,
      AuditEventType.POLICY_REVOKE,
    );
    expect(engine.listPolicies).toHaveBeenCalledTimes(0);
    expect(engine.revokePolicy).toHaveBeenCalledWith("p1", undefined, "uuid-1");
  });

  it("revokePolicy refuses a policy belonging to another secret (IDOR guard)", async () => {
    const engine = createMockEngine();
    engine.revokePolicy.mockImplementation(() => {
      throw new VaultError(ErrorCode.POLICY_NOT_FOUND, "Policy not found: p1");
    });
    const client = new DirectClient(engine as never);

    await expect(client.revokePolicy("secret://key", "p1")).rejects.toMatchObject({
      code: "POLICY_NOT_FOUND",
    });
    expect(engine.listPolicies).toHaveBeenCalledTimes(0);
  });

  it("listPolicies resolves secret ID and delegates", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    await client.listPolicies("secret://key");
    expect(engine.resolveSecretId).toHaveBeenCalledWith("secret://key");
    expect(engine.listPolicies).toHaveBeenCalledWith("uuid-1");
  });

  it("queryAudit delegates to engine", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    await client.queryAudit({ limit: 10 });
    expect(engine.queryAudit).toHaveBeenCalledWith({ limit: 10 });
  });

  it("queryAudit hands excludeEventType to the engine in the options object, with no caller", async () => {
    const engine = createMockEngine();
    const client: VaultClient = new DirectClient(engine as never);

    await client.queryAudit({ excludeEventType: AuditEventType.VAULT_READ, limit: 10 });
    expect(engine.queryAudit.mock.calls).toStrictEqual([
      [{ excludeEventType: AuditEventType.VAULT_READ, limit: 10 }],
    ]);
  });

  describe("queryAudit on a real engine: the engine's door judges the options, a caller's visibleSecretIds kept", () => {
    let dir: string;
    let engine: VaultEngine;
    let client: VaultClient;

    beforeAll(async () => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-sdk-audit-"));
      engine = new VaultEngine({
        dbPath: join(dir, "vault.db"),
        sessionPath: join(dir, "session.json"),
      });
      await engine.initVault("password");
      client = new DirectClient(engine);
      for (const name of ["seen", "unseen"]) {
        await client.createSecret({ name, type: "api_key", value: new Uint8Array([1]) });
      }
    });

    afterAll(async () => {
      await engine.destroy();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    function rowCount(): number {
      const db = storeDbOf<{ prepare(sql: string): { get(): unknown } }>(engine);
      return (db.prepare("SELECT COUNT(*) AS count FROM audit_log").get() as { count: number })
        .count;
    }

    const LIMIT_REFUSAL = "limit must be a whole number of at least 1";
    const SECRET_ID_REFUSAL = "secretId must be a string";

    it.each<[string, AuditQueryOptions, string]>([
      ["a limit of 0", { limit: 0 }, LIMIT_REFUSAL],
      ["a limit of -1", { limit: -1 }, LIMIT_REFUSAL],
      ["a limit of 1.5", { limit: 1.5 }, LIMIT_REFUSAL],
      ['a limit of "5"', { limit: "5" as unknown as number }, LIMIT_REFUSAL],
      ["a limit of true", { limit: true as unknown as number }, LIMIT_REFUSAL],
      ["a limit of NaN", { limit: NaN }, LIMIT_REFUSAL],
      ["a limit of {}", { limit: {} as unknown as number }, LIMIT_REFUSAL],
      ["a secretId of true", { secretId: true as unknown as string }, SECRET_ID_REFUSAL],
      ["a secretId of 7", { secretId: 7 as unknown as string }, SECRET_ID_REFUSAL],
    ])(
      "%s is refused INVALID_INPUT with the engine's text, no row written",
      async (_case, options, text) => {
        const before = rowCount();

        const err = await expectVaultError(
          () => client.queryAudit(options),
          ErrorCode.INVALID_INPUT,
        );

        expect(err.message).toBe(text);
        expect(rowCount()).toBe(before);
      },
    );

    it("a caller's own visibleSecretIds restricts the page to that secret's rows and rows of no secret", async () => {
      const seen = await engine.resolveSecretId("secret://seen");
      const unseen = await engine.resolveSecretId("secret://unseen");

      const all = await client.queryAudit({});
      const page = await client.queryAudit({ visibleSecretIds: [seen] });

      expect(all.some((row) => row.secret_id === unseen)).toBe(true);
      expect(page.some((row) => row.secret_id === seen)).toBe(true);
      expect(page.some((row) => row.secret_id === null)).toBe(true);
      expect(page.filter((row) => row.secret_id !== null && row.secret_id !== seen)).toEqual([]);
    });
  });

  it("verifyAuditChain answers the engine's chain report without the tail, no anchor, through the VaultClient interface", async () => {
    const engine = createMockEngine();
    const client: VaultClient = new DirectClient(engine as never);

    await expect(client.verifyAuditChain()).resolves.toStrictEqual({
      valid: true,
      checked: 12,
      firstBrokenId: null,
    });

    expect(engine.verifyAuditChain.mock.calls).toStrictEqual([[]]);
  });

  it("verifyAuditChain answers a broken chain as the engine reports it, the tail dropped", async () => {
    const engine = createMockEngine();
    engine.verifyAuditChain.mockReturnValueOnce({
      valid: false,
      checked: 3,
      firstBrokenId: 4,
      tail: null,
    });
    const client: VaultClient = new DirectClient(engine as never);

    await expect(client.verifyAuditChain()).resolves.toStrictEqual({
      valid: false,
      checked: 3,
      firstBrokenId: 4,
    });
  });

  describe("agent governance", () => {
    it("registerAgent delegates to engine with no caller (trusted local path)", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const input = { name: "deploy-bot", description: "d", owner: "o" };
      const agent = await client.registerAgent(input);

      expect(agent.name).toBe("deploy-bot");
      expect(engine.registerAgent).toHaveBeenCalledWith(input);
    });

    it("listAgents delegates to engine with the default status", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.listAgents();
      expect(engine.listAgents).toHaveBeenCalledWith(undefined);
    });

    it("listAgents forwards an explicit status", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.listAgents("all");
      expect(engine.listAgents).toHaveBeenCalledWith("all");
    });

    it("getAgent delegates to engine", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const agent = await client.getAgent("deploy-bot");
      expect(agent.name).toBe("deploy-bot");
      expect(engine.getAgent).toHaveBeenCalledWith("deploy-bot");
    });

    it("updateAgent delegates to engine", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const input = { description: "updated" };
      const agent = await client.updateAgent("deploy-bot", input);
      expect(agent.description).toBe("updated");
      expect(engine.updateAgent).toHaveBeenCalledWith("deploy-bot", input);
    });

    it("deactivateAgent delegates to engine", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const result = await client.deactivateAgent("deploy-bot");
      expect(result).toEqual({ revoked_tokens: 2 });
      expect(engine.deactivateAgent).toHaveBeenCalledWith("deploy-bot");
    });

    it("activateAgent delegates to engine", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const agent = await client.activateAgent("deploy-bot");
      expect(agent.name).toBe("deploy-bot");
      expect(engine.activateAgent).toHaveBeenCalledWith("deploy-bot");
    });

    it("deleteAgent delegates to engine", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const result = await client.deleteAgent("deploy-bot");
      expect(result).toEqual({ revoked_tokens: 1, removed_grants: 3 });
      expect(engine.deleteAgent).toHaveBeenCalledWith("deploy-bot");
    });

    it("listAgentPolicies delegates to engine", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.listAgentPolicies("deploy-bot");
      expect(engine.listAgentPolicies).toHaveBeenCalledWith("deploy-bot");
    });

    it("setAgentPermissions resolves the handle and delegates with sdk-direct as createdBy", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const result = await client.setAgentPermissions("deploy-bot", "secret://key", {
        permissions: ["read"],
      });

      expect(result.gated_after).toBe(true);
      expect(engine.resolveSecretId).toHaveBeenCalledWith(
        "secret://key",
        undefined,
        AuditEventType.POLICY_GRANT,
      );
      expect(engine.setAgentPermissions).toHaveBeenCalledWith(
        "deploy-bot",
        "uuid-1",
        ["read"],
        undefined,
        "sdk-direct",
      );
    });

    it("setAgentPermissions forwards an explicit expiry", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.setAgentPermissions("deploy-bot", "secret://key", {
        permissions: ["read", "rotate"],
        expires_at: 5000,
      });

      expect(engine.setAgentPermissions).toHaveBeenCalledWith(
        "deploy-bot",
        "uuid-1",
        ["read", "rotate"],
        5000,
        "sdk-direct",
      );
    });

    it("passes no caller on any governance operation (trusted local path)", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.registerAgent({ name: "deploy-bot" });
      await client.listAgents();
      await client.getAgent("deploy-bot");
      await client.updateAgent("deploy-bot", {});
      await client.deactivateAgent("deploy-bot");
      await client.activateAgent("deploy-bot");
      await client.deleteAgent("deploy-bot");
      await client.listAgentPolicies("deploy-bot");
      await client.setAgentPermissions("deploy-bot", "secret://key", { permissions: [] });
      await client.listTokens();
      await client.revokeToken("jti-1");

      for (const fn of [
        engine.registerAgent,
        engine.listAgents,
        engine.getAgent,
        engine.updateAgent,
        engine.deactivateAgent,
        engine.activateAgent,
        engine.deleteAgent,
        engine.listAgentPolicies,
        engine.listIssuedTokens,
        engine.revokeToken,
      ]) {
        const call = fn.mock.calls[0] as unknown[];
        expect(call[call.length - 1]).not.toEqual(
          expect.objectContaining({ principal_type: expect.anything() }),
        );
      }
      // setAgentPermissions passes createdBy "sdk-direct" as its fifth
      // argument and no sixth (caller) argument at all.
      const setCall = engine.setAgentPermissions.mock.calls[0] as unknown[];
      expect(setCall).toHaveLength(5);
    });
  });

  describe("issued tokens", () => {
    it("listTokens delegates to engine with no options", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.listTokens();
      expect(engine.listIssuedTokens).toHaveBeenCalledWith({ agent: undefined, status: undefined });
    });

    it("listTokens forwards agent and status filters", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.listTokens({ agent: "deploy-bot", status: "active" });
      expect(engine.listIssuedTokens).toHaveBeenCalledWith({
        agent: "deploy-bot",
        status: "active",
      });
    });

    it("revokeToken delegates to engine with one argument", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.revokeToken("jti-1");
      expect(engine.revokeToken).toHaveBeenCalledWith("jti-1");
      const call = engine.revokeToken.mock.calls[0] as unknown[];
      expect(call).toHaveLength(1);
    });
  });

  describe("vault lock", () => {
    it("lockVault locks the engine on the trusted path, no caller, through the VaultClient interface", async () => {
      const engine = createMockEngine();
      // Through the interface: the member's presence on VaultClient is pinned at compile time.
      const client: VaultClient = new DirectClient(engine as never);

      await expect(client.lockVault()).resolves.toBeUndefined();

      expect(engine.lock).toHaveBeenCalledTimes(1);
      expect(engine.lock.mock.calls[0]).toEqual([]);
    });

    it("lockVault seals a real engine and erases its session file", async () => {
      const dir = mkdtempSync(join(tmpdir(), "harpoc-sdk-lock-"));
      const sessionPath = join(dir, "session.json");
      const engine = new VaultEngine({ dbPath: join(dir, "vault.db"), sessionPath });
      try {
        await engine.initVault("password");
        expect(existsSync(sessionPath)).toBe(true);
        const client = new DirectClient(engine);

        await client.lockVault();

        expect(engine.getState()).toBe(VaultState.SEALED);
        expect(existsSync(sessionPath)).toBe(false);
        await expectVaultError(() => client.listSecrets(), ErrorCode.VAULT_LOCKED);
      } finally {
        await engine.destroy();
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    });
  });

  it("getHealth returns state and version", async () => {
    const engine = createMockEngine();
    const client = new DirectClient(engine as never);

    const health = await client.getHealth();
    expect(health.state).toBe(VaultState.UNLOCKED);
    expect(health.version).toBe(HARPOC_VERSION);
  });

  it("getExpiringReport lists the active secrets inside the window beside the engine's two projections", async () => {
    const day = 24 * 60 * 60 * 1000;
    const row = {
      type: "api_key",
      project: null,
      version: 1,
      createdAt: 1000,
      updatedAt: 1000,
      rotatedAt: null,
    };
    const soon = { ...row, handle: "secret://soon", name: "soon", status: "active" };
    const later = { ...row, handle: "secret://later", name: "later", status: "active" };
    const gone = { ...row, handle: "secret://gone", name: "gone", status: "revoked" };
    const oauth = [
      {
        handle: "secret://gh",
        name: "gh",
        project: null,
        provider: "github",
        access_token_expires_at: 1,
        has_refresh_token: true,
        refresh_status: "expiring_soon",
      },
    ];
    const now = Date.now();
    const engine = {
      ...createMockEngine(),
      listSecrets: vi.fn().mockReturnValue([
        { ...soon, expiresAt: now + 2 * day },
        { ...later, expiresAt: now + 30 * day },
        { ...gone, expiresAt: now + day },
      ]),
      getExpiringOAuthTokenStatuses: vi.fn().mockReturnValue(oauth),
      getExpiringCertificateStatuses: vi.fn().mockReturnValue([]),
    };
    const client: VaultClient = new DirectClient(engine as never);

    await expect(client.getExpiringReport()).resolves.toEqual({
      expiring: [{ ...soon, expiresAt: now + 2 * day }],
      oauth_refresh_needed: oauth,
      certificates_nearing_renewal: [],
    });
    expect(engine.listSecrets).toHaveBeenCalledWith();
    expect(engine.getExpiringOAuthTokenStatuses).toHaveBeenCalledWith(60 * 60 * 1000);
    expect(engine.getExpiringCertificateStatuses).toHaveBeenCalledWith();
  });

  it.each([0, 366, 1.5])(
    "getExpiringReport refuses a %j-day window INVALID_INPUT, as the route does",
    async (days) => {
      const client: VaultClient = new DirectClient(createMockEngine() as never);
      await expectVaultError(() => client.getExpiringReport(days), ErrorCode.INVALID_INPUT);
    },
  );

  describe("oauth flows (injected manager)", () => {
    it("startOAuthFlow authorization_code returns the deferred start's auth URL", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      const result = await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "authorization_code",
        client_id: "cid",
      });

      expect(result.handle).toBe("secret://ac");
      expect(result.status).toBe("pending_authorization");
      expect(result.auth_url).toBe("https://github.com/login/oauth/authorize?client_id=cid");
      expect(result.message).toContain("auth_url");
      expect(oauthManager.startAuthorizationCodeDeferred).toHaveBeenCalledTimes(1);
    });

    it("the pending message points at a reachable completion signal", async () => {
      // refresh_status "ok" is unreachable for providers that issue no
      // refresh token; has_access_token flips on every successful flow.
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      const result = await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "authorization_code",
        client_id: "cid",
      });

      expect(result.message).toContain("has_access_token");
      expect(result.message).not.toContain("refresh_status");
    });

    // Parity with the REST route: the background browser leg's promise and
    // the internal secret ID are the host's, not the caller's.
    it("startOAuthFlow authorization_code exposes neither completion nor secretId", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      const result = await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "authorization_code",
        client_id: "cid",
      });

      expect("completion" in result).toBe(false);
      expect("secretId" in result).toBe(false);
      expect(Object.keys(result).sort()).toEqual(["auth_url", "handle", "message", "status"]);
    });

    it("startOAuthFlow device_code carries the user code but no completion", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      const result = await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "device_code",
        client_id: "cid",
      });

      expect(result.user_code).toBe("ABCD-1234");
      expect(result.auth_url).toBe("https://github.com/login/device");
      expect("completion" in result).toBe(false);
    });

    it("startOAuthFlow client_credentials returns the authorized projection", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      const result = await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "client_credentials",
        client_id: "cid",
        client_secret: "csec",
      });

      expect(result).toEqual({
        handle: "secret://cc",
        status: "authorized",
        message: "Client credentials flow completed for github",
      });
    });

    it("startOAuthFlow refuses client_credentials without a client secret", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      await expect(
        client.startOAuthFlow({
          name: "gh",
          provider: "github",
          grant_type: "client_credentials",
          client_id: "cid",
        }),
      ).rejects.toMatchObject({
        code: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: expect.stringContaining("client_secret is required"),
      });
      expect(oauthManager.startClientCredentials).toHaveBeenCalledTimes(0);
    });

    it("startOAuthFlow passes the project but no caller (trusted local path)", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "authorization_code",
        client_id: "cid",
        project: "proj",
      });

      const call = oauthManager.startAuthorizationCodeDeferred.mock.calls[0] as unknown[];
      expect(call[0]).toBe("gh");
      expect(call[2]).toBe("proj");
      expect(call[3]).toBeUndefined();
    });

    it.each([
      ["authorization_code", "startAuthorizationCodeDeferred"],
      ["device_code", "startDeviceCode"],
      ["client_credentials", "startClientCredentials"],
    ] as const)(
      "startOAuthFlow %s hands pq_key_exchange to the manager",
      async (grant_type, start) => {
        const oauthManager = createFakeOAuthManager();
        const client = new DirectClient(createMockEngine() as never, {
          oauthManager: oauthManager as never,
        });

        await client.startOAuthFlow({
          name: "gh",
          provider: "github",
          grant_type,
          client_id: "cid",
          client_secret: "csec",
          pq_key_exchange: true,
        });

        expect(oauthManager[start]).toHaveBeenCalledTimes(1);
        expect((oauthManager[start].mock.calls[0] as unknown[])[1]).toMatchObject({
          pq_key_exchange: true,
        });
      },
    );

    it("getOAuthStatus resolves the handle and passes no caller", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const status = await client.getOAuthStatus("secret://gh");

      expect(status.refresh_status).toBe("ok");
      expect(engine.resolveSecretId).toHaveBeenCalledWith("secret://gh");
      expect(engine.getOAuthTokenStatus).toHaveBeenCalledWith("uuid-1");
    });

    it("refreshOAuthToken resolves the handle and returns the new expiry", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      expect(await client.refreshOAuthToken("secret://gh")).toBe(9999);
      expect(engine.resolveSecretId).toHaveBeenCalledWith(
        "secret://gh",
        undefined,
        AuditEventType.OAUTH_REFRESH,
      );
      expect(engine.refreshOAuthToken).toHaveBeenCalledWith("uuid-1");
    });

    // RestClient pins the same null arm (a provider that issues no expiry);
    // without this the direct mode could coerce it to a number and the two
    // client modes would disagree on what "no expiry" looks like.
    it("refreshOAuthToken returns null when the engine reports no expiry", async () => {
      const engine = createMockEngine();
      engine.refreshOAuthToken.mockResolvedValueOnce(null);
      const client = new DirectClient(engine as never);

      expect(await client.refreshOAuthToken("secret://gh")).toBeNull();
    });
  });

  describe("close()", () => {
    it("cancels the injected manager's pending flows", () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      client.close();

      expect(oauthManager.cancelPendingFlows).toHaveBeenCalledTimes(1);
    });

    it("is a no-op before any OAuth use", () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      expect(() => client.close()).not.toThrow();
    });

    it("a background flow failure reaches options.onBackgroundFlowError through the lazily built manager", async () => {
      // End-to-end through the real OAuthManager: an error under the flow's
      // state fails the background leg without any outbound network.
      // Without the option seam the manager's internal .catch swallows it and
      // the secret stays PENDING with no signal. An abort from close() is
      // deliberately NOT routed here (expected cancellation, filtered by the
      // manager) — only genuine failures reach the handler.
      const events: Array<{ secretId: string; err: unknown }> = [];
      const auditOAuthFlowFailure = vi.fn();
      const engine = Object.assign(createMockEngine(), {
        createOAuthSecret: vi
          .fn()
          .mockResolvedValue({ handle: "secret://gh", secretId: "uuid-gh", flowMark: "mark-1" }),
        assertFlowPending: vi.fn(),
        auditOAuthFlowFailure,
      });
      const client = new DirectClient(engine as never, {
        onBackgroundFlowError: (secretId: string, err: unknown) => events.push({ secretId, err }),
      });
      let hits = 0;
      const stub = createServer((_req, res) => {
        hits += 1;
        res.writeHead(500).end();
      });
      await new Promise<void>((resolve) => stub.listen(0, "127.0.0.1", resolve));
      const { port } = stub.address() as AddressInfo;

      try {
        const result = await client.startOAuthFlow({
          name: "gh",
          provider: "custom",
          grant_type: "authorization_code",
          client_id: "cid",
          auth_endpoint: "https://auth.example.test/authorize",
          token_endpoint: `http://127.0.0.1:${port}/token`,
        });
        expect(result.status).toBe("pending_authorization");

        const params = new URL(result.auth_url as string).searchParams;
        const res = await fetch(
          `${params.get("redirect_uri")}?error=access_denied&state=${params.get("state")}`,
        );
        expect(res.status).toBe(400);

        await vi.waitFor(() => expect(events).toHaveLength(1));
        expect(events[0]?.secretId).toBe("uuid-gh");
        expect(events[0]?.err).toBeInstanceOf(VaultError);
        expect(events[0]?.err).toMatchObject({
          code: ErrorCode.OAUTH_FLOW_FAILED,
          message: "OAuth flow failed: the authorization server answered access_denied",
        });
        expect(auditOAuthFlowFailure.mock.calls).toEqual([["uuid-gh", "callback", events[0]?.err]]);
        expect(hits).toBe(0);
      } finally {
        client.close();
        stub.close();
      }
    });

    it("the default onBackgroundFlowError writes a fixed line, never the error's own text", async () => {
      const client = new DirectClient(createMockEngine() as never);
      const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
      try {
        // The default is handed to the lazily built manager; no public method calls it.
        const internals = client as never as { loadOAuthManager(): Promise<unknown> };
        const manager = (await internals.loadOAuthManager()) as {
          onBackgroundFlowError?: (secretId: string, err: unknown) => void;
        };
        manager.onBackgroundFlowError?.("uuid-gh", new Error(MARKER));

        const [line] = write.mock.calls.map(([chunk]) => chunk);
        expectAbsent(line, MARKER, "the line");
        expect(write.mock.calls).toEqual([
          ["[harpoc] OAuth background flow failed (uuid-gh): the flow failed unexpectedly\n"],
        ]);
      } finally {
        write.mockRestore();
        client.close();
      }
    });

    // RED before startOAuthFlow's post-import re-check. With the manager
    // injected, the loader resolves on a warm client without ever yielding to
    // a close(): the close() below lands in the loader's own await, after the
    // loader's check has already passed, so only the re-check after the peer
    // import can see it — and without that re-check an auth-code start binds a
    // callback socket on a client the embedder has already shut down. The pin
    // depends on that order: with the import above the loader, the loader's
    // check would refuse instead and the row would pass vacuously; there is no
    // ordering-free way to observe the window.
    it("startOAuthFlow racing close() on a warm client starts no flow", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });

      const pending = client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "authorization_code",
        client_id: "cid",
      });
      pending.catch(() => {});
      client.close();

      await expect(pending).rejects.toMatchObject({
        code: ErrorCode.INVALID_INPUT,
        message: "DirectClient is closed",
      });
      expect(oauthManager.startAuthorizationCodeDeferred).toHaveBeenCalledTimes(0);
      expect(oauthManager.startDeviceCode).toHaveBeenCalledTimes(0);
      expect(oauthManager.startClientCredentials).toHaveBeenCalledTimes(0);
    });

    // RED with the closed check below the injected-instance return: the rule
    // covers a manager handed in through DirectClientOptions exactly as it
    // covers one the client built for itself.
    it("refuses an injected OAuth manager after close()", async () => {
      const engine = createMockEngine();
      const oauthManager = createFakeOAuthManager();
      const client = new DirectClient(engine as never, { oauthManager: oauthManager as never });
      const internals = client as never as { loadOAuthManager(): Promise<unknown> };

      client.close();

      await expect(internals.loadOAuthManager()).rejects.toMatchObject({
        code: ErrorCode.INVALID_INPUT,
        message: "DirectClient is closed",
      });
    });

    it("refuses an injected CertManager after close()", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });
      const internals = client as never as { loadCertManager(): Promise<unknown> };

      client.close();

      await expect(internals.loadCertManager()).rejects.toMatchObject({
        code: ErrorCode.INVALID_INPUT,
        message: "DirectClient is closed",
      });
    });
  });

  describe("certificates (injected manager)", () => {
    it("importCertificate maps the wire shape to the manager input", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      const ref = await client.importCertificate("web", {
        private_key_pem: PLAIN_KEY_PEM,
        certificate_pem: LEAF_PEM,
        chain_pem: undefined,
        project: "proj",
        auto_renew: true,
        renew_before_days: 14,
      });

      expect(ref).toEqual({ handle: "secret://web", secretId: "uuid-web" });
      expect(certManager.importCertificate).toHaveBeenCalledWith("web", {
        privateKeyPem: PLAIN_KEY_PEM,
        certificatePem: LEAF_PEM,
        chainPem: undefined,
        project: "proj",
        autoRenew: true,
        renewBeforeDays: 14,
      });
    });

    it("importCertificate hands the engine the parsed defaults (false / 30)", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await client.importCertificate("web", {
        private_key_pem: PLAIN_KEY_PEM,
        certificate_pem: LEAF_PEM,
      });

      expect(certManager.importCertificate).toHaveBeenCalledWith("web", {
        privateKeyPem: PLAIN_KEY_PEM,
        certificatePem: LEAF_PEM,
        chainPem: undefined,
        project: undefined,
        autoRenew: false,
        renewBeforeDays: 30,
      });
    });

    it("importCertificate refuses a passphrase-protected key before the manager runs", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.importCertificate("web", {
          private_key_pem: ENCRYPTED_KEY_PEM,
          certificate_pem: LEAF_PEM,
        }),
      ).rejects.toMatchObject({
        code: ErrorCode.ENCRYPTED_KEY_UNSUPPORTED,
        message: ENCRYPTED_KEY_IMPORT_REFUSAL,
      });
      expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("importCertificate refuses a missing private_key_pem with SCHEMA_VALIDATION_ERROR, not a TypeError", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.importCertificate("web", { certificate_pem: LEAF_PEM } as never),
      ).rejects.toMatchObject({ code: ErrorCode.SCHEMA_VALIDATION_ERROR });
      expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("importCertificate refuses a missing certificate_pem with SCHEMA_VALIDATION_ERROR, not a TypeError", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.importCertificate("web", { private_key_pem: PLAIN_KEY_PEM } as never),
      ).rejects.toMatchObject({ code: ErrorCode.SCHEMA_VALIDATION_ERROR });
      expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("generateCsr maps subject/bits/curve onto the manager input and strips secretId", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      const result = await client.generateCsr("web", {
        subject: "web.example.com",
        sans: ["www.example.com"],
        algorithm: "rsa",
        bits: 4096,
        project: "proj",
      });

      expect(result).toEqual({
        handle: "secret://web",
        csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nr\n-----END CERTIFICATE REQUEST-----",
      });
      expect(certManager.generateCsr).toHaveBeenCalledWith("web", {
        commonName: "web.example.com",
        sans: ["www.example.com"],
        algorithm: "rsa",
        modulusLength: 4096,
        namedCurve: undefined,
        project: "proj",
      });
    });

    it("generateCsr refuses bits without algorithm rsa, without reaching the manager", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.generateCsr("web", { subject: "web.example.com", bits: 4096 }),
      ).rejects.toMatchObject({
        code: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: expect.stringContaining('bits applies only to algorithm "rsa"'),
      });
      expect(certManager.generateCsr).toHaveBeenCalledTimes(0);
    });

    it("generateCsr refuses curve with algorithm rsa, without reaching the manager", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.generateCsr("web", {
          subject: "web.example.com",
          algorithm: "rsa",
          curve: "P-384",
        }),
      ).rejects.toMatchObject({
        code: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: expect.stringContaining('curve applies only to algorithm "ec"'),
      });
      expect(certManager.generateCsr).toHaveBeenCalledTimes(0);
    });

    it("generateCsr accepts the satisfied rsa/bits pairing", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      const result = await client.generateCsr("web", {
        subject: "web.example.com",
        algorithm: "rsa",
        bits: 4096,
      });

      expect(result.handle).toBe("secret://web");
      expect(certManager.generateCsr).toHaveBeenCalledWith(
        "web",
        expect.objectContaining({ algorithm: "rsa", modulusLength: 4096 }),
      );
    });

    it("generateCsr: a request without an algorithm passes none on", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await client.generateCsr("web", { subject: "web.example.com", curve: "P-256" });

      expect(certManager.generateCsr).toHaveBeenCalledTimes(1);
      expect(certManager.generateCsr.mock.calls[0]?.[1]).toMatchObject({
        algorithm: undefined,
        namedCurve: "P-256",
      });
    });

    it("generateCsr: parameter_set reaches the manager as parameterSet", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await client.generateCsr("web", {
        subject: "web.example.com",
        algorithm: "ml-dsa",
        parameter_set: 87,
      });

      expect(certManager.generateCsr).toHaveBeenCalledWith("web", {
        commonName: "web.example.com",
        algorithm: "ml-dsa",
        parameterSet: 87,
      });
    });

    it("renewCertificate resolves the handle and calls the manager with the id alone", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, {
        certManager: certManager as never,
      });

      const status = await client.renewCertificate("secret://web");

      expect(status.renewal_status).toBe("ok");
      expect(engine.resolveSecretId).toHaveBeenCalledWith(
        "secret://web",
        undefined,
        AuditEventType.CERT_RENEW,
      );
      expect(certManager.renewCertificate).toHaveBeenCalledWith("uuid-1");
    });

    it("getCertificateStatus resolves the handle and passes no caller", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const status = await client.getCertificateStatus("secret://web");

      expect(status.subject).toBe("CN=web.example.com");
      expect(engine.resolveSecretId).toHaveBeenCalledWith("secret://web");
      expect(engine.getCertificateStatus).toHaveBeenCalledWith("uuid-1");
    });

    // The attach step — the engine's
    // updateCertificate as a non-renewal (a cert.issue row), no caller on the
    // trusted local path, the body schema-gated before the engine is reached.
    it("attachCertificate resolves the handle, attaches as a non-renewal and returns the status", async () => {
      const engine = createMockEngine();
      // Through the interface: the member's presence on VaultClient is pinned at compile time.
      const client: VaultClient = new DirectClient(engine as never);

      const status = await client.attachCertificate("secret://web", {
        certificate_pem: LEAF_PEM,
        chain_pem: CHAIN_PEM,
      });

      expect(engine.resolveSecretId).toHaveBeenCalledWith(
        "secret://web",
        undefined,
        AuditEventType.CERT_ISSUE,
      );
      expect(engine.updateCertificate).toHaveBeenCalledWith("uuid-1", LEAF_PEM, CHAIN_PEM, {
        renewed: false,
        handle: "secret://web",
      });
      expect(engine.getCertificateStatus).toHaveBeenCalledWith("uuid-1");
      expect(status).toEqual(engine.getCertificateStatus.mock.results[0]?.value);
    });

    it("attachCertificate forwards an absent chain as undefined", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      await client.attachCertificate("secret://web", { certificate_pem: LEAF_PEM });

      expect(engine.updateCertificate).toHaveBeenCalledWith("uuid-1", LEAF_PEM, undefined, {
        renewed: false,
        handle: "secret://web",
      });
    });

    it("attachCertificate refuses a non-PEM certificate before any engine call", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const error = await expectVaultError(
        () => client.attachCertificate("secret://web", { certificate_pem: "not a certificate" }),
        ErrorCode.SCHEMA_VALIDATION_ERROR,
      );
      expect(error.message).toBe("certificate_pem: Value must be PEM-encoded");
      expect(engine.resolveSecretId).toHaveBeenCalledTimes(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });

    it("attachCertificate refuses a stray key — the body is strict — before any engine call", async () => {
      const engine = createMockEngine();
      const client = new DirectClient(engine as never);

      const error = await expectVaultError(
        () =>
          client.attachCertificate("secret://web", {
            certificate_pem: LEAF_PEM,
            private_key_pem: PLAIN_KEY_PEM,
          } as never),
        ErrorCode.SCHEMA_VALIDATION_ERROR,
      );
      expect(error.message).toBe('<root>: Unrecognized key: "private_key_pem"');
      expect(engine.resolveSecretId).toHaveBeenCalledTimes(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });

    it("importCertificate names the missing field the way the REST route does", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.importCertificate("web", { certificate_pem: LEAF_PEM } as never),
      ).rejects.toMatchObject({
        code: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: "private_key_pem: Invalid input: expected string, received undefined",
      });
    });

    it("importCertificate names every missing field, path-prefixed and semicolon-joined", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(client.importCertificate("web", {} as never)).rejects.toMatchObject({
        message:
          "private_key_pem: Invalid input: expected string, received undefined; certificate_pem: Invalid input: expected string, received undefined",
      });
    });

    it("generateCsr renders an enum refusal value-free with the shared wording", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.generateCsr("web", { subject: "CN=web", algorithm: "dsa" } as never),
      ).rejects.toMatchObject({
        code: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: "algorithm: must be one of rsa, ec, ml-dsa",
      });
    });

    it("generateCsr prefixes the pairing refusal with its path", async () => {
      const engine = createMockEngine();
      const certManager = createFakeCertManager();
      const client = new DirectClient(engine as never, { certManager: certManager as never });

      await expect(
        client.generateCsr("web", { subject: "CN=web", algorithm: "ec", bits: 4096 } as never),
      ).rejects.toMatchObject({ message: 'bits: bits applies only to algorithm "rsa"' });
    });
  });

  describe("error propagation", () => {
    it("propagates VAULT_LOCKED from engine", async () => {
      const engine = createMockEngine();
      engine.listSecrets.mockImplementation(() => {
        throw VaultError.vaultLocked();
      });
      const client = new DirectClient(engine as never);

      await expect(client.listSecrets()).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }),
      );
    });

    it("propagates SECRET_NOT_FOUND from engine", async () => {
      const engine = createMockEngine();
      engine.getSecretInfo.mockRejectedValue(VaultError.secretNotFound("missing"));
      const client = new DirectClient(engine as never);

      await expect(client.getSecretInfo("secret://missing")).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.SECRET_NOT_FOUND }),
      );
    });

    it("propagates ACCESS_DENIED from engine", async () => {
      const engine = createMockEngine();
      engine.getSecretValue.mockRejectedValue(VaultError.accessDenied("no permission"));
      const client = new DirectClient(engine as never);

      await expect(client.getSecretValue("secret://key")).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.ACCESS_DENIED }),
      );
    });
  });
});
