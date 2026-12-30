import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  AuditEventType,
  ErrorCode,
  Permission,
  PrincipalType,
  SecretType,
  VaultState,
} from "@harpoc/shared";
import { VaultEngine } from "@harpoc/core";
import type { SecretInfo, DecryptedAuditEvent } from "@harpoc/core";
import { expectVaultError, registerAgents } from "@harpoc/test-utils";
import { retireTemplate, vaultCopy, vaultTemplate } from "../__fixtures__/vault-template.js";
import type { VaultCopy, VaultTemplate } from "../__fixtures__/vault-template.js";
import { resolveSecretId } from "../utils/vault-loader.js";

/**
 * These tests exercise VaultEngine directly — the same operations the CLI commands perform.
 * They validate the programmatic layer that every CLI command delegates to.
 */

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;
const opened: VaultEngine[] = [];
const TEST_PASSWORD = "test-password-123";

let template: VaultTemplate;
let copy: VaultCopy | undefined;

function openEngine(): VaultEngine {
  const built = new VaultEngine({ dbPath, sessionPath });
  opened.push(built);
  return built;
}

async function openCopy(): Promise<void> {
  copy = await vaultCopy(template, join(tempDir, "copy"));
  ({ engine, dbPath, sessionPath } = copy);
  opened.push(engine);
}

beforeAll(async () => {
  template = await vaultTemplate(TEST_PASSWORD);
}, 120_000);

afterAll(() => {
  retireTemplate(template);
}, 30_000);

beforeEach(async () => {
  copy = undefined;
  tempDir = join(tmpdir(), `harpoc-cli-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = openEngine();
});

afterEach(async () => {
  for (const built of opened.splice(0)) await built.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  copy?.sessionWarnings.check();
});

describe("VaultEngine.initVault", () => {
  it("creates a new vault", async () => {
    const { vaultId } = await engine.initVault(TEST_PASSWORD);
    expect(vaultId).toBeTruthy();
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
  });
});

describe("VaultEngine.unlock and lock, the lockout included", () => {
  it("unlocks and locks a vault", async () => {
    await engine.initVault(TEST_PASSWORD);
    await engine.lock();
    expect(engine.getState()).toBe(VaultState.SEALED);

    const engine2 = openEngine();
    await engine2.unlock(TEST_PASSWORD);
    expect(engine2.getState()).toBe(VaultState.UNLOCKED);
    await engine2.lock();
    expect(engine2.getState()).toBe(VaultState.SEALED);
    await engine2.destroy();
  });

  it("rejects wrong password", async () => {
    await engine.initVault(TEST_PASSWORD);
    await engine.lock();

    const engine2 = openEngine();
    await expectVaultError(() => engine2.unlock("wrong-password"), ErrorCode.INVALID_PASSWORD);
    await engine2.destroy();
  });

  // Six derivations on the real 2 GiB Argon2id, an init and five unlocks (the sixth unlock is refused
  // before it derives), so the budget is 120 s.
  it("handles lockout after too many failed attempts", async () => {
    await engine.initVault(TEST_PASSWORD);
    await engine.lock();

    for (let i = 0; i < 5; i++) {
      const eng = openEngine();
      await expectVaultError(() => eng.unlock("wrong-pass"), ErrorCode.INVALID_PASSWORD);
      await eng.destroy();
    }

    const eng = openEngine();
    await expectVaultError(() => eng.unlock("wrong-pass"), ErrorCode.LOCKOUT_ACTIVE);
    await eng.destroy();
  }, 120_000);
});

describe("VaultEngine.loadSession", () => {
  it("loads session after init", async () => {
    await engine.initVault(TEST_PASSWORD);
    await engine.destroy();

    const engine2 = openEngine();
    const loaded = await engine2.loadSession();
    expect(loaded).toBe(true);
    expect(engine2.getState()).toBe(VaultState.UNLOCKED);
    await engine2.destroy();
  });

  it("returns false when no session exists", async () => {
    await engine.initVault(TEST_PASSWORD);
    await engine.lock();

    const engine2 = openEngine();
    const loaded = await engine2.loadSession();
    expect(loaded).toBe(false);
    await engine2.destroy();
  });
});

describe("VaultEngine.createSecret, getSecretInfo, getSecretValue and listSecrets", () => {
  beforeEach(async () => {
    await openCopy();
  });

  it("creates a secret with value", async () => {
    const result = await engine.createSecret({
      name: "my-api-key",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("sk-123456"),
    });
    expect(result.handle).toBe("secret://my-api-key");
    expect(result.status).toBe("created");
  });

  it("creates a secret in a project", async () => {
    const result = await engine.createSecret({
      name: "prod-key",
      type: SecretType.API_KEY,
      project: "myproject",
      value: new TextEncoder().encode("sk-prod"),
    });
    expect(result.handle).toBe("secret://myproject/prod-key");
  });

  it("retrieves secret info", async () => {
    await engine.createSecret({
      name: "info-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("test-value"),
    });

    const info: SecretInfo = await engine.getSecretInfo("secret://info-test");
    expect(info.name).toBe("info-test");
    expect(info.type).toBe(SecretType.API_KEY);
    expect(info.status).toBe("active");
    expect(info.version).toBe(1);
  });

  it("retrieves secret value", async () => {
    await engine.createSecret({
      name: "value-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("my-secret-value"),
    });

    const value = await engine.getSecretValue("secret://value-test");
    expect(new TextDecoder().decode(value)).toBe("my-secret-value");
  });

  it("lists secrets", async () => {
    await engine.createSecret({
      name: "list-a",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("a"),
    });
    await engine.createSecret({
      name: "list-b",
      type: SecretType.CERTIFICATE,
      project: "proj",
      value: new TextEncoder().encode("b"),
    });

    const all = engine.listSecrets();
    expect(all.length).toBe(2);

    const filtered = engine.listSecrets("proj");
    expect(filtered.length).toBe(1);
    const firstFiltered = filtered[0];
    expect(firstFiltered).toBeDefined();
    expect(firstFiltered?.name).toBe("list-b");
  });

  it("rejects duplicate secret names", async () => {
    await engine.createSecret({
      name: "dup-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("first"),
    });

    await expectVaultError(
      () =>
        engine.createSecret({
          name: "dup-test",
          type: SecretType.API_KEY,
          value: new TextEncoder().encode("second"),
        }),
      ErrorCode.DUPLICATE_SECRET,
    );
  });
});

describe("VaultEngine.rotateSecret", () => {
  beforeEach(async () => {
    await openCopy();
  });

  it("rotates a secret value", async () => {
    await engine.createSecret({
      name: "rotate-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("old-value"),
    });

    await engine.rotateSecret("secret://rotate-test", new TextEncoder().encode("new-value"));

    const value = await engine.getSecretValue("secret://rotate-test");
    expect(new TextDecoder().decode(value)).toBe("new-value");

    const info = await engine.getSecretInfo("secret://rotate-test");
    expect(info.version).toBe(2);
  });
});

describe("VaultEngine.revokeSecret", () => {
  beforeEach(async () => {
    await openCopy();
  });

  it("revokes a secret", async () => {
    await engine.createSecret({
      name: "delete-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("val"),
    });

    await engine.revokeSecret("secret://delete-test");

    const info = await engine.getSecretInfo("secret://delete-test");
    expect(info.status).toBe("revoked");
  });
});

describe("VaultEngine MCP server config and an unconfigured mcp use", () => {
  beforeEach(async () => {
    await openCopy();
    await engine.createSecret({
      name: "mcp-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("val"),
    });
  });

  it("sets, shows and deletes an MCP server config", async () => {
    await engine.setMcpServerConfig("secret://mcp-test", {
      server_name: "github-mcp",
      transport: "stdio",
      protocol: "2025-11-25",
      command: "node",
      args: ["server.js"],
      env_var: "GITHUB_TOKEN",
    });

    const config = await engine.getMcpServerConfig("secret://mcp-test");
    expect(config?.server_name).toBe("github-mcp");
    expect(config?.transport).toBe("stdio");

    expect(await engine.deleteMcpServerConfig("secret://mcp-test")).toBe(true);
    expect(await engine.getMcpServerConfig("secret://mcp-test")).toBeUndefined();
  });

  it("rejects an mcp use without a configured server", async () => {
    await expect(
      engine.useSecret("secret://mcp-test", { type: "mcp", server: "github-mcp", tool: "x" }),
    ).rejects.toMatchObject({ code: ErrorCode.MCP_SERVER_NOT_CONFIGURED });
  });
});

describe("VaultEngine.queryAudit", () => {
  beforeEach(async ({ task }) => {
    if (task.meta.ownVault) await engine.initVault(TEST_PASSWORD);
    else await openCopy();
  });

  // It asserts the vault.unlock row, which on a copy is the template's.
  it("queries audit events", { meta: { ownVault: true } }, async () => {
    await engine.createSecret({
      name: "audit-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("val"),
    });

    const events: DecryptedAuditEvent[] = engine.queryAudit();
    // At least vault.unlock + secret.create
    expect(events.length).toBeGreaterThanOrEqual(2);

    const types = events.map((e) => e.event_type);
    expect(types).toContain(AuditEventType.VAULT_UNLOCK);
    expect(types).toContain(AuditEventType.SECRET_CREATE);
  });

  it("filters by event type", async () => {
    await engine.createSecret({
      name: "audit-filter",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("val"),
    });

    await engine.getSecretValue("secret://audit-filter");

    const unfiltered = engine.queryAudit().map((e) => e.event_type);
    expect(unfiltered).toContain(AuditEventType.SECRET_READ);

    const events = engine.queryAudit({ eventType: AuditEventType.SECRET_CREATE });
    expect(events.map((e) => e.event_type)).toEqual([AuditEventType.SECRET_CREATE]);
  });
});

describe("VaultEngine.createToken, verifyToken and revokeToken", () => {
  beforeEach(async () => {
    await openCopy();
    registerAgents(engine, "test-agent", "my-bot", "revoke-test");
  });

  it("creates a scoped JWT token", () => {
    const token = engine.createToken("test-agent", [Permission.USE, Permission.LIST]);
    expect(token).toBeTruthy();
    expect(token.split(".").length).toBe(3);
  });

  it("verifies a valid token", () => {
    const token = engine.createToken("test-agent", [Permission.USE, Permission.LIST], 60000);
    const payload = engine.verifyToken(token);
    expect(payload.sub).toBe("test-agent");
    expect(payload.scope).toEqual([Permission.USE, Permission.LIST]);
  });

  it("creates token with agent subject", () => {
    const token = engine.createToken("my-bot", [Permission.USE], 3600000);
    const payload = engine.verifyToken(token);
    expect(payload.sub).toBe("my-bot");
  });

  it("revokes a token", async () => {
    const token = engine.createToken("revoke-test", [Permission.USE]);
    const payload = engine.verifyToken(token);

    engine.revokeToken(payload.jti);

    await expectVaultError(() => engine.verifyToken(token), ErrorCode.TOKEN_REVOKED);
  });
});

describe("VaultEngine.grantPolicy, listPolicies and revokePolicy", () => {
  beforeEach(async () => {
    await openCopy();
    registerAgents(engine, "claude-agent");
  });

  it("grants, lists, and revokes a policy", async () => {
    const secret = await engine.createSecret({
      name: "policy-test",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("val"),
    });

    // Resolve the handle to get the internal secret UUID
    const secretId = await resolveSecretId(engine, secret.handle);

    const policy = engine.grantPolicy(
      {
        secretId,
        principalType: PrincipalType.AGENT,
        principalId: "claude-agent",
        permissions: [Permission.USE, Permission.LIST],
      },
      "cli-user",
    );
    expect(policy.id).toBeTruthy();
    expect(policy.principal_id).toBe("claude-agent");

    const policies = engine.listPolicies(secretId);
    expect(policies.length).toBeGreaterThanOrEqual(1);

    engine.revokePolicy(policy.id);
    const afterRevoke = engine.listPolicies(secretId);
    expect(afterRevoke.find((p) => p.id === policy.id)).toBeUndefined();
  });
});

describe("VaultEngine full lifecycle", () => {
  // An init and an unlock on the real 2 GiB Argon2id, so the budget is 120 s.
  it("init → unlock → set → list → get → rotate → audit → lock", async () => {
    // 1. Init
    const { vaultId } = await engine.initVault(TEST_PASSWORD);
    expect(vaultId).toBeTruthy();

    // 2. Lock and re-unlock
    await engine.lock();
    const engine2 = openEngine();
    await engine2.unlock(TEST_PASSWORD);

    // 3. Set secret
    const created = await engine2.createSecret({
      name: "integration-key",
      type: SecretType.API_KEY,
      value: new TextEncoder().encode("initial-value"),
    });
    expect(created.handle).toBe("secret://integration-key");

    // 4. List
    const list = engine2.listSecrets();
    expect(list.length).toBe(1);
    const firstSecret = list[0];
    expect(firstSecret).toBeDefined();
    expect(firstSecret?.name).toBe("integration-key");

    // 5. Get
    const info = await engine2.getSecretInfo("secret://integration-key");
    expect(info.status).toBe("active");
    const value = await engine2.getSecretValue("secret://integration-key");
    expect(new TextDecoder().decode(value)).toBe("initial-value");

    // 6. Rotate
    await engine2.rotateSecret(
      "secret://integration-key",
      new TextEncoder().encode("rotated-value"),
    );
    const rotatedVal = await engine2.getSecretValue("secret://integration-key");
    expect(new TextDecoder().decode(rotatedVal)).toBe("rotated-value");
    const rotatedInfo = await engine2.getSecretInfo("secret://integration-key");
    expect(rotatedInfo.version).toBe(2);

    // 7. Audit
    const events = engine2.queryAudit();
    expect(events.length).toBeGreaterThanOrEqual(4);
    const eventTypes = events.map((e) => e.event_type);
    expect(eventTypes).toContain(AuditEventType.VAULT_UNLOCK);
    expect(eventTypes).toContain(AuditEventType.SECRET_CREATE);
    expect(eventTypes).toContain(AuditEventType.SECRET_READ);
    expect(eventTypes).toContain(AuditEventType.SECRET_ROTATE);

    // 8. Lock
    await engine2.lock();
    expect(engine2.getState()).toBe(VaultState.SEALED);

    await engine2.destroy();
  }, 120_000);
});
