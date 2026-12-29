import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Permission, PrincipalType, UseSecretAction } from "@harpoc/shared";
import { AuditEventType, ErrorCode, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { ENTRY, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import { BLOCK } from "./injection/__fixtures__/ssh-public-keys.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { VaultEngine } from "./vault-engine.js";
import {
  makeProjectSecret,
  registerAgents,
  registryOf,
  seedLiveStdioEntry,
  storeInjectionPolicyBlob,
} from "./__fixtures__/engine-seams.js";
import { agent } from "./__fixtures__/render-suite.js";
import { isAlive } from "./injection/__fixtures__/spawn-children.js";
import { fakeEntry, mcpTestServer } from "./injection/__fixtures__/mcp-downstream.js";
import type { McpConnectionEntry } from "./injection/mcp-registry.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

/**
 * A downstream MCP child ends when its credential stops being usable: a denied
 * use, a revoke, a lazy expiry or a refusal on an unusable secret.
 */

const MCP_TEST_SERVER = mcpTestServer("mcp-teardown-downstream");

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;
let second: VaultEngine | undefined;

const VALUE = Buffer.from("super-secret-value", "utf8");

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-ve-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });
  await engine.initVault("password");
});

afterEach(async () => {
  try {
    await second?.destroy();
  } finally {
    second = undefined;
    await engine.destroy();
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

/** Configure `handle` as a downstream stdio MCP server and spawn it. */
async function spawnDownstream(handle: string, serverName: string): Promise<void> {
  await engine.setInjectionPolicy(
    handle,
    { url_allowlist: [], command_allowlist: [process.execPath], env_allowlist: [] },
    { acknowledge_interpreters: true },
  );
  await engine.setMcpServerConfig(handle, {
    server_name: serverName,
    transport: "stdio",
    protocol: "2025-11-25",
    command: process.execPath,
    args: ["-e", MCP_TEST_SERVER],
    env_var: "DOWNSTREAM_TOKEN",
  });
  await engine.useSecret(handle, { type: "mcp", server: serverName, tool: "leak" });
}

function terminateRows(): { secretId: string | null; reason: unknown }[] {
  return engine
    .queryAudit({ eventType: AuditEventType.MCP_TERMINATE })
    .map((row) => ({ secretId: row.secret_id, reason: row.detail?.reason }));
}

function failedUseRows(secretId: string) {
  return engine.queryAudit({ eventType: AuditEventType.SECRET_USE, secretId, success: false });
}

const NODE = process.execPath;

const USE: UseSecretAction = {
  type: "process",
  command: NODE,
  args: ["-e", "process.exit(0)"],
  env_var: "SECRET",
};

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

function terminatesFor(secretId: string) {
  return engine.queryAudit({
    eventType: AuditEventType.MCP_TERMINATE,
    secretId,
  });
}

// A token-level or policy-level refusal used to fire before the
// dispatch and never touch the registry, so a child spawned under a grant that
// has since been revoked kept the credential in its environment until the
// session ended. The refusal now ends the child.
describe("a denied use ends the secret's live downstream child", () => {
  it("ACCESS_DENIED for a list holder: the entry is terminated, reason use_denied, attributed", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-denied");
    grant(id, "alice", ["list"]);
    await seedLiveStdioEntry(engine, id);

    await expectVaultError(
      () => engine.useSecret("secret://mcp-denied", USE, agent("alice")),
      ErrorCode.ACCESS_DENIED,
    );

    expect(registryOf(engine).get(id)).toBeUndefined();
    const [row] = terminatesFor(id);
    expect(row?.detail).toMatchObject({ reason: "use_denied", server: "docs" });
    expect(row?.principal_id).toBe("alice");
    expect(row?.detail?.interface).toBe("rest");
  });

  it("the concealed refusal (no grant at all) terminates too; the wire still reads not-found", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-concealed");
    await seedLiveStdioEntry(engine, id);

    await expectVaultError(
      () => engine.useSecret("secret://mcp-concealed", USE, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );

    expect(registryOf(engine).get(id)).toBeUndefined();
    expect(terminatesFor(id)[0]?.principal_id).toBe("bob");
  });

  it("control: a use holder passes the gate and keeps the child", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-kept");
    grant(id, "alice", ["use"]);
    await seedLiveStdioEntry(engine, id);

    // Past the gate the process context refuses on its empty command allowlist
    // — a refusal the registry never hears about.
    await expectVaultError(
      () => engine.useSecret("secret://mcp-kept", USE, agent("alice")),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );

    expect(registryOf(engine).get(id)).toBeDefined();
    expect(terminatesFor(id)).toHaveLength(0);
  });

  it("a use refused for the block ends the secret's live child", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-bootstrap");
    grant(id, "alice", ["use"]);
    await seedLiveStdioEntry(engine, id);
    storeInjectionPolicyBlob(
      engine,
      id,
      injectionPolicyInputSchema.parse({ ssh_bootstrap: BLOCK }),
    );

    await expectVaultError(
      () => engine.useSecret("secret://mcp-bootstrap", USE, agent("alice")),
      ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    );

    expect(registryOf(engine).get(id)).toBeUndefined();
    const [row] = terminatesFor(id);
    expect(row?.detail).toMatchObject({ reason: "ssh_bootstrap_enabled", server: "docs" });
    expect(row?.principal_id).toBe("alice");
  });

  it("a use refused for a render entry ends the secret's live child", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-render");
    grant(id, "alice", ["use"]);
    await seedLiveStdioEntry(engine, id);
    storeInjectionPolicyBlob(engine, id, injectionPolicyInputSchema.parse(keyPolicy([ENTRY])));

    await expectVaultError(
      () => engine.useSecret("secret://mcp-render", USE, agent("alice")),
      ErrorCode.RENDER_ONLY_KEY,
    );

    expect(registryOf(engine).get(id)).toBeUndefined();
    const [row] = terminatesFor(id);
    expect(row?.detail).toMatchObject({ reason: "render_enabled", server: "docs" });
    expect(row?.principal_id).toBe("alice");
  });

  it("no live entry: the refusal writes no mcp.terminate row", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-nothing-live");
    await expectVaultError(
      () => engine.useSecret("secret://mcp-nothing-live", USE, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(terminatesFor(id)).toHaveLength(0);
  });
});

describe("a policy write that sets pq_key_exchange", () => {
  const HANDLE = "secret://mcp-pq";
  const PQ = { pq_key_exchange: true };

  async function connected(
    id: string,
    transportKind: McpConnectionEntry["transportKind"],
  ): Promise<McpConnectionEntry> {
    const entry = { ...fakeEntry("docs", id, () => Promise.resolve()), transportKind };
    return registryOf(engine).acquire(id, () => Promise.resolve(entry));
  }

  it.each(["http", "stdio"] as const)(
    "over %s: the write that sets the field ends the connection; a later write that keeps it does not",
    async (transportKind) => {
      const id = await makeProjectSecret(engine, VALUE, "mcp-pq");
      const ended = { secretId: id, reason: "pq_key_exchange_enabled" };
      await connected(id, transportKind);

      await engine.setInjectionPolicy(HANDLE, PQ);
      expect(registryOf(engine).get(id)).toBeUndefined();
      expect(terminateRows()).toEqual([ended]);

      const later = await connected(id, transportKind);
      await engine.setInjectionPolicy(HANDLE, { ...PQ, url_allowlist: ["https://a.example/*"] });
      await engine.setInjectionPolicy(HANDLE, {});
      expect(registryOf(engine).get(id)).toBe(later);
      expect(terminateRows()).toEqual([ended]);

      await engine.setInjectionPolicy(HANDLE, PQ);
      expect(registryOf(engine).get(id)).toBeUndefined();
      expect(terminateRows()).toEqual([ended, ended]);
    },
  );

  it("a write that also demands strict_tree_exit ends it once, for strict_tree_exit", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-pq");
    await connected(id, "stdio");

    await engine.setInjectionPolicy(HANDLE, { ...PQ, strict_tree_exit: true });

    expect(terminateRows()).toEqual([{ secretId: id, reason: "strict_tree_exit_enabled" }]);
  });
});

// ---------------------------------------------------------------------------
// A downstream child must not outlive the credential
// ---------------------------------------------------------------------------

describe("downstream teardown on revoke and expiry", () => {
  it("revoking a secret terminates its live downstream child", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-revoke");
    await spawnDownstream("secret://mcp-revoke", "test-mcp");
    expect(terminateRows()).toHaveLength(0);

    await engine.revokeSecret("secret://mcp-revoke");

    expect(terminateRows()).toEqual([{ secretId: id, reason: "secret_revoked" }]);
  });

  it("a use refused because the secret is unusable tears the child down (cross-process case)", async () => {
    await makeProjectSecret(engine, VALUE, "mcp-crossproc");
    await spawnDownstream("secret://mcp-crossproc", "test-mcp");

    // A second process (the CLI) revokes: this engine's registry is untouched,
    // so the child keeps running with the revoked plaintext in its env.
    const other = new VaultEngine({ dbPath, sessionPath: join(tempDir, "other-session.json") });
    await other.unlock("password");
    await other.revokeSecret("secret://mcp-crossproc");
    await other.destroy();

    await expect(
      engine.useSecret("secret://mcp-crossproc", {
        type: "mcp",
        server: "test-mcp",
        tool: "leak",
      }),
    ).rejects.toMatchObject({ code: ErrorCode.SECRET_REVOKED });

    expect(terminateRows().map((r) => r.reason)).toContain("secret_unusable");
  });

  it("a config removed by another process ends the child at the next use (config_removed)", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-config-gone");
    await spawnDownstream("secret://mcp-config-gone", "test-mcp");
    const pid = registryOf(engine).get(id)?.stdioTransport?.pid;
    if (pid === undefined) throw new Error("expected a live stdio downstream child");
    expect(isAlive(pid)).toBe(true);

    second = new VaultEngine({ dbPath, sessionPath: join(tempDir, "other-session.json") });
    await second.unlock("password");
    await expect(second.deleteMcpServerConfig("secret://mcp-config-gone")).resolves.toBe(true);
    await second.destroy();
    second = undefined;

    await expectVaultError(
      () =>
        engine.useSecret("secret://mcp-config-gone", {
          type: "mcp",
          server: "test-mcp",
          tool: "leak",
        }),
      ErrorCode.MCP_SERVER_NOT_CONFIGURED,
    );

    expect(registryOf(engine).get(id) === undefined).toBe(true);
    await vi.waitFor(() => expect(isAlive(pid)).toBe(false));
    expect(terminateRows()).toEqual([{ secretId: id, reason: "config_removed" }]);
    const failed = failedUseRows(id);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.detail).toEqual({
      handle: "secret://mcp-config-gone",
      context: "mcp",
      error: ErrorCode.MCP_SERVER_NOT_CONFIGURED,
    });
    const [terminate] = terminatesFor(id);
    expect(terminate?.id).toBeLessThan(failed[0]?.id as number);
  });

  it("control: a secret that never had a config writes the failed row and no mcp.terminate row", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-never-configured");

    await expectVaultError(
      () =>
        engine.useSecret("secret://mcp-never-configured", {
          type: "mcp",
          server: "test-mcp",
          tool: "leak",
        }),
      ErrorCode.MCP_SERVER_NOT_CONFIGURED,
    );

    expect(terminateRows()).toHaveLength(0);
    const failed = failedUseRows(id);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.detail).toEqual({
      handle: "secret://mcp-never-configured",
      context: "mcp",
      error: ErrorCode.MCP_SERVER_NOT_CONFIGURED,
    });
  });

  it("lazy expiry terminates the child", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-expiry", undefined, Date.now() + 3_000);
    await spawnDownstream("secret://mcp-expiry", "test-mcp");

    // Expire the secret out of band, then touch it: assertUsable performs the
    // ACTIVE -> EXPIRED transition and the hook must reach the registry.
    const store = new SqliteStore(dbPath);
    store.db.prepare("UPDATE secrets SET expires_at = ? WHERE id = ?").run(Date.now() - 1000, id);
    store.close();
    const terminate = vi.spyOn(registryOf(engine), "terminate");

    await expect(engine.getSecretValue("secret://mcp-expiry")).rejects.toMatchObject({
      code: ErrorCode.SECRET_EXPIRED,
    });
    // The teardown is queued off the expiry transaction: its promise is the event.
    expect(terminate).toHaveBeenCalledWith(id, "secret_expired");
    await terminate.mock.results[0]?.value;

    expect(terminateRows().map((r) => r.reason)).toContain("secret_expired");
  });

  it("control: an unrelated secret's child survives a revoke", async () => {
    const keptId = await makeProjectSecret(engine, VALUE, "mcp-kept");
    await makeProjectSecret(engine, VALUE, "mcp-other");
    await spawnDownstream("secret://mcp-kept", "kept-mcp");

    await engine.revokeSecret("secret://mcp-other");

    expect(terminateRows()).toHaveLength(0);
    // Still reusable: no respawn row is written on the second use.
    await engine.useSecret("secret://mcp-kept", { type: "mcp", server: "kept-mcp", tool: "leak" });
    expect(
      engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN, secretId: keptId }),
    ).toHaveLength(1);
  });

  it("control: a successful use never terminates the connection", async () => {
    await makeProjectSecret(engine, VALUE, "mcp-happy");
    await spawnDownstream("secret://mcp-happy", "happy-mcp");
    await engine.useSecret("secret://mcp-happy", {
      type: "mcp",
      server: "happy-mcp",
      tool: "leak",
    });
    expect(terminateRows()).toHaveLength(0);
  });
});
