import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Permission, PrincipalType, UseSecretAction } from "@harpoc/shared";
import {
  AuditEventType,
  ErrorCode,
  SecretStatus,
  injectionPolicyInputSchema,
} from "@harpoc/shared";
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
  storeOf,
} from "./__fixtures__/engine-seams.js";
import { agent, deferred, quiet } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { isAlive } from "./injection/__fixtures__/spawn-children.js";
import {
  TEST_SERVER,
  fakeEntry,
  mcpTestServer,
  notingCalls,
} from "./injection/__fixtures__/mcp-downstream.js";
import type { McpConnectionEntry } from "./injection/mcp-registry.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

/**
 * A downstream MCP connection ends when its credential stops being usable: a denied
 * use, a revoke, a rotation, a lazy expiry, a target that left its allowlist or a
 * refusal on an unusable secret.
 */

const MCP_TEST_SERVER = mcpTestServer("mcp-teardown-downstream");

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;
let second: VaultEngine | undefined;

const VALUE = Buffer.from("super-secret-value", "utf8");
const NEWER = Buffer.from("rotated-secret-value", "utf8");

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

/** Configure `handle` as the downstream stdio MCP server `server`, its launch command allowed. */
async function configureStdio(
  handle: string,
  serverName: string,
  server = MCP_TEST_SERVER,
): Promise<void> {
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
    args: ["-e", server],
    env_var: "DOWNSTREAM_TOKEN",
  });
}

/** Configure `handle` as a downstream stdio MCP server and spawn it. */
async function spawnDownstream(handle: string, serverName: string): Promise<void> {
  await configureStdio(handle, serverName);
  await engine.useSecret(handle, { type: "mcp", server: serverName, tool: "leak" });
}

/** A ready connection of the secret over `transportKind`, with nothing behind it. */
async function connected(
  id: string,
  transportKind: McpConnectionEntry["transportKind"],
  close: () => Promise<void> = () => Promise.resolve(),
): Promise<McpConnectionEntry> {
  const entry = { ...fakeEntry("docs", id, close), transportKind };
  return registryOf(engine).acquire(id, () => Promise.resolve(entry));
}

/** Fails the insert of the next row of each of `eventTypes`. */
function failNextRowOf(...eventTypes: AuditEventType[]): void {
  const failing = new Set<string>(eventTypes);
  const store = storeOf(engine);
  const insert = store.insertAuditEvent.bind(store);
  vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
    if (failing.delete(args[0].event_type)) throw new Error("audit unavailable");
    return insert(...args);
  });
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

describe("a rotation ends the secret's kept connection", () => {
  const HANDLE = "secret://mcp-rotate";
  const rotate = (): Promise<void> => engine.rotateSecret(HANDLE, NEWER);

  it.each(["http", "stdio"] as const)(
    "over %s: at once and ahead of any use, behind the rotation's row and attributed to its caller",
    async (transportKind) => {
      const id = await makeProjectSecret(engine, VALUE, "mcp-rotate");
      grant(id, "alice", ["rotate"]);
      await connected(id, transportKind);

      await engine.rotateSecret(HANDLE, NEWER, agent("alice"));

      expect(registryOf(engine).get(id)).toBeUndefined();
      const ended = terminatesFor(id);
      expect(ended).toHaveLength(1);
      expect(ended[0]?.detail).toMatchObject({
        reason: "credential_rotated",
        transport: transportKind,
        interface: "rest",
      });
      expect(ended[0]?.principal_id).toBe("alice");
      const [rotated] = engine.queryAudit({
        eventType: AuditEventType.SECRET_ROTATE,
        secretId: id,
      });
      expect(rotated?.id).toBeLessThan(ended[0]?.id as number);
    },
  );

  it("the rotation is stored while the connection closes, and answers once it has closed", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-rotate");
    const closing = deferred<undefined>();
    const closed = deferred<undefined>();
    await connected(id, "stdio", () => {
      closing.resolve(undefined);
      return closed.promise;
    });
    let answered = false;

    const rotating = rotate().then(() => {
      answered = true;
    });
    await Promise.race([closing.promise, rotating]);
    await new Promise((resolve) => setImmediate(resolve));
    expect(storeOf(engine).getSecret(id)?.version).toBe(2);
    expect(answered).toBe(false);

    closed.resolve(undefined);
    await rotating;
  });

  it("control: another secret's connection stays, and a rotation beside none writes no mcp.terminate row", async () => {
    const otherId = await makeProjectSecret(engine, VALUE, "mcp-kept");
    await makeProjectSecret(engine, VALUE, "mcp-rotate");
    const kept = await connected(otherId, "stdio");

    await rotate();

    expect(registryOf(engine).get(otherId)).toBe(kept);
    expect(terminateRows()).toEqual([]);
  });

  describe("under a call that runs over it, a stdio child's", () => {
    const CALL: UseSecretAction = { type: "mcp", server: "test-mcp", tool: "slow" };
    const ROW = { context: "mcp", server: "test-mcp", tool: "slow", transport: "stdio" };
    /** Answers the call it holds once its input has ended, and exits. */
    const ANSWERS_LATE = `
let held;
rl.on("line", (line) => {
  const m = JSON.parse(line);
  if (m.method === "tools/call") held = m.id;
});
rl.on("close", () => send({ jsonrpc: "2.0", id: held, result: {
  content: [{ type: "text", text: "late" }],
}}));
`;

    /** The secret's use over a server that holds its answer, the child's pid once the call has reached it. */
    async function running(
      server: string,
    ): Promise<{ id: string; pid: number; call: Promise<unknown> }> {
      const id = await makeProjectSecret(engine, VALUE, "mcp-rotate");
      const marker = join(tempDir, "called");
      await configureStdio(HANDLE, "test-mcp", notingCalls(server, marker));
      const call = quiet(engine.useSecret(HANDLE, CALL));
      await Promise.race([
        call,
        vi.waitFor(() => expect(existsSync(marker)).toBe(true), { timeout: 15_000 }),
      ]);
      return { id, pid: Number(readFileSync(marker, "utf8")), call };
    }

    it("the call is cut: MCP_CONNECT_FAILED with its own failed row, the child gone", async () => {
      const { id, pid, call } = await running(TEST_SERVER);

      await rotate();

      expect(registryOf(engine).get(id) === undefined).toBe(true);
      const err = await expectVaultError(() => call, ErrorCode.MCP_CONNECT_FAILED);
      expect(err.message).toBe("Failed to connect to MCP server 'test-mcp': connection closed");
      await vi.waitFor(() => expect(isAlive(pid)).toBe(false));
      expect(terminateRows()).toEqual([{ secretId: id, reason: "credential_rotated" }]);
      expect(failedUseRows(id).map((row) => row.detail)).toEqual([
        { ...ROW, error: ErrorCode.MCP_CONNECT_FAILED },
      ]);
    });

    it("a child that still answers inside its graceful close: the call is served, behind the mcp.terminate row", async () => {
      const { id, call } = await running(TEST_SERVER + ANSWERS_LATE);

      await rotate();

      expect(registryOf(engine).get(id) === undefined).toBe(true);
      await expect(call).resolves.toMatchObject({ content: [{ type: "text", text: "late" }] });
      const uses = engine.queryAudit({ eventType: AuditEventType.SECRET_USE, secretId: id });
      expect(uses.map((row) => row.success)).toEqual([true]);
      expect(terminatesFor(id)[0]?.id).toBeLessThan(uses[0]?.id as number);
    });
  });
});

describe("a rotation or a revoke whose mcp.terminate row cannot be written", () => {
  const HANDLE = "secret://mcp-unwritten";

  it.each([
    {
      order: "a rotation",
      make: () => engine.rotateSecret(HANDLE, NEWER),
      eventType: AuditEventType.SECRET_ROTATE,
      stored: { version: 2, status: SecretStatus.ACTIVE },
    },
    {
      order: "a revoke",
      make: () => engine.revokeSecret(HANDLE),
      eventType: AuditEventType.SECRET_REVOKE,
      stored: { version: 1, status: SecretStatus.REVOKED },
    },
  ])(
    "$order rejects, though it is stored with its one row; the connection is closed",
    async ({ make, eventType, stored }) => {
      const id = await makeProjectSecret(engine, VALUE, "mcp-unwritten");
      const close = vi.fn(() => Promise.resolve());
      await connected(id, "stdio", close);
      failNextRowOf(AuditEventType.MCP_TERMINATE);

      await expectUnwritten(make);

      expect(storeOf(engine).getSecret(id)).toMatchObject(stored);
      expect(engine.queryAudit({ eventType, secretId: id }).map((row) => row.success)).toEqual([
        true,
      ]);
      expect(registryOf(engine).get(id)).toBeUndefined();
      expect(close).toHaveBeenCalledTimes(1);
    },
  );
});

describe("an mcp use whose target has left its allowlist ends the secret's connection", () => {
  const HANDLE = "secret://mcp-target";
  const MCP_USE: UseSecretAction = { type: "mcp", server: "test-mcp", tool: "leak" };

  /** `HANDLE` configured over HTTP at `url`, and a ready connection of it. */
  async function connectedTo(url: string, urlAllowlist: string[]): Promise<string> {
    const id = await makeProjectSecret(engine, VALUE, "mcp-target");
    await engine.setInjectionPolicy(HANDLE, { url_allowlist: urlAllowlist });
    await engine.setMcpServerConfig(HANDLE, {
      server_name: "test-mcp",
      transport: "http",
      protocol: "2025-11-25",
      url,
    });
    await connected(id, "http");
    return id;
  }

  it("a command off command_allowlist: the policy write leaves the child, the refused use ends it behind its failed row", async () => {
    const id = await makeProjectSecret(engine, VALUE, "mcp-target");
    grant(id, "alice", ["use"]);
    await spawnDownstream(HANDLE, "test-mcp");
    const pid = registryOf(engine).get(id)?.stdioTransport?.pid as number;

    await engine.setInjectionPolicy(HANDLE, { command_allowlist: [] });
    expect(isAlive(pid)).toBe(true);
    expect(terminateRows()).toEqual([]);

    await expectVaultError(
      () => engine.useSecret(HANDLE, MCP_USE, agent("alice")),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );

    expect(registryOf(engine).get(id) === undefined).toBe(true);
    await vi.waitFor(() => expect(isAlive(pid)).toBe(false));
    const failed = failedUseRows(id);
    expect(failed.map((row) => row.detail)).toEqual([
      {
        context: "mcp",
        server: "test-mcp",
        tool: "leak",
        transport: "stdio",
        error: ErrorCode.COMMAND_NOT_ALLOWED,
        interface: "rest",
      },
    ]);
    expect(terminateRows()).toEqual([{ secretId: id, reason: "use_denied" }]);
    const [ended] = terminatesFor(id);
    expect(ended?.principal_id).toBe("alice");
    expect(failed[0]?.id).toBeLessThan(ended?.id as number);
  });

  it("a URL off url_allowlist: the connection over HTTP is ended alike", async () => {
    const id = await connectedTo("http://127.0.0.1:1/mcp", []);

    await expectVaultError(() => engine.useSecret(HANDLE, MCP_USE), ErrorCode.URL_NOT_ALLOWED);

    expect(registryOf(engine).get(id)).toBeUndefined();
    expect(failedUseRows(id)).toHaveLength(1);
    expect(terminateRows()).toEqual([{ secretId: id, reason: "use_denied" }]);
  });

  it.each([
    {
      refusal: "another server's name in the action",
      url: "http://127.0.0.1:1/mcp",
      action: { ...MCP_USE, server: "other-mcp" },
      code: ErrorCode.MCP_SERVER_MISMATCH,
    },
    {
      refusal: "an allowlisted URL at a private address",
      url: "https://10.0.0.1/mcp",
      action: MCP_USE,
      code: ErrorCode.SSRF_BLOCKED,
    },
  ])("control: $refusal ends nothing", async ({ url, action, code }) => {
    const id = await connectedTo(url, [`${new URL(url).origin}/*`]);

    await expectVaultError(() => engine.useSecret(HANDLE, action), code);

    expect(registryOf(engine).get(id)).toBeDefined();
    expect(terminateRows()).toEqual([]);
  });

  it("where the mcp.terminate row cannot be written: INTERNAL_ERROR, the refusal's row the use's one, the connection ended", async () => {
    const id = await connectedTo("http://127.0.0.1:1/mcp", []);
    failNextRowOf(AuditEventType.MCP_TERMINATE);

    const err = await expectVaultError(
      () => engine.useSecret(HANDLE, MCP_USE),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).toBe("the use failed unexpectedly");
    expect(failedUseRows(id).map((row) => row.detail?.["error"])).toEqual([
      ErrorCode.URL_NOT_ALLOWED,
    ]);
    expect(registryOf(engine).get(id)).toBeUndefined();
  });

  it.each([
    { unwritten: "the refusal's row", rows: [AuditEventType.SECRET_USE], ended: ["use_denied"] },
    {
      unwritten: "the refusal's row and the mcp.terminate row",
      rows: [AuditEventType.SECRET_USE, AuditEventType.MCP_TERMINATE],
      ended: [],
    },
  ])(
    "where $unwritten cannot be written: INTERNAL_ERROR with one failed row, the child gone as at a denied grant",
    async ({ rows, ended }) => {
      const id = await makeProjectSecret(engine, VALUE, "mcp-target");
      await spawnDownstream(HANDLE, "test-mcp");
      const pid = registryOf(engine).get(id)?.stdioTransport?.pid as number;
      await engine.setInjectionPolicy(HANDLE, { command_allowlist: [] });
      failNextRowOf(...rows);

      await expectVaultError(() => engine.useSecret(HANDLE, MCP_USE), ErrorCode.INTERNAL_ERROR);

      expect(registryOf(engine).get(id) === undefined).toBe(true);
      await vi.waitFor(() => expect(isAlive(pid)).toBe(false));
      expect(terminateRows().map((row) => row.reason)).toEqual(ended);
      expect(failedUseRows(id).map((row) => row.detail)).toEqual([
        { handle: HANDLE, context: "mcp", error: ErrorCode.INTERNAL_ERROR },
      ]);
    },
  );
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
