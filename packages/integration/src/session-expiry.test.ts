import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { VaultEngine, SessionManager } from "@harpoc/core";
import { createMcpServer } from "@harpoc/mcp-server";
import { createApp } from "@harpoc/rest-api";
import { DirectClient } from "@harpoc/sdk";
import { DEFAULT_SESSION_TTL_MS, SESSION_CLEANUP_INTERVAL_MS, VaultState } from "@harpoc/shared";
import type { SessionFile } from "@harpoc/shared";
import type { McpServer } from "@modelcontextprotocol/server";
import { createTestVault, destroyTestVault, registerAgents } from "./helpers/engine-factory.js";
import type { TestVault } from "./helpers/engine-factory.js";
import { callTool } from "./helpers/mcp-helpers.js";
import { runCli } from "./helpers/spawn-cli.js";
import { silenceAuditLines, silenceTokenlessWarning } from "@harpoc/test-utils";

silenceAuditLines();
silenceTokenlessWarning();

const PASSWORD = "session-expiry-pw";

function tamperSessionExpiry(sessionPath: string, expiresInMs: number): void {
  const raw = readFileSync(sessionPath, "utf8");
  const session = JSON.parse(raw) as SessionFile;
  session.expires_at = Date.now() + expiresInMs;
  writeFileSync(sessionPath, JSON.stringify(session, null, 2), "utf8");
}

describe("Session Expiry", () => {
  let vault: TestVault;

  beforeAll(async () => {
    vault = createTestVault();
    await vault.engine.initVault(PASSWORD);
    registerAgents(vault.engine, "test-agent");
    await vault.engine.destroy();
  });

  afterAll(async () => {
    await destroyTestVault(vault);
  });

  // ---- Test 1: Session monitor detects expired session --------------------
  // Also covers MCP, REST, SDK behavior after monitor-induced seal. Real
  // machinery end to end: the session file carries a real past expires_at and
  // the monitor's real file read notices it. The interval is fired with fake
  // timers; the tick's file I/O resolves on the real event loop, so the
  // timers go back to real before polling for the sealed state.
  it("session monitor detects expired session — MCP/REST/SDK all fail", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    const token = engine1.createToken("test-agent", ["admin"]);
    await engine1.destroy();

    vi.useFakeTimers();
    const engine2 = new VaultEngine({
      dbPath: vault.dbPath,
      sessionPath: vault.sessionPath,
    });
    let mcpServer: McpServer | undefined;
    try {
      const loaded = await engine2.loadSession();
      expect(loaded).toBe(true);
      expect(engine2.getState()).toBe(VaultState.UNLOCKED);

      // Set up MCP, REST, SDK before expiry
      mcpServer = createMcpServer({ engine: engine2, allowTokenless: true });
      const app = createApp(engine2);
      const client = new DirectClient(engine2);

      // The stored session expires mid-flight (real file, real past timestamp)
      tamperSessionExpiry(vault.sessionPath, -1);

      await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS + 1_000);
      vi.useRealTimers();
      await vi.waitFor(() => {
        expect(engine2.getState()).toBe(VaultState.SEALED);
      });

      // MCP tool should error
      const mcpResult = await callTool(mcpServer, "list_secrets", {});
      expect(mcpResult.isError).toBe(true);

      // REST should return 503
      const res = await app.request("/api/v1/secrets", {
        headers: { authorization: `Bearer ${token}`, host: "localhost" },
      });
      expect(res.status).toBe(503);

      // SDK DirectClient should throw VAULT_LOCKED
      await expect(client.listSecrets()).rejects.toThrow("Vault is locked");

      await engine2.destroy();
    } finally {
      await mcpServer?.close();
      vi.useRealTimers();
    }
  });

  // ---- Test 2: MCP refuses to be built on an already-expired session ------
  // Both construction paths now touch the sealed engine: the token path
  // verifies the launch token, the tokenless path writes its server.start
  // waiver row. So a server can no longer be built at all against a
  // session that expired before load — it fails earlier than the tool call.
  // The "tool calls fail once the session expires" property is covered by
  // test 1, which builds while unlocked and expires mid-flight (the realistic
  // long-running-server case). Neither shipped stdio entry point can reach
  // here: both refuse to start on a locked vault.
  it("MCP server construction is refused when the session is already expired", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    const token = engine1.createToken("test-agent", ["admin"]);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1); // already expired

    const engine2 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    const loaded = await engine2.loadSession();
    expect(loaded).toBe(false);
    expect(engine2.getState()).toBe(VaultState.SEALED);

    expect(() => createMcpServer({ engine: engine2, allowTokenless: true })).toThrow(
      "Vault is locked",
    );
    expect(() => createMcpServer({ engine: engine2, launchToken: token })).toThrow(
      "Vault is locked",
    );
    // (That a refused construction writes no waiver row is pinned at the unit
    // level; this vault is shared across the file's tests, so a count here
    // would measure test 1's legitimate row.)
    await engine2.destroy();
  });

  // ---- Test 3: REST returns 503 when session expired before load ----------
  it("REST API returns 503 when session is already expired", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    const token = engine1.createToken("test-agent", ["admin"]);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1);

    const engine2 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine2.loadSession(); // returns false
    const app = createApp(engine2);

    const res = await app.request("/api/v1/secrets", {
      headers: { authorization: `Bearer ${token}`, host: "localhost" },
    });
    expect(res.status).toBe(503);
    await engine2.destroy();
  });

  // ---- Test 4: SDK DirectClient throws when session expired ---------------
  it("SDK DirectClient throws VAULT_LOCKED when session expired", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1);

    const engine2 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine2.loadSession(); // returns false
    const client = new DirectClient(engine2);

    await expect(client.listSecrets()).rejects.toThrow("Vault is locked");
    await engine2.destroy();
  });

  // ---- Test 5: Long TTL session does NOT expire prematurely ---------------
  it("session with long TTL does NOT expire prematurely", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();

    vi.useFakeTimers();
    try {
      const engine2 = new VaultEngine({
        dbPath: vault.dbPath,
        sessionPath: vault.sessionPath,
      });
      await engine2.loadSession();

      // Advance by one monitor interval — 15min session should still be valid
      await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS + 1_000);

      expect(engine2.getState()).toBe(VaultState.UNLOCKED);
      const secrets = engine2.listSecrets();
      expect(secrets).toBeDefined();
      await engine2.destroy();
    } finally {
      vi.useRealTimers();
    }
  });

  // ---- Test 6: readSession returns null for expired session ---------------
  it("readSession returns null for expired session file", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1);

    const sessionManager = new SessionManager(vault.sessionPath);
    const session = await sessionManager.readSession();
    expect(session).toBeNull();
  });

  // ---- Test 7: Re-unlock after expiry works normally ----------------------
  it("re-unlock after expiry creates fresh session and works normally", async () => {
    // Previous test left session expired
    const engine = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine.unlock(PASSWORD);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);

    const secrets = engine.listSecrets();
    expect(secrets).toBeDefined();

    const sessionManager = new SessionManager(vault.sessionPath);
    const session = await sessionManager.readSession();
    expect(session).not.toBeNull();

    await engine.destroy();
  });

  // ---- Test 8: a command of the built CLI erases an expired session file --
  it("secret list through the built CLI over an expired session file exits 1 with the locked text and erases the file", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1);

    const run = await runCli(["secret", "list"], { vaultDir: vault.tmpDir });

    expect(run.code).toBe(1);
    expect(run.stderr).toBe("Error: Vault is locked. Run 'harpoc unlock' first.\n");
    expect(existsSync(vault.sessionPath)).toBe(false);
  });

  // ---- Test 9: lock through the built CLI erases an expired session file ---
  it("lock through the built CLI over an expired session file exits 0, says the file was erased and leaves none", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1);

    const run = await runCli(["lock"], { vaultDir: vault.tmpDir });

    expect(run.code).toBe(0);
    expect(run.stderr).toBe(
      "OK: Vault locked. No session could be loaded; the session file was erased.\n",
    );
    expect(existsSync(vault.sessionPath)).toBe(false);
  });

  // ---- Test 10: a load that answers false erases nothing -------------------
  it("an engine whose loadSession() answered false over an expired session file leaves that file in place, byte for byte", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();
    tamperSessionExpiry(vault.sessionPath, -1);
    const stored = readFileSync(vault.sessionPath);

    const engine2 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    expect(await engine2.loadSession()).toBe(false);

    expect(existsSync(vault.sessionPath)).toBe(true);
    expect(readFileSync(vault.sessionPath).equals(stored)).toBe(true);
    await engine2.destroy();
  });

  // ---- Test 11: the check seals on the engine's own copy of the expiry -----
  // Another process slides the session file before the engine's own copy
  // passes; the first tick past that copy seals the engine without reading
  // the file, and the health reads, which take no lazy check, say so.
  it("an engine past its own copy of the expiry beside a file another process keeps live: the check seals it, REST's health and the SDK's direct client read sealed, the file kept", async () => {
    const engine1 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    await engine1.unlock(PASSWORD);
    await engine1.destroy();

    vi.useFakeTimers();
    const engine2 = new VaultEngine({ dbPath: vault.dbPath, sessionPath: vault.sessionPath });
    try {
      expect(await engine2.loadSession()).toBe(true);
      const app = createApp(engine2);
      const client = new DirectClient(engine2);
      const copy = (JSON.parse(readFileSync(vault.sessionPath, "utf8")) as SessionFile).expires_at;
      vi.setSystemTime(copy - 60_000);
      await new SessionManager(vault.sessionPath).extendSession(DEFAULT_SESSION_TTL_MS);
      vi.setSystemTime(copy + 1);

      await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
      await (engine2 as unknown as { lifecycle: Promise<void> }).lifecycle;

      const res = await app.request("/api/v1/health", { headers: { host: "localhost" } });
      expect(((await res.json()) as { data: { state: string } }).data.state).toBe(
        VaultState.SEALED,
      );
      expect((await client.getHealth()).state).toBe(VaultState.SEALED);
      expect(existsSync(vault.sessionPath)).toBe(true);
    } finally {
      await engine2.destroy();
      vi.useRealTimers();
    }
  });
});
