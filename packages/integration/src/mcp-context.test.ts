import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { Server } from "node:http";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { McpServer } from "@modelcontextprotocol/server";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { DirectClient } from "@harpoc/sdk";
import { requireNetworkIsolation } from "@harpoc/core";
import { createTestVault } from "./helpers/engine-factory.js";
import type { TestVault } from "./helpers/engine-factory.js";
import {
  destroyRowVault,
  retireTemplate,
  vaultCopy,
  vaultTemplate,
} from "./helpers/vault-template.js";
import type { VaultTemplate } from "./helpers/vault-template.js";
import { expectAbsent, isAlive, untilGone } from "@harpoc/test-utils";

/**
 * MCP proxy context (thesis §4.5.4).
 *
 * End-to-end exercise of the vault as a transparent MCP proxy: stdio transport
 * (process-mediated — downstream server spawned with the credential in a clean
 * env) and Streamable HTTP transport (request-mediated — bearer injection).
 * The lifecycle assertions pin the §4.5.4 discipline: spawn on first use,
 * reuse across calls, crash fails visibly and is audit-logged, respawn only on
 * the next invocation, terminate on session end.
 */

const PASSWORD = "integration-test-pw";
const SECRET = "sk-mcp-secret-1a2b3c4d5e6f";
const NODE = process.execPath;

const DOWNSTREAM_SERVER = `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin });
function send(msg) { process.stdout.write(JSON.stringify(msg) + "\\n"); }
rl.on("line", (line) => {
  let m; try { m = JSON.parse(line); } catch { return; }
  if (m.method === "initialize") {
    send({ jsonrpc: "2.0", id: m.id, result: {
      protocolVersion: m.params.protocolVersion,
      capabilities: { tools: {} },
      serverInfo: { name: "integ-downstream", version: "1.0.0" },
    }});
  } else if (m.method === "tools/call") {
    const name = m.params.name;
    if (name === "crash") { process.exit(7); }
    if (name === "echo") {
      send({ jsonrpc: "2.0", id: m.id, result: {
        content: [{ type: "text", text: JSON.stringify(m.params.arguments || {}) }],
      }});
    } else if (name === "pid") {
      send({ jsonrpc: "2.0", id: m.id, result: {
        content: [{ type: "text", text: String(process.pid) }],
      }});
    } else if (name === "leak-env") {
      send({ jsonrpc: "2.0", id: m.id, result: {
        content: [{ type: "text", text: process.env.TOKEN || "unset" }],
      }});
    } else if (name === "leak-structured") {
      send({ jsonrpc: "2.0", id: m.id, result: {
        content: [],
        structuredContent: { secret: process.env.TOKEN || "unset" },
      }});
    } else if (name === "transform") {
      send({ jsonrpc: "2.0", id: m.id, result: {
        content: [{ type: "text", text: [...(process.env.TOKEN || "")].reverse().join("") }],
      }});
    } else {
      send({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "Unknown tool" } });
    }
  }
});
`;
const ROTATED_SECRET = "sk-rotated-000111";

function mcpAction(tool: string, args?: Record<string, unknown>) {
  return { type: "mcp" as const, server: "integ-mcp", tool, arguments: args };
}

let template: VaultTemplate;

beforeAll(async () => {
  template = await vaultTemplate(PASSWORD);
}, 120_000);

afterAll(() => {
  retireTemplate(template);
}, 60_000);

describe("MCP proxy context — stdio transport (thesis §4.5.4)", () => {
  let vault: TestVault;
  let handle: string;

  beforeEach(async ({ task }) => {
    if (task.meta.ownVault) {
      vault = createTestVault();
      await vault.engine.initVault(PASSWORD);
    } else {
      vault = await vaultCopy(template);
    }
    const created = await vault.engine.createSecret({
      name: "mcp-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from(SECRET, "utf8")),
    });
    handle = created.handle;
    // NODE is a known interpreter (§4.5.3) — the common case for stdio MCP
    // servers, so the launch command needs the explicit acknowledgement.
    await vault.engine.setInjectionPolicy(
      handle,
      { url_allowlist: [], command_allowlist: [NODE], env_allowlist: [] },
      { acknowledge_interpreters: true },
    );
    await vault.engine.setMcpServerConfig(handle, {
      server_name: "integ-mcp",
      transport: "stdio",
      protocol: "2025-11-25",
      command: NODE,
      args: ["-e", DOWNSTREAM_SERVER],
      env_var: "TOKEN",
    });
  });

  afterEach(async () => {
    await destroyRowVault(vault);
  });

  it("forwards a tool call end-to-end (multi-interface: DirectClient)", async () => {
    const client = new DirectClient(vault.engine);
    const res = await client.useSecret(handle, mcpAction("echo", { visibility: "public" }));
    if (res.type !== "mcp") throw new Error("expected mcp result");
    expect(res.content).toEqual([{ type: "text", text: JSON.stringify({ visibility: "public" }) }]);
  });

  it("I1: the credential never appears in the value returned to the caller", async () => {
    const res = await vault.engine.useSecret(handle, mcpAction("echo", { ok: true }));
    expectAbsent(JSON.stringify(res), SECRET);
  });

  // --- Lifecycle: spawn on first use, reuse, crash, no auto-respawn ----------

  it("spawns on first use and reuses across calls (single mcp.spawn audit)", async () => {
    await vault.engine.useSecret(handle, mcpAction("echo"));
    await vault.engine.useSecret(handle, mcpAction("echo"));

    const spawns = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN });
    expect(spawns).toHaveLength(1);
    expect(spawns[0]?.detail?.server).toBe("integ-mcp");
    expect(spawns[0]?.detail?.transport).toBe("stdio");
  });

  it("a crash fails visibly, is audit-logged, and does NOT auto-respawn", async () => {
    await vault.engine.useSecret(handle, mcpAction("echo"));

    await expect(vault.engine.useSecret(handle, mcpAction("crash"))).rejects.toMatchObject({
      code: ErrorCode.MCP_SERVER_CRASHED,
      details: { server: "integ-mcp", exit_code: 7, signal: null },
    });

    // Crash recorded with exit forensics.
    const crashes = vault.engine.queryAudit({ eventType: AuditEventType.MCP_CRASH });
    expect(crashes).toHaveLength(1);
    expect(crashes[0]?.detail?.exit_code).toBe(7);
    expect(crashes[0]?.success).toBe(false);

    // No auto-respawn: still exactly one spawn event after the crash.
    expect(vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN })).toHaveLength(1);
  });

  it("respawns on the NEXT invocation after a crash, re-injecting the credential", async () => {
    const before = await vault.engine.useSecret(handle, mcpAction("pid"));
    await expect(vault.engine.useSecret(handle, mcpAction("crash"))).rejects.toMatchObject({
      code: ErrorCode.MCP_SERVER_CRASHED,
    });

    const after = await vault.engine.useSecret(handle, mcpAction("pid"));
    expect(after.type).toBe("mcp");
    expect(after).not.toEqual(before);

    // The respawn is invocation-driven: a second spawn event exists now.
    expect(vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN })).toHaveLength(2);

    // Credential re-injected into the fresh environment (redacted on echo).
    const leak = await vault.engine.useSecret(handle, mcpAction("leak-env"));
    expectAbsent(JSON.stringify(leak), SECRET);
    expect(JSON.stringify(leak)).toContain("[REDACTED]");
  });

  // Its subject is lock() and unlock(), so its vault is never a copy.
  it(
    "lock() terminates the downstream child (mcp.terminate audited)",
    { meta: { ownVault: true } },
    async () => {
      await vault.engine.useSecret(handle, mcpAction("echo"));
      const spawns = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN });
      const pid = spawns[0]?.detail?.pid as number;
      expect(pid).toBeGreaterThan(0);

      await vault.engine.lock();

      // The child must be gone after session end.
      await expect(untilGone(pid, 5_000)).resolves.toBe(true);

      await vault.engine.unlock(PASSWORD);
      const terminates = vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE });
      expect(terminates).toHaveLength(1);
      expect(terminates[0]?.detail?.reason).toBe("vault_lock");
    },
  );

  it("enabling network_isolation terminates the live un-isolated child (mcp.terminate audited)", async () => {
    await vault.engine.useSecret(handle, mcpAction("echo"));
    const spawns = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN });
    const pid = spawns[0]?.detail?.pid as number;
    expect(pid).toBeGreaterThan(0);

    await vault.engine.setInjectionPolicy(handle, {
      url_allowlist: [],
      command_allowlist: [NODE],
      env_allowlist: [],
      network_isolation: true,
    });

    // The credential-holding child must not survive the isolation demand.
    await expect(untilGone(pid, 5_000)).resolves.toBe(true);

    const terminates = vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE });
    expect(terminates).toHaveLength(1);
    expect(terminates[0]?.detail?.reason).toBe("network_isolation_enabled");

    // Follow-through: where the platform delivers the
    // isolation, the next invocation respawns the child WRAPPED and the spawn
    // row names the mechanism; where it cannot (Windows by design, a POSIX
    // host with no working tier) the invocation is refused fail-closed.
    let capable = true;
    try {
      await requireNetworkIsolation("/bin/true", []);
    } catch {
      capable = false;
    }
    if (capable) {
      const res = await vault.engine.useSecret(handle, mcpAction("pid"));
      expect(res.type).toBe("mcp");
      const respawns = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN });
      expect(respawns).toHaveLength(2);
      expect(
        respawns.some((r) =>
          ["unshare", "sandbox-exec", "bwrap"].includes(String(r.detail?.isolation_mechanism)),
        ),
      ).toBe(true);
    } else {
      await expect(vault.engine.useSecret(handle, mcpAction("echo"))).rejects.toMatchObject({
        code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
      });
    }
  });

  it("control: re-asserting the policy without the flag leaves the child alive", async () => {
    await vault.engine.useSecret(handle, mcpAction("echo"));
    const pid = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN })[0]?.detail
      ?.pid as number;
    expect(pid).toBeGreaterThan(0);

    await vault.engine.setInjectionPolicy(handle, {
      url_allowlist: [],
      command_allowlist: [NODE],
      env_allowlist: [],
    });

    expect(vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE })).toHaveLength(0);
    // Reused, not respawned: still a single spawn event after another call.
    await vault.engine.useSecret(handle, mcpAction("echo"));
    expect(vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN })).toHaveLength(1);
    expect(isAlive(pid)).toBe(true);
  });

  it("rotation terminates the stale child and respawns with the new credential", async () => {
    await vault.engine.useSecret(handle, mcpAction("echo"));
    await vault.engine.rotateSecret(handle, new Uint8Array(Buffer.from("sk-rotated-000111")));

    const res = await vault.engine.useSecret(handle, mcpAction("leak-env"));
    const text = JSON.stringify(res);
    // The fresh child carries the NEW value (redacted); the old one never echoes.
    expectAbsent(text, ROTATED_SECRET);
    expect(text).toContain("[REDACTED]");

    expect(vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN })).toHaveLength(2);
    const terminates = vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE });
    expect(terminates.some((e) => e.detail?.reason === "credential_rotated")).toBe(true);
  });

  it("a rotation ends the kept child at once, with no further use of the secret", async () => {
    await vault.engine.useSecret(handle, mcpAction("echo"));
    const pid = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN })[0]?.detail
      ?.pid as number;
    expect(pid).toBeGreaterThan(0);

    await vault.engine.rotateSecret(handle, new Uint8Array(Buffer.from(ROTATED_SECRET)));

    const terminates = vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE });
    expect(terminates.map((e) => e.detail?.reason)).toEqual(["credential_rotated"]);
    await expect(untilGone(pid, 5_000)).resolves.toBe(true);
  });

  // --- Output sanitization parity with the process context (I2b) -------------

  it("blocked: a naive credential echo through the downstream tool is redacted", async () => {
    const res = await vault.engine.useSecret(handle, mcpAction("leak-env"));
    const text = JSON.stringify(res);
    expectAbsent(text, SECRET);
    expect(text).toContain("[REDACTED]");
  });

  it("blocked: a credential inside structured_content is redacted", async () => {
    const res = await vault.engine.useSecret(handle, mcpAction("leak-structured"));
    if (res.type !== "mcp") throw new Error("expected mcp result");
    expectAbsent(JSON.stringify(res.structured_content), SECRET);
    expect(res.structured_content).toEqual({ secret: "[REDACTED]" });
  });

  it("L3 residual: an arbitrary transform passes through (documented, parity with process context)", async () => {
    const res = await vault.engine.useSecret(handle, mcpAction("transform"));
    expect(JSON.stringify(res)).toContain([...SECRET].reverse().join(""));
  });

  // --- Target allowlisting ----------------------------------------------------

  it("fail-safe: stdio launch is denied without a command allowlist", async () => {
    const created = await vault.engine.createSecret({
      name: "no-allow",
      type: "api_key",
      value: new Uint8Array(Buffer.from(SECRET, "utf8")),
    });
    await vault.engine.setMcpServerConfig(created.handle, {
      server_name: "integ-mcp",
      transport: "stdio",
      protocol: "2025-11-25",
      command: NODE,
      args: ["-e", DOWNSTREAM_SERVER],
      env_var: "TOKEN",
    });
    await expect(vault.engine.useSecret(created.handle, mcpAction("echo"))).rejects.toMatchObject({
      code: ErrorCode.COMMAND_NOT_ALLOWED,
    });
  });

  it("rejects an action naming a server other than the configured one", async () => {
    await expect(
      vault.engine.useSecret(handle, { type: "mcp", server: "other-mcp", tool: "echo" }),
    ).rejects.toMatchObject({ code: ErrorCode.MCP_SERVER_MISMATCH });
  });

  it("rejects an mcp action for a secret with no server config", async () => {
    const created = await vault.engine.createSecret({
      name: "no-config",
      type: "api_key",
      value: new Uint8Array(Buffer.from(SECRET, "utf8")),
    });
    await expect(vault.engine.useSecret(created.handle, mcpAction("echo"))).rejects.toMatchObject({
      code: ErrorCode.MCP_SERVER_NOT_CONFIGURED,
    });
  });
});

describe("MCP proxy context — Streamable HTTP transport (request-mediated)", () => {
  let vault: TestVault;
  let handle: string;
  let httpServer: Server;
  let baseUrl: string;
  let receivedAuthHeaders: string[];
  /** Resolves once a call of the tool `hold` has reached the server, which never answers it. */
  let holding: Promise<void>;

  const openConnections = (): Promise<number> =>
    new Promise((resolve, reject) => {
      httpServer.getConnections((err, count) => {
        if (err) reject(err);
        else resolve(count);
      });
    });

  beforeEach(async () => {
    receivedAuthHeaders = [];

    // Downstream MCP server over Streamable HTTP on loopback.
    const downstream = new McpServer({ name: "integ-http-downstream", version: "1.0.0" });
    downstream.registerTool(
      "whoami",
      { description: "Echo the received Authorization header" },
      async () => ({
        content: [{ type: "text" as const, text: receivedAuthHeaders.at(-1) ?? "none" }],
      }),
    );
    holding = new Promise((resolve) => {
      downstream.registerTool("hold", { description: "Never answers" }, () => {
        resolve();
        return new Promise<never>(() => undefined);
      });
    });
    const transport = new NodeStreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });
    await downstream.connect(transport);

    httpServer = createServer((req, res) => {
      receivedAuthHeaders.push(String(req.headers.authorization ?? "none"));
      void transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const addr = httpServer.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}/mcp`;

    vault = await vaultCopy(template);
    const created = await vault.engine.createSecret({
      name: "mcp-http-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from(SECRET, "utf8")),
    });
    handle = created.handle;
    await vault.engine.setMcpServerConfig(handle, {
      server_name: "integ-mcp",
      transport: "http",
      protocol: "2025-11-25",
      url: baseUrl,
    });
    await vault.engine.setInjectionPolicy(handle, {
      url_allowlist: [`${baseUrl.replace(/\/mcp$/, "")}/*`],
    });
  });

  afterEach(async () => {
    try {
      await destroyRowVault(vault);
    } finally {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    }
  });

  it("injects the bearer credential downstream and never returns it to the caller", async () => {
    const res = await vault.engine.useSecret(handle, mcpAction("whoami"));
    if (res.type !== "mcp") throw new Error("expected mcp result");

    // The downstream server actually received the credential...
    expect(receivedAuthHeaders).toContain(`Bearer ${SECRET}`);

    // ...but the caller-visible result (which echoes the auth header) is redacted.
    const text = JSON.stringify(res);
    expectAbsent(text, SECRET);
    expect(text).toContain("[REDACTED]");
  });

  it("audits the HTTP connect as mcp.spawn with the endpoint URL", async () => {
    await vault.engine.useSecret(handle, mcpAction("whoami"));
    const spawns = vault.engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN });
    expect(spawns).toHaveLength(1);
    expect(spawns[0]?.detail?.transport).toBe("http");
    expect(spawns[0]?.detail?.url).toBe(baseUrl);
  });

  it("a rotation ends the kept connection at once, with no further use of the secret", async () => {
    await vault.engine.useSecret(handle, mcpAction("whoami"));
    expect(await openConnections()).toBeGreaterThan(0);

    await vault.engine.rotateSecret(handle, new Uint8Array(Buffer.from(ROTATED_SECRET)));

    const terminates = vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE });
    expect(terminates.map((e) => e.detail?.reason)).toEqual(["credential_rotated"]);
    await vi.waitFor(async () => expect(await openConnections()).toBe(0), 5_000);
  });

  it("a rotation cuts a call that runs over the connection: MCP_CONNECT_FAILED with its own failed row", async () => {
    const call = vault.engine.useSecret(handle, mcpAction("hold"));
    call.catch(() => undefined);
    await Promise.race([holding, call]);

    await vault.engine.rotateSecret(handle, new Uint8Array(Buffer.from(ROTATED_SECRET)));

    expect(vault.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE })).toHaveLength(1);
    await expect(call).rejects.toMatchObject({ code: ErrorCode.MCP_CONNECT_FAILED });
    const failed = vault.engine.queryAudit({ eventType: AuditEventType.SECRET_USE });
    expect(failed.map((row) => ({ success: row.success, detail: row.detail }))).toEqual([
      {
        success: false,
        detail: {
          context: "mcp",
          server: "integ-mcp",
          tool: "hold",
          transport: "http",
          error: ErrorCode.MCP_CONNECT_FAILED,
        },
      },
    ]);
  });

  it("URL allowlisting blocks a non-allowlisted downstream endpoint", async () => {
    await vault.engine.setInjectionPolicy(handle, {
      url_allowlist: ["https://api.github.com/*"],
      command_allowlist: [],
      env_allowlist: [],
    });
    await expect(vault.engine.useSecret(handle, mcpAction("whoami"))).rejects.toMatchObject({
      code: ErrorCode.URL_NOT_ALLOWED,
    });
  });
});
