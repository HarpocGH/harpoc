import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { Client } from "@modelcontextprotocol/client";
import type { McpProtocolRevision } from "@harpoc/shared";
import { ErrorCode, MAX_MCP_STDERR_BYTES } from "@harpoc/shared";
import {
  POLICY,
  STDIO_CONFIG,
  TEST_SERVER,
  mcpAction,
  recordingLogger,
  secretBytes,
} from "./__fixtures__/mcp-downstream.js";
import { isAlive, leashedHold, untilGone } from "./__fixtures__/spawn-children.js";
import { McpInjector } from "./mcp-injector.js";
import { McpConnectionRegistry } from "./mcp-registry.js";
import { StdioChildTransport } from "./mcp-stdio-transport.js";
import type { JobWrap } from "./win32-job-wrapper.js";
import { expectVaultError } from "@harpoc/test-utils";
import { quiet } from "../__fixtures__/render-suite.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn(actual.spawn) };
});

const NODE = process.execPath;
const ACROSS = "needle-across-the-cap";

/**
 * Minimal newline-delimited JSON-RPC MCP server: answers initialize (echoing
 * the requested protocol version) and tools/call with an echo tool.
 */
const ECHO_SERVER = `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin });
function send(msg) { process.stdout.write(JSON.stringify(msg) + "\\n"); }
rl.on("line", (line) => {
  let m; try { m = JSON.parse(line); } catch { return; }
  if (m.method === "initialize") {
    send({ jsonrpc: "2.0", id: m.id, result: {
      protocolVersion: m.params.protocolVersion,
      capabilities: { tools: {} },
      serverInfo: { name: "echo-test", version: "1.0.0" },
    }});
  } else if (m.method === "tools/call") {
    send({ jsonrpc: "2.0", id: m.id, result: {
      content: [{ type: "text", text: JSON.stringify(m.params.arguments) }],
    }});
  }
});
`;

function makeTransport(script: string): StdioChildTransport {
  return new StdioChildTransport({
    resolvedCommand: NODE,
    args: ["-e", script],
    env: { PATH: process.env.PATH ?? "" },
  });
}

describe("StdioChildTransport — protocol round trip", () => {
  it("connects an SDK client and forwards a tool call", async () => {
    const transport = makeTransport(ECHO_SERVER);
    const client = new Client({ name: "test", version: "0.0.0" });
    await client.connect(transport, { timeout: 5_000 });

    const result = (await client.callTool(
      { name: "echo", arguments: { hello: "world" } },
      { timeout: 5_000 },
    )) as { content: Array<{ type: string; text: string }> };

    expect(result.content[0]?.text).toBe(JSON.stringify({ hello: "world" }));
    await client.close();
  });

  it("exposes the child pid while running", async () => {
    const transport = makeTransport(ECHO_SERVER);
    const client = new Client({ name: "test", version: "0.0.0" });
    await client.connect(transport, { timeout: 5_000 });
    expect(transport.pid).toBeGreaterThan(0);
    await client.close();
  });
});

describe("StdioChildTransport — pinned modern revision", () => {
  it("probes in place on the one child it spawned", async () => {
    const fixturePath = fileURLToPath(
      new URL("./__fixtures__/modern-stdio-server.mjs", import.meta.url),
    );
    const transport = new StdioChildTransport({
      resolvedCommand: NODE,
      args: [fixturePath],
      env: { PATH: process.env.PATH ?? "" },
    });
    const client = new Client(
      { name: "test", version: "0.0.0" },
      { versionNegotiation: { mode: { pin: "2026-07-28" } } },
    );
    await client.connect(transport, { timeout: 10_000 });
    try {
      const pid = transport.pid;

      const result = (await client.callTool(
        { name: "reveal", arguments: {} },
        { timeout: 10_000 },
      )) as { content: Array<{ type: string; text: string }> };

      expect(result.content[0]?.text).toBe("modern-stdio-ok");
      expect(typeof pid).toBe("number");
      expect(transport.pid).toBe(pid);
      expect(client.getNegotiatedProtocolVersion()).toBe("2026-07-28");
    } finally {
      await client.close();
    }
  });
});

// The era pin through the injector over stdio, both directions (the http twin is
// mcp-injector.http.test.ts's "modern-only downstream" pair).
describe("McpInjector over stdio — the 2026-07-28 era", () => {
  const fixturePath = fileURLToPath(
    new URL("./__fixtures__/modern-stdio-server.mjs", import.meta.url),
  );
  let registry = new McpConnectionRegistry(null);

  afterEach(async () => {
    await registry.closeAll("test_cleanup");
    registry = new McpConnectionRegistry(null);
  });

  const run = (protocol: McpProtocolRevision, args: string[]) =>
    new McpInjector(null, registry).executeWithSecret(
      mcpAction("reveal"),
      secretBytes(),
      POLICY,
      { ...STDIO_CONFIG, protocol, args },
      "secret-era-1",
    );

  it("pins the configured modern revision on the downstream stdio client", async () => {
    const result = await run("2026-07-28", [fixturePath]);
    expect(JSON.stringify(result.content)).toContain("modern-stdio-ok");
    expect(registry.get("secret-era-1")?.client.getNegotiatedProtocolVersion()).toBe("2026-07-28");
  });

  it("never negotiates: a legacy pin is refused by the modern-only stdio downstream", async () => {
    await expectVaultError(
      () => run("2025-11-25", [fixturePath, "--reject-legacy"]),
      ErrorCode.MCP_CONNECT_FAILED,
    );
  });
});

describe("StdioChildTransport — close() settles on exit or close, whichever lands first", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-pipes-"));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("a grandchild holding the inherited pipes cannot withhold the vault's teardown", async () => {
    // The server starts an unref'd grandchild that inherits its stdio ('inherit'),
    // reports the grandchild's pid on stderr, and exits on stdin end; the
    // grandchild keeps the pipes open for 30 s. `detached` is load-bearing on
    // win32: libuv assigns every non-detached child to its
    // parent's kill-on-close job, so an attached grandchild would die with the
    // server and 'close' would land with 'exit' — the pin would be vacuous on
    // both Windows CI legs. Detached, it keeps the inherited handles and
    // withholds 'close' on every platform. POSIX is unaffected: a new session
    // does not change pipe inheritance.
    const script = `
      const g = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(leashedHold(dir, 30_000))}], { stdio: "inherit", detached: true, windowsHide: true });
      g.unref();
      process.stderr.write("pid=" + String(g.pid) + "\\n");
      process.stdin.on("end", () => process.exit(0));
      process.stdin.resume();
    `;
    const transport = makeTransport(script);
    await transport.start();
    let grandchild = 0;
    const deadline = Date.now() + 10_000;
    while (grandchild === 0 && Date.now() < deadline) {
      const m = transport.stderrTail.toString().match(/pid=(\d+)/);
      if (m) grandchild = Number(m[1]);
      else await new Promise((r) => setTimeout(r, 100));
    }
    expect(grandchild).toBeGreaterThan(0);
    expect(isAlive(grandchild)).toBe(true);
    const t0 = Date.now();
    await transport.close();
    expect(Date.now() - t0).toBeLessThan(6_000);
    expect(transport.pid).toBeUndefined();
  }, 20_000);

  it("settles at once when the server already exited, its pipes still held", async () => {
    // The server dies on its own timer, never on stdin end, so the transport's
    // own 'close' listener has not run and `this.child` is still set — there is
    // no future 'exit' left for close() to observe. 'whichever lands first'
    // includes one that landed before the call.
    const script = `
      const g = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(leashedHold(dir, 30_000))}], { stdio: "inherit", detached: true, windowsHide: true });
      g.unref();
      process.stderr.write("pid=" + String(g.pid) + "\\n");
      setTimeout(() => process.exit(0), 200);
    `;
    const transport = makeTransport(script);
    await transport.start();
    let grandchild = 0;
    const deadline = Date.now() + 10_000;
    while (grandchild === 0 && Date.now() < deadline) {
      const m = transport.stderrTail.toString().match(/pid=(\d+)/);
      if (m) grandchild = Number(m[1]);
      else await new Promise((r) => setTimeout(r, 100));
    }
    expect(grandchild).toBeGreaterThan(0);
    // Well past the server's own exit, and well short of the grandchild's life.
    await new Promise((r) => setTimeout(r, 1_000));
    const t0 = Date.now();
    expect(transport.exitInfo).toBeNull();
    await transport.close();
    expect(Date.now() - t0).toBeLessThan(6_000);
    expect(transport.pid).toBeUndefined();
  }, 20_000);
});

describe("StdioChildTransport — a descendant that holds the ended server's pipes", () => {
  /** Built: a process of its own cannot load the source. */
  const TRANSPORT = new URL("../../dist/injection/mcp-stdio-transport.js", import.meta.url).href;
  const HOLD_MS = 120_000;
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-holder-"));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  /** Starts `g`, which inherits the server's three pipes and outlives it. */
  const startHolder = (does = ""): string =>
    `const g = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(`${does} ${leashedHold(dir, HOLD_MS)}`)}], { stdio: "inherit", detached: true, windowsHide: true });
     g.unref();`;

  it.each([
    { end: "close()", ending: "await transport.close();" },
    { end: "killSync()", ending: "transport.killSync();" },
    {
      end: "the server's own exit",
      ending: `await transport.send({ jsonrpc: "2.0", method: "leave" });`,
    },
  ])(
    "a one-shot process exits behind $end, none of the server's handles live",
    async ({ ending }) => {
      const told = join(dir, "told.json");
      const server = `${startHolder()}
        process.stderr.write("pid=" + String(g.pid) + "\\n");
        process.stdin.on("data", () => process.exit(0));
        process.stdin.on("end", () => process.exit(0));`;
      const script = `
        import { writeFileSync } from "node:fs";
        import { setTimeout as sleep } from "node:timers/promises";
        const { StdioChildTransport } = await import(${JSON.stringify(TRANSPORT)});
        const live = () =>
          process.getActiveResourcesInfo().filter((name) => name === "ProcessWrap" || name === "PipeWrap").sort();
        const before = live();
        const transport = new StdioChildTransport({
          resolvedCommand: process.execPath,
          args: ["-e", ${JSON.stringify(server)}],
          env: {},
        });
        await transport.start();
        let pid;
        while (!(pid = /pid=(\\d+)\\n/.exec(transport.stderrTail.toString()))) await sleep(20);
        const running = live();
        ${ending}
        while (live().includes("ProcessWrap")) await sleep(20);
        writeFileSync(${JSON.stringify(told)}, JSON.stringify({ holder: Number(pid[1]), before, running, ended: live() }));`;
      const oneShot = spawn(NODE, ["--input-type=module", "-e", script], {
        stdio: ["ignore", "ignore", "pipe"],
        windowsHide: true,
        timeout: 20_000,
        killSignal: "SIGKILL",
      });
      let stderr = "";
      oneShot.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
      const exit = await once(oneShot, "exit");

      expect(existsSync(told), stderr).toBe(true);
      const { holder, before, running, ended } = JSON.parse(readFileSync(told, "utf8")) as {
        holder: number;
        before: string[];
        running: string[];
        ended: string[];
      };
      // Else a node that names the handles otherwise would compare two empty lists below.
      expect(running).toEqual(
        [...before, "PipeWrap", "PipeWrap", "PipeWrap", "ProcessWrap"].sort(),
      );
      expect({ exit, ended }).toEqual({ exit: [0, null], ended: before });
      expect(isAlive(holder)).toBe(true);
    },
    40_000,
  );

  it("control: a process that stays alive reads on, and the crash row's tail holds what the descendant wrote after the server's exit", async () => {
    const go = join(dir, "go");
    const server = `${startHolder(
      `const look = setInterval(() => {
         if (!require("node:fs").existsSync(${JSON.stringify(go)})) return;
         clearInterval(look);
         process.stderr.write("the descendant's words\\n", () => process.exit(0));
       }, 20);`,
    )}
      process.stderr.write("the server's words\\n");
      ${TEST_SERVER}`;
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const injector = new McpInjector(logger, registry);
    const run = (tool: string) =>
      injector.executeWithSecret(
        mcpAction(tool),
        secretBytes(),
        POLICY,
        { ...STDIO_CONFIG, args: ["-e", server] },
        "secret-holder-1",
      );
    const crashes = () => rows.filter((row) => row.eventType === "mcp.crash");
    try {
      await run("echo");
      const exited = once(vi.mocked(spawn).mock.results.at(-1)?.value as ChildProcess, "exit");
      const crashed = quiet(run("crash"));
      await exited;
      expect(crashes()).toEqual([]);

      writeFileSync(go, "");
      await expectVaultError(() => crashed, ErrorCode.MCP_SERVER_CRASHED);

      expect(crashes().map((row) => row.detail)).toEqual([
        expect.objectContaining({
          exit_code: 7,
          stderr_tail: "the server's words\nthe descendant's words\n",
        }),
      ]);
    } finally {
      await registry.closeAll("test_cleanup");
    }
  }, 40_000);
});

describe.runIf(process.platform !== "win32")(
  "StdioChildTransport — the POSIX arm of strict_tree_exit",
  () => {
    it("a strict server leads its own process group, killed when the server exits", async () => {
      const dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-strict-"));
      onTestFinished(() => {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      });
      const pidFile = join(dir, "g.pid");
      const script = `const g = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(leashedHold(dir, 120_000))}], { stdio: "ignore" });
      g.unref();
      require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(g.pid));
      process.stdin.on("end", () => process.exit(0));
      process.stdin.resume();`;
      const transport = new StdioChildTransport({
        resolvedCommand: NODE,
        args: ["-e", script],
        env: { PATH: process.env.PATH ?? "" },
        strictTreeExit: true,
      });
      await transport.start();
      let pid = 0;
      const deadline = Date.now() + 20_000;
      while (Date.now() < deadline && pid === 0) {
        try {
          pid = Number(readFileSync(pidFile, "utf8").trim());
        } catch {
          // Not written yet.
        }
        await new Promise((r) => setTimeout(r, 200));
      }
      expect(pid).toBeGreaterThan(0);
      await transport.close();
      await expect(untilGone(pid)).resolves.toBe(true);
    }, 60_000);
  },
);

describe.runIf(process.platform === "win32")(
  "StdioChildTransport — the wrapper's own failure",
  () => {
    it("under the job tier, a reserved code plus the marker is a null exit flagged as the wrapper's failure, with no text of the standard error", async () => {
      const transport = new StdioChildTransport({
        resolvedCommand: NODE,
        args: [
          "-e",
          "process.stderr.write('harpoc-job: CreateProcess failed: 3\\r\\n'); process.exit(9009)",
        ],
        env: { PATH: process.env.PATH ?? "" },
        treeKill: "job",
      });
      const closed = new Promise<void>((resolve) => {
        transport.onclose = () => resolve();
      });
      await transport.start();
      await closed;
      expect(transport.exitInfo).toEqual({ code: null, signal: null, wrapper_failure: true });
      expect(JSON.stringify(transport.exitInfo).includes("harpoc-job")).toBe(false);
      expect(transport.stderrTail.toString()).toBe("harpoc-job: CreateProcess failed: 3\r\n");
    });

    it("on the taskkill tier the same exit is an ordinary 9009", async () => {
      const transport = new StdioChildTransport({
        resolvedCommand: NODE,
        args: [
          "-e",
          "process.stderr.write('harpoc-job: CreateProcess failed: 3'); process.exit(9009)",
        ],
        env: { PATH: process.env.PATH ?? "" },
        treeKill: "taskkill",
      });
      const closed = new Promise<void>((resolve) => {
        transport.onclose = () => resolve();
      });
      await transport.start();
      await closed;
      expect(transport.exitInfo).toEqual({ code: 9009, signal: null });
    });
  },
);

// "direct invocation without shell interpretation" (shell: false) — the argv
// canary of process-injector.test.ts, reported on stderr (stdout is the JSON-RPC channel).
describe("StdioChildTransport — direct invocation, no shell", () => {
  it("delivers every metacharacter-laden argument verbatim as exactly one argv entry and executes none of them", async () => {
    const { existsSync, mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-argv-canary-"));
    const keep = join(dir, "keep");
    writeFileSync(keep, "k");
    const canary = join(dir, "canary");
    const META = [
      `; rm -rf ${keep}`,
      "$(id)",
      "`id`",
      `$(echo pwned > ${canary})`,
      `\`echo pwned > ${canary}\``,
      `&& echo pwned > ${canary}`,
      `| echo pwned > ${canary}`,
      `& echo pwned > ${canary}`,
      "%PATH% ^& echo x",
      `"; echo pwned > ${canary}; "`,
      'a\\"b',
      "trailing\\",
      "",
      "two words",
    ];
    try {
      const script = "process.stderr.write(JSON.stringify(process.argv.slice(1)))";
      const transport = new StdioChildTransport({
        resolvedCommand: NODE,
        args: ["-e", script, ...META],
        env: { PATH: process.env.PATH ?? "" },
      });
      const closed = new Promise<void>((resolve) => {
        transport.onclose = () => resolve();
      });
      await transport.start();
      await closed;
      expect(existsSync(canary)).toBe(false);
      expect(existsSync(keep)).toBe(true);
      expect(JSON.parse(transport.stderrTail.toString())).toEqual(META);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });
});

describe("StdioChildTransport — exit forensics", () => {
  it("records exitInfo BEFORE onclose fires", async () => {
    const transport = makeTransport(`process.exit(7)`);
    let exitAtClose: unknown = "not-set";
    transport.onclose = () => {
      exitAtClose = transport.exitInfo;
    };

    await transport.start();
    await new Promise<void>((resolve) => {
      const prev = transport.onclose;
      transport.onclose = () => {
        prev?.();
        resolve();
      };
    });

    expect(exitAtClose).toEqual({ code: 7, signal: null });
  });

  it("captures stderr into the capped tail without inheriting it", async () => {
    const transport = makeTransport(`process.stderr.write("diagnostic noise"); process.exit(1)`);
    await transport.start();
    await new Promise<void>((resolve) => {
      transport.onclose = () => resolve();
    });
    expect(transport.stderrTail.toString()).toContain("diagnostic noise");
  });

  // The case above writes a handful of bytes, so the cap itself never
  // ran — a downstream server streaming stderr could grow the buffer without
  // bound in the vault process.
  it("bounds the stderr ring at MAX_MCP_STDERR_BYTES", async () => {
    const transport = makeTransport(
      `process.stderr.write("y".repeat(200000)); setTimeout(() => process.exit(1), 50)`,
    );
    await transport.start();
    await new Promise<void>((resolve) => {
      transport.onclose = () => resolve();
    });

    const captured = transport.stderrTail.toString();
    expect(captured.length).toBeLessThanOrEqual(MAX_MCP_STDERR_BYTES);
    expect(transport.stderrTail.truncated).toBe(true);
  });

  it("keeps the slack it is handed behind the ring's cap, out of the ring's text", async () => {
    const transport = new StdioChildTransport({
      resolvedCommand: NODE,
      args: [
        "-e",
        `process.stderr.write("y".repeat(${String(MAX_MCP_STDERR_BYTES - 2)}) + "${ACROSS} behind", () => process.exit(1))`,
      ],
      env: { PATH: process.env.PATH ?? "" },
      stderrSlack: 64,
    });
    await transport.start();
    await new Promise<void>((resolve) => {
      transport.onclose = () => resolve();
    });

    const captured = transport.stderrTail.toString();
    expect(captured.length).toBe(MAX_MCP_STDERR_BYTES);
    expect(captured.endsWith(`yy${ACROSS.slice(0, 2)}`)).toBe(true);
    expect(transport.stderrTail.truncated).toBe(true);
    const redacted = transport.stderrTail.redacted([ACROSS]).text;
    expect(redacted.length).toBe(MAX_MCP_STDERR_BYTES - 2 + "[REDACTED]".length);
    expect(redacted.endsWith("yy[REDACTED]")).toBe(true);
  });
});

describe("StdioChildTransport — teardown", () => {
  it("killSync terminates a long-running child", async () => {
    const transport = makeTransport(`setInterval(() => {}, 1000)`);
    await transport.start();

    const closed = new Promise<void>((resolve) => {
      transport.onclose = () => resolve();
    });
    transport.killSync();
    await closed;

    expect(transport.exitInfo).not.toBeNull();
  });

  it("close() resolves and rejects subsequent sends", async () => {
    const transport = makeTransport(ECHO_SERVER);
    await transport.start();
    await transport.close();

    await expect(transport.send({ jsonrpc: "2.0", id: 1, method: "ping" })).rejects.toThrow(
      "Not connected",
    );
  });

  it("start() rejects when the binary cannot be spawned", async () => {
    const transport = new StdioChildTransport({
      resolvedCommand: "/no/such/binary/xyz123",
      args: [],
      env: {},
    });
    await expect(transport.start()).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each([
    { during: "killSync()", end: (transport: StdioChildTransport) => transport.killSync() },
    { during: "close()", end: (transport: StdioChildTransport) => transport.close() },
  ])("$during during start()'s SDK import spawns nothing and start() rejects", async ({ end }) => {
    const transport = makeTransport(`setInterval(() => {}, 1000)`);
    vi.mocked(spawn).mockClear();

    const started = quiet(transport.start());
    await end(transport);

    try {
      await expectVaultError(() => started, ErrorCode.VAULT_LOCKED);
      expect(vi.mocked(spawn).mock.calls.length).toBe(0);
      expect(transport.pid).toBeUndefined();
    } finally {
      transport.killSync();
    }
  });
});

describe("StdioChildTransport — dead stdin pipe", () => {
  // Regression (macOS CI): a child dying mid-write emitted EPIPE on the stdin
  // stream, which had no 'error' listener — an unhandled 'error' event that
  // crashed the whole test process — and send() could wait forever on a
  // 'drain' that never comes. Destroying the parent-side stream with an EPIPE
  // error reproduces both halves deterministically on every platform: the
  // stream emits 'error' (swallowed by the fix's listener, fatal without it)
  // and the next write must reject through the send() callback.
  it("send() rejects on a dead stdin pipe instead of hanging or crashing", async () => {
    const transport = makeTransport(`setInterval(() => {}, 1000);`);
    await transport.start();

    try {
      const child = (transport as unknown as { child: { stdin: { destroy(e?: Error): void } } })
        .child;
      child.stdin.destroy(new Error("write EPIPE"));
      // Let the destroy's 'error' event fire — unhandled, it would crash here.
      await new Promise((r) => setTimeout(r, 20));

      const sent = transport.send({ jsonrpc: "2.0", id: 1, method: "ping" });
      await expect(sent).rejects.toMatchObject({ code: "ERR_STREAM_DESTROYED" });
    } finally {
      transport.killSync();
      await transport.close();
    }
  });
});

/**
 * Downstream stdout was buffered with no size cap (stderr has one, results
 * have one), and the drain loop `continue`d on a readMessage failure — so a
 * failure thrown BEFORE the buffer advanced (a line too large to even
 * stringify) spun a synchronous loop inside the 'data' handler and blocked the
 * vault's event loop permanently. A single malformed or oversized line from a
 * downstream server — hostile, or merely buggy — was enough.
 */
describe("StdioChildTransport — untrusted downstream stdout framing", () => {
  /** Wait for a condition rather than a fixed delay — CI load is not bounded. */
  const settle = async (until: () => boolean, timeoutMs = 5_000): Promise<void> => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline && !until()) {
      await new Promise((r) => setTimeout(r, 20));
    }
  };

  it("keeps the event loop responsive while a huge unframed line streams in", async () => {
    // 6 MiB with no newline: past the 4 MiB cap, so the connection must fail
    // rather than buffer the stream in the vault's memory.
    const transport = makeTransport(
      `process.stdout.write("x".repeat(6 * 1024 * 1024)); setInterval(() => {}, 1000);`,
    );
    const errors: Error[] = [];
    transport.onerror = (err) => errors.push(err);
    const closed = new Promise<void>((resolve) => {
      transport.onclose = () => resolve();
    });

    await transport.start();

    // A timer that must still fire proves the event loop was never blocked.
    let ticked = false;
    const ticker = setTimeout(() => {
      ticked = true;
    }, 10);
    await closed;
    clearTimeout(ticker);

    expect(ticked).toBe(true);
    expect(errors.some((e) => /unframed stdout/.test(e.message))).toBe(true);
    expect(transport.exitInfo).not.toBeNull();
  }, 20_000);

  it("a malformed line is reported and the stream keeps working", async () => {
    const transport = makeTransport(
      `process.stdout.write("not json at all\\n");
       process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }) + "\\n");
       setInterval(() => {}, 1000);`,
    );
    const errors: Error[] = [];
    const messages: unknown[] = [];
    transport.onerror = (err) => errors.push(err);
    transport.onmessage = (msg) => messages.push(msg);

    await transport.start();
    await settle(() => errors.length > 0 && messages.length > 0);

    try {
      expect(errors.length).toBe(1);
      // The good line after the bad one still arrives — the drain loop advanced
      // past the malformed line instead of retrying it forever.
      expect(messages).toEqual([{ jsonrpc: "2.0", id: 1, result: {} }]);
    } finally {
      transport.killSync();
      await transport.close();
    }
  }, 20_000);

  it("a parse failure cannot spin the drain loop: the line is consumed first", async () => {
    const transport = makeTransport(`setInterval(() => {}, 1000);`);
    await transport.start();

    try {
      const internals = transport as unknown as {
        deserializeMessage: (line: string) => unknown;
        stdoutBuffer: Buffer;
        onStdout(chunk: Buffer): void;
      };
      // A parser that throws on every line stands in for the case that made the
      // old loop non-terminating: a line so large it cannot even be stringified
      // threw BEFORE the buffer had advanced, and the `continue` retried it
      // forever. If the fix regresses, this call never returns — the drain runs
      // synchronously inside the 'data' handler, so no test timeout can fire.
      internals.deserializeMessage = () => {
        throw new Error("cannot parse");
      };
      const errors: Error[] = [];
      transport.onerror = (err) => errors.push(err);

      internals.onStdout(Buffer.from("one\ntwo\nthree\n"));

      expect(internals.stdoutBuffer.length).toBe(0);
      expect(errors.length).toBe(3);
    } finally {
      transport.killSync();
      await transport.close();
    }
  }, 20_000);

  it("control: messages split across chunk boundaries still reassemble", async () => {
    const transport = makeTransport(
      `const msg = JSON.stringify({ jsonrpc: "2.0", id: 42, result: { ok: true } }) + "\\n";
       let i = 0;
       const t = setInterval(() => {
         process.stdout.write(msg[i]);
         if (++i === msg.length) clearInterval(t);
       }, 1);
       setInterval(() => {}, 1000);`,
    );
    const messages: unknown[] = [];
    transport.onmessage = (msg) => messages.push(msg);

    await transport.start();
    await settle(() => messages.length > 0);

    try {
      expect(messages).toEqual([{ jsonrpc: "2.0", id: 42, result: { ok: true } }]);
    } finally {
      transport.killSync();
      await transport.close();
    }
  }, 20_000);

  it("control: a line just under the cap is still delivered", async () => {
    const transport = makeTransport(
      `const pad = "y".repeat(1024 * 1024);
       process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 9, result: { pad } }) + "\\n");
       setInterval(() => {}, 1000);`,
    );
    const messages: { id?: number }[] = [];
    transport.onmessage = (msg) => messages.push(msg as { id?: number });

    await transport.start();
    await settle(() => messages.length > 0);

    try {
      expect(messages.map((m) => m.id)).toEqual([9]);
    } finally {
      transport.killSync();
      await transport.close();
    }
  }, 20_000);
});

// The job wrapper is what the vault holds, so close()'s
// escalation reaches every descendant the downstream server created — the
// window taskkill /T's one-time snapshot leaves open.
describe.runIf(process.platform === "win32")(
  "StdioChildTransport — close() takes the tree under the job wrapper",
  () => {
    it("a grandchild of the downstream server dies with the wrapper", async () => {
      const { wrapInJob } = await import("./win32-job-wrapper.js");
      const dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-job-"));
      // Not in the `finally`, which a close() that never settles would keep from running.
      onTestFinished(() => {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      });
      const pidFile = join(dir, "g.pid");
      // A node child that spawns a **detached** node grandchild and writes its pid,
      // then holds. libuv puts only its non-detached children into the job it closes
      // at exit, so the grandchild is OUTSIDE the child's libuv job — nothing but the
      // wrapper can reach it — and INSIDE the wrapper's, whose job permits no
      // breakaway (every descendant of a member is a member). Node, not PowerShell:
      // two PowerShell start-ups do not fit the pid poll on the windows-2025 runners.
      const hold = leashedHold(dir, 120_000);
      const script = `const g = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(hold)}], { detached: true, stdio: "ignore", windowsHide: true });
        g.unref();
        require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(g.pid));
        ${hold}`;
      const wrap = await wrapInJob(NODE, ["-e", script], "keep");
      expect(wrap.mechanism).toBe("job");
      const transport = new StdioChildTransport({
        resolvedCommand: (wrap as JobWrap).command,
        args: (wrap as JobWrap).args,
        env: { PATH: process.env.PATH ?? "" },
      });
      await transport.start();
      let pid = 0;
      // A red run must leave nothing standing: a pid that never
      // appears or a throwing close() would otherwise skip the teardown below.
      try {
        const deadline = Date.now() + 20_000;
        while (Date.now() < deadline && pid === 0) {
          try {
            pid = Number(readFileSync(pidFile, "utf8").trim());
          } catch {
            // Not written yet.
          }
          // writeFileSync creates the file before it writes, so an existing empty file
          // reads as 0 — every iteration sleeps, not just the throwing one.
          await new Promise((r) => setTimeout(r, 200));
        }
        expect(pid).toBeGreaterThan(0);
        await transport.close();
        await expect(untilGone(pid)).resolves.toBe(true);
      } finally {
        try {
          transport.killSync();
        } catch {
          // Already closed.
        }
      }
    }, 60_000);
  },
);
