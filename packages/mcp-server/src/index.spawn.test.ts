import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import type { Server } from "node:http";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { SessionManager, SqliteStore } from "@harpoc/core";
import { HARPOC_VERSION, SESSION_FILE_NAME, VAULT_DB_NAME, VAULT_DIR_NAME } from "@harpoc/shared";
import type { SessionFile } from "@harpoc/shared";
import {
  envProxyEnv,
  expectAbsent,
  FORBIDDEN_MODULE_MARKER,
  listenOnLoopback,
  modulePreludeImportUrl,
  nodeVersionImportUrl,
  probeEnvProxy,
  resolveTripwireImportUrl,
  startPqHttpsServer,
  startProxyRecorder,
  TOKENLESS_WARNING,
} from "@harpoc/test-utils";
import type { ProxyRecorder } from "@harpoc/test-utils";

/**
 * `harpoc-mcp`'s own `--allow-tokenless` conflict checks (`main.ts`: a
 * supplied token — `--token-file` or ambient `HARPOC_TOKEN` — is refused, and
 * so is `--http`, which has no tokenless mode) driven on the built binary:
 * the documented message and exit 1 before any vault is opened.
 * `cli-options.test.ts` pins the option parsers in-process; this file spawns
 * `dist/index.js`, which `turbo.json`'s `test` task builds first (the
 * `cli-binary.e2e.test.ts` precedent; integration's `mcp-port-refusal.test.ts`
 * is the same pattern for the port and token-file refusals).
 */
const MCP_ENTRY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");
const CHILD_TIMEOUT_MS = 25_000;
const KILL_GRACE_MS = 2_000;
const MARKER = "zq-foreign-text-marker";

/** Core's entry as the binary resolves it: through mcp-server's own link, links followed as Node's resolver follows them. */
const CORE_ENTRY = pathToFileURL(
  realpathSync(
    resolve(dirname(MCP_ENTRY), "..", "node_modules", "@harpoc", "core", "dist", "index.js"),
  ),
).href;

/** Shared's entry as the binary resolves it, the same way. */
const SHARED_ENTRY = pathToFileURL(
  realpathSync(
    resolve(dirname(MCP_ENTRY), "..", "node_modules", "@harpoc", "shared", "dist", "index.js"),
  ),
).href;

/** A `--import` preload that patches the `VaultEngine` the binary itself loads; `writeSync` writes to the binary's fd 2. */
function enginePreload(patch: string): string {
  return `data:text/javascript,${encodeURIComponent(
    'import { writeSync } from "node:fs";\n' +
      `import { VaultEngine } from ${JSON.stringify(CORE_ENTRY)};\n` +
      patch,
  )}`;
}

function failureLines(stderr: string): string[] {
  return stderr.split(/\r?\n/).filter((line) => /^(?:Error|Fatal):/.test(line));
}

interface McpResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** The child is killed at the deadline (SIGKILL after the grace) and the promise rejects after its `close`. */
function spawnNode(
  argv: string[],
  name: string,
  env: NodeJS.ProcessEnv,
  cwd?: string,
): Promise<McpResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, argv, { env, cwd, windowsHide: true });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timers: NodeJS.Timeout[] = [];
    const clearTimers = (): void => {
      for (const timer of timers) clearTimeout(timer);
    };
    timers.push(
      setTimeout(() => {
        timedOut = true;
        child.kill();
        timers.push(
          setTimeout(() => {
            child.kill("SIGKILL");
            timers.push(
              setTimeout(() => {
                rejectPromise(
                  new Error(`${name} (pid ${String(child.pid)}) did not close after SIGKILL`),
                );
              }, KILL_GRACE_MS),
            );
          }, KILL_GRACE_MS),
        );
      }, CHILD_TIMEOUT_MS),
    );
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err: Error) => {
      clearTimers();
      rejectPromise(err);
    });
    child.on("close", (code) => {
      clearTimers();
      if (timedOut) {
        rejectPromise(
          new Error(
            `${name} (pid ${String(child.pid)}) timed out after ${String(CHILD_TIMEOUT_MS)} ms and was killed (${String(child.signalCode)}); stderr so far:\n${stderr}`,
          ),
        );
        return;
      }
      resolvePromise({ code, stdout, stderr });
    });
    child.stdin.end();
  });
}

function spawnMcp(
  args: string[],
  env: NodeJS.ProcessEnv,
  cwd?: string,
  nodeArgs: string[] = [],
): Promise<McpResult> {
  return spawnNode([...nodeArgs, MCP_ENTRY, ...args], "harpoc-mcp", env, cwd);
}

let vaultDir: string;

beforeEach(() => {
  vaultDir = mkdtempSync(join(tmpdir(), "harpoc-mcp-spawn-"));
});

afterEach(() => {
  rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** The parent's environment without an ambient launch token, plus the case's own variables. */
function childEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.HARPOC_TOKEN;
  return { ...env, ...extra };
}

function runMcp(args: string[], env: NodeJS.ProcessEnv): Promise<McpResult> {
  return spawnMcp(["--vault-dir", vaultDir, ...args], env);
}

/** Exit 1 with the message, and nothing of a vault: no locked-vault refusal, no waiver, the directory untouched. */
function expectRefusedBeforeAnyVault(result: McpResult, message: string): void {
  expect(result.code).toBe(1);
  expect(result.stderr).toContain(message);
  expect(result.stderr).not.toContain("Vault is locked");
  expect(result.stderr).not.toContain(TOKENLESS_WARNING);
  expect(result.stdout).toBe("");
  expect(readdirSync(vaultDir)).toEqual([]);
}

/** The one text on an argument `harpoc-mcp` does not take, which names it by its place alone. */
function untaken(place: number): string {
  return (
    `Error: argument ${String(place)} after the program's path is not one harpoc-mcp takes there. ` +
    "An option is given exactly as it is spelt, so a blank, a quote or an invisible character in the argument counts, and a value does not begin with a dash, nor with a blank or a quote and then a dash (give such a path as ./-name). " +
    "harpoc-mcp takes --vault-dir <path>, --token-file <path>, --allow-tokenless, --url <base>, --pq-key-exchange, --http and, beside --http only, --host <address>, --port <number> and --allowed-host <name>.\n"
  );
}

const CONFLICTS_WITH_A_TOKEN =
  "Error: --allow-tokenless conflicts with a launch token (--token-file / HARPOC_TOKEN). Provide one or the other.";
const TOKENLESS_AMBIENT_TOKEN = "tokenless.ambient.launch-token";
const URL_PASSWORD = "s3cret";
const BRIDGE_AMBIENT_TOKEN = "bridge.ambient.launch-token";
const BRIDGE_FILE_TOKEN = "bridge.file.token";
const BRIDGE_CONTROL_TOKEN = "bridge.control.token";
const BRIDGE_PROXY_ROW_TOKEN = "bridge.env-proxy.token";
const BRIDGE_PQ_ROW_TOKEN = "bridge.pq-row.token";
const MISPLACED_TOKEN = "misplaced.launch.token";

describe("harpoc-mcp --allow-tokenless conflicts (spawned binary)", () => {
  it("refuses --allow-tokenless with --http before any vault is opened", async () => {
    const result = await runMcp(["--allow-tokenless", "--http"], childEnv());
    expectRefusedBeforeAnyVault(
      result,
      "Error: --allow-tokenless is not supported with --http. The Streamable HTTP transport has no tokenless mode.",
    );
  }, 30_000);

  it("refuses --allow-tokenless with an ambient HARPOC_TOKEN before any vault is opened", async () => {
    const result = await runMcp(
      ["--allow-tokenless"],
      childEnv({ HARPOC_TOKEN: TOKENLESS_AMBIENT_TOKEN }),
    );
    expectAbsent(result.stderr, TOKENLESS_AMBIENT_TOKEN);
    expectRefusedBeforeAnyVault(result, CONFLICTS_WITH_A_TOKEN);
  }, 30_000);

  it("refuses --allow-tokenless with --token-file before the file is read or any vault is opened", async () => {
    const tokenFile = join(vaultDir, "no-such-token");
    const result = await runMcp(["--allow-tokenless", "--token-file", tokenFile], childEnv());
    expectRefusedBeforeAnyVault(result, CONFLICTS_WITH_A_TOKEN);
    expect(result.stderr).not.toContain("Cannot read --token-file");
  }, 30_000);
});

describe("harpoc-mcp --vault-dir without a path (spawned binary)", () => {
  const requiresPath = "Error: --vault-dir requires a path.";

  it.each([
    { label: 'an empty --vault-dir ""', args: ["--vault-dir", ""], message: requiresPath },
    { label: "a blank --vault-dir", args: ["--vault-dir", "  "], message: requiresPath },
    {
      label: "a value-less --vault-dir as the last argument",
      args: ["--vault-dir"],
      message: untaken(1),
    },
    {
      label: 'an empty --vault-dir "" with --http',
      args: ["--http", "--vault-dir", ""],
      message: requiresPath,
    },
    {
      label: "a flag consumed as the path (--vault-dir --http)",
      args: ["--vault-dir", "--http"],
      message: untaken(2),
    },
  ])(
    "refuses $label before any vault is opened, the working directory and home untouched",
    async ({ args, message }) => {
      const result = await spawnMcp(
        args,
        childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
        vaultDir,
      );
      expectRefusedBeforeAnyVault(result, message);
    },
    30_000,
  );
});

/**
 * An argument that has no effect is refused, not passed over: a misspelt option would open the
 * default vault or lose a requirement in silence. The refusal lands before the token file is read,
 * a listener is bound or a vault is opened, and names the argument by its place, since what stands
 * there can be a token.
 */
describe("harpoc-mcp refuses every argument it does not take (spawned binary)", () => {
  function runFrom(args: string[]): Promise<McpResult> {
    return spawnMcp(args, childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }), vaultDir);
  }

  const bridge = ["--url", "https://127.0.0.1:2", "--token-file", "no-such-token"];
  it.each([
    { label: "a positional behind the options", args: [...bridge, "start"], place: 5 },
    { label: "a -- ahead of every option", args: ["--", ...bridge], place: 1 },
    { label: "a -- behind them", args: [...bridge, "--"], place: 5 },
    { label: "an option it does not declare", args: [...bridge, "--verbose"], place: 5 },
    { label: "a one-dash option", args: ["-v", ...bridge], place: 1 },
    { label: "--no-pq-key-exchange", args: [...bridge, "--no-pq-key-exchange"], place: 5 },
    { label: "--host without --http", args: [...bridge, "--host", "127.0.0.1"], place: 5 },
    { label: "--port without --http", args: ["--port", "3001", ...bridge], place: 1 },
    { label: "a --host given a flag", args: ["--http", "--host", "--port"], place: 3 },
    { label: "a --token-file given a flag by =", args: ["--token-file=--http"], place: 1 },
    { label: "a --token-file without a value", args: ["--token-file"], place: 1 },
    { label: "an --allow-tokenless given a value", args: ["--allow-tokenless=no"], place: 1 },
    {
      label: "an option it does not declare beside --http",
      args: ["--http", "--port", "3001", "--verbose"],
      place: 4,
    },
  ])(
    "$label: one line that names argument $place, exit 1, nothing read, bound or opened",
    async ({ args, place }) => {
      expect(await runFrom(args)).toEqual({ code: 1, stdout: "", stderr: untaken(place) });
      expect(readdirSync(vaultDir)).toEqual([]);
    },
    30_000,
  );

  const quoted = "'--pq-key-exchange'";
  const blankLed = " --pq-key-exchange";
  it.each([
    { label: "quoted behind --token-file", args: [...bridge.slice(0, 3), quoted], place: 4 },
    { label: "blank-led behind --token-file", args: [...bridge.slice(0, 3), blankLed], place: 4 },
    { label: "quoted behind --vault-dir", args: ["--vault-dir", quoted], place: 2 },
    { label: "blank-led behind --vault-dir", args: ["--vault-dir", blankLed], place: 2 },
    {
      label: "quoted behind --host",
      args: ["--http", "--host", quoted, "--allowed-host", "x"],
      place: 3,
    },
  ])(
    "refuses the flag as a value, $label, where a token file of that name stands",
    async ({ args, place }) => {
      for (const name of [quoted, blankLed]) {
        writeFileSync(join(vaultDir, name), `${BRIDGE_PQ_ROW_TOKEN}\n`, "utf8");
      }
      expect(await runFrom(args)).toEqual({ code: 1, stdout: "", stderr: untaken(place) });
      expect(readdirSync(vaultDir).sort()).toEqual([blankLed, quoted].sort());
    },
    30_000,
  );

  it.each([
    { label: "by itself", args: [MISPLACED_TOKEN], place: 1 },
    { label: "behind a misspelt option", args: ["--tokn", MISPLACED_TOKEN], place: 1 },
    { label: "in a misspelt option", args: [`--tokn=${MISPLACED_TOKEN}`], place: 1 },
    { label: "in a boolean option", args: [`--allow-tokenless=${MISPLACED_TOKEN}`], place: 1 },
    { label: "behind a dash in a path", args: ["--token-file", `-${MISPLACED_TOKEN}`], place: 2 },
    { label: "as a --host without --http", args: ["--host", MISPLACED_TOKEN], place: 1 },
  ])(
    "a token that stands $label is not printed",
    async ({ args, place }) => {
      const { code, stdout, stderr } = await runFrom(args);
      expectAbsent(stderr, MISPLACED_TOKEN, "stderr");
      expectAbsent(stdout, MISPLACED_TOKEN, "stdout");
      expect({ code, stdout, stderr }).toEqual({ code: 1, stdout: "", stderr: untaken(place) });
    },
    30_000,
  );
});

/**
 * `harpoc-mcp --url` is the stdio→REST bridge. Its refusals, like the
 * stdio ones, land before the token file is read or any vault is opened; each
 * runs from an empty working directory and home, so a binary that ignored
 * `--url` would meet no vault either. An ambient HARPOC_TOKEN rides along and
 * is no channel for `--url`.
 */
describe("harpoc-mcp --url refusals (spawned binary)", () => {
  it.each([
    {
      label: "--http",
      args: ["--url", "http://127.0.0.1:3000", "--http", "--token-file", "TOKEN"],
      message:
        "Error: --url is not supported with --http. The bridge serves stdio only; the Streamable HTTP listener runs in the vault's own process.",
    },
    {
      label: "--vault-dir",
      args: ["--url", "http://127.0.0.1:3000", "--vault-dir", "VAULT", "--token-file", "TOKEN"],
      message:
        "Error: --url conflicts with --vault-dir. The bridge opens no vault; the REST server at --url holds it.",
    },
    {
      label: "--allow-tokenless",
      args: ["--url", "http://127.0.0.1:3000", "--allow-tokenless"],
      message:
        "Error: --allow-tokenless is not supported with --url. The bridge holds no engine; the REST server verifies the token on every request.",
    },
    {
      label: "no --token-file",
      args: ["--url", "http://127.0.0.1:3000"],
      message:
        "Error: --url requires --token-file <path>. The REST server verifies that token on every request.",
    },
    {
      label: "a scheme other than http(s)",
      args: ["--url", "ftp://127.0.0.1:3000", "--token-file", "TOKEN"],
      message: "Error: --url must use http: or https:.",
    },
    {
      label: "credentials in the URL",
      args: ["--url", "http://agent:s3cret@127.0.0.1:3000", "--token-file", "TOKEN"],
      message: "Error: --url must not carry credentials; pass the token with --token-file.",
    },
    {
      label: "a blank in its path and a flag behind it",
      args: ["--url", "https://127.0.0.1:2/ --pq-key-exchange", "--token-file", "TOKEN"],
      message: "Error: --url must not contain white space or a control character.",
    },
    {
      label: "a line feed behind it, beside a password",
      args: ["--url", "https://agent:s3cret@127.0.0.1:2\n", "--token-file", "TOKEN"],
      message: "Error: --url must not contain white space or a control character.",
    },
  ])(
    "refuses --url with $label before the token file is read or any vault is opened",
    async ({ args, message }) => {
      const tokenFile = join(vaultDir, "no-such-token");
      const result = await spawnMcp(
        args.map((arg) => (arg === "TOKEN" ? tokenFile : arg === "VAULT" ? vaultDir : arg)),
        childEnv({
          HARPOC_TOKEN: BRIDGE_AMBIENT_TOKEN,
          HOME: vaultDir,
          USERPROFILE: vaultDir,
        }),
        vaultDir,
      );
      expectAbsent(result.stderr, URL_PASSWORD);
      expectAbsent(result.stderr, BRIDGE_AMBIENT_TOKEN);
      expectRefusedBeforeAnyVault(result, message);
      expect(result.stderr).not.toContain("Cannot read --token-file");
    },
    30_000,
  );
});

describe("harpoc-mcp --pq-key-exchange (spawned binary)", () => {
  const CORE_CERTS = new URL("../../core/src/__fixtures__/certs/", import.meta.url);
  const CA_FILE = fileURLToPath(new URL("second-ca-cert.pem", CORE_CERTS));

  it("harpoc-mcp --pq-key-exchange without --url, or with a value, is refused before any vault is opened", async () => {
    const tokenFile = join(vaultDir, "no-such-token");
    const requires =
      "Error: --pq-key-exchange requires --url <base>. It governs the bridge's connection to that REST server and nothing else.\n";
    const outcomes: unknown[] = [];
    for (const args of [
      ["--pq-key-exchange"],
      ["--pq-key-exchange", "--http"],
      ["--pq-key-exchange=x", "--url", "https://127.0.0.1:2", "--token-file", tokenFile],
    ]) {
      const env = childEnv({ HOME: vaultDir, USERPROFILE: vaultDir });
      const { code, stdout, stderr } = await spawnMcp(args, env, vaultDir);
      outcomes.push({ code, stdout, stderr });
    }
    expect(outcomes).toEqual([
      { code: 1, stdout: "", stderr: requires },
      { code: 1, stdout: "", stderr: requires },
      { code: 1, stdout: "", stderr: untaken(1) },
    ]);
    expect(readdirSync(vaultDir)).toEqual([]);
  }, 60_000);

  it("harpoc-mcp --pq-key-exchange with an http: --url is refused before the token file is read or any vault is opened", async () => {
    const tokenFile = join(vaultDir, "no-such-token");
    const { code, stdout, stderr } = await spawnMcp(
      ["--url", "http://127.0.0.1:2", "--token-file", tokenFile, "--pq-key-exchange"],
      childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
    );
    expect({ code, stdout, stderr }).toEqual({
      code: 1,
      stdout: "",
      stderr:
        "Error: --pq-key-exchange requires an https: --url. A connection over plain http: has no key exchange.\n",
    });
    expect(readdirSync(vaultDir)).toEqual([]);
  }, 30_000);

  it("harpoc-mcp refuses a misspelt --pq-key-exchange beside --url and a token file, and serves nothing", async () => {
    const tokenFile = join(vaultDir, "token.jwt");
    writeFileSync(tokenFile, `${BRIDGE_PQ_ROW_TOKEN}\n`, "utf8");
    const outcomes: unknown[] = [];
    for (const misspelt of ["--pq-keyexchange", "-PQ-key-exchange"]) {
      const { code, stdout, stderr } = await spawnMcp(
        ["--url", "https://127.0.0.1:2", "--token-file", tokenFile, misspelt],
        childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
        vaultDir,
      );
      outcomes.push({ code, stdout, stderr });
    }
    const refused = { code: 1, stdout: "", stderr: untaken(5) };
    expect(outcomes).toEqual([refused, refused]);
  }, 30_000);

  it("harpoc-mcp refuses --pq-key-exchange where node does not read it as an option, beside --url and a token file and without them, and serves nothing", async () => {
    const tokenFile = join(vaultDir, "token.jwt");
    writeFileSync(tokenFile, `${BRIDGE_PQ_ROW_TOKEN}\n`, "utf8");
    const bridge = ["--url", "https://127.0.0.1:2", "--token-file", tokenFile];
    const outcomes: unknown[] = [];
    for (const args of [
      [...bridge, "-no-color", "--pq-key-exchange"],
      [...bridge, "--host", "--pq-key-exchange"],
      ["-no-color", "--pq-key-exchange"],
      [...bridge, "---pq-key-exchange"],
    ]) {
      const { code, stdout, stderr } = await spawnMcp(
        args,
        childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
        vaultDir,
      );
      outcomes.push({ code, stdout, stderr });
    }
    expect(outcomes).toEqual(
      [5, 5, 1, 5].map((place) => ({ code: 1, stdout: "", stderr: untaken(place) })),
    );
    expect(readdirSync(vaultDir)).toEqual(["token.jwt"]);
  }, 60_000);

  it("harpoc-mcp refuses --pq-key-exchange with a blank or a byte-order mark ahead of it or inside its quotes, beside --url and a token file and without them, and serves nothing", async () => {
    const tokenFile = join(vaultDir, "token.jwt");
    writeFileSync(tokenFile, `${BRIDGE_PQ_ROW_TOKEN}\n`, "utf8");
    const bridge = ["--url", "https://127.0.0.1:2", "--token-file", tokenFile];
    const outcomes: unknown[] = [];
    for (const args of [
      [...bridge, " --pq-key-exchange"],
      [...bridge, "\ufeff--pq-key-exchange"],
      [...bridge, '"--pq-key-exchange"'],
      ["'--pq-key-exchange'"],
    ]) {
      const { code, stdout, stderr } = await spawnMcp(
        args,
        childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
        vaultDir,
      );
      outcomes.push({ code, stdout, stderr });
    }
    expect(outcomes).toEqual(
      [5, 5, 5, 1].map((place) => ({ code: 1, stdout: "", stderr: untaken(place) })),
    );
    expect(readdirSync(vaultDir)).toEqual(["token.jwt"]);
  }, 60_000);

  it("beside --url every call is refused at a server that offers a classical group alone, which the bridge without it is served by", async () => {
    const tokenFile = join(vaultDir, "token.jwt");
    writeFileSync(tokenFile, `${BRIDGE_PQ_ROW_TOKEN}\n`, "utf8");
    const server = await startPqHttpsServer("classical-tls13", {
      cert: readFileSync(CA_FILE, "utf8"),
      key: readFileSync(new URL("second-ca-key.pem", CORE_CERTS), "utf8"),
    });
    const revokeTwice = async (...flags: string[]): Promise<unknown> => {
      const url = `https://127.0.0.1:${String(server.port)}`;
      const client = new Client({ name: "harpoc-pq-row", version: "1.0.0" });
      await client.connect(
        new StdioClientTransport({
          command: process.execPath,
          args: [MCP_ENTRY, "--url", url, "--token-file", tokenFile, ...flags],
          env: childEnv({
            HOME: vaultDir,
            USERPROFILE: vaultDir,
            NODE_EXTRA_CA_CERTS: CA_FILE,
          }) as Record<string, string>,
          cwd: vaultDir,
          stderr: "pipe",
        }),
      );
      try {
        const texts: (string | undefined)[] = [];
        for (const handle of ["secret://pq-row", "secret://pq-row"]) {
          const result = await client.callTool({ name: "revoke_secret", arguments: { handle } });
          const content = result.content as Array<{ type: string; text?: string }>;
          texts.push(result.isError === true ? content[0]?.text : "served");
        }
        return { texts, requests: server.requests, agreed: server.agreed };
      } finally {
        await client.close();
      }
    };
    const refused = `[PQ_KEY_EXCHANGE_REQUIRED] The connection to the harpoc server at https://127.0.0.1:${String(server.port)} requires a post-quantum key exchange, and that server did not agree to one; no request was sent`;
    try {
      expect(await revokeTwice("--pq-key-exchange")).toEqual({
        texts: [refused, refused],
        requests: 0,
        agreed: 0,
      });
      expect(await revokeTwice()).toEqual({
        texts: ["served", "served"],
        requests: 2,
        agreed: 2,
      });
    } finally {
      await server.close();
    }
  }, 30_000);
});

/**
 * The bridge process never resolves `@harpoc/core` — the confinement
 * test's resolve hook (`@harpoc/test-utils`), preloaded with `--import` so
 * the binary stays its own entry. The REST server is never contacted: the
 * bridge forwards nothing until a tool is called, and stdin's EOF (the
 * spawner ends it at once) is its graceful stop.
 */
describe("harpoc-mcp --url holds no engine (spawned binary under the resolve-hook tripwire)", () => {
  const tripwire = resolveTripwireImportUrl(["@harpoc/core"]);

  it("serves stdio as the bridge without resolving @harpoc/core and stops at stdin EOF", async () => {
    const tokenFile = join(vaultDir, "token.jwt");
    writeFileSync(tokenFile, `${BRIDGE_FILE_TOKEN}\n`, "utf8");
    const result = await spawnMcp(
      ["--url", "http://127.0.0.1:2", "--token-file", tokenFile],
      childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
      ["--import", tripwire],
    );
    expectAbsent(result.stderr, BRIDGE_FILE_TOKEN);
    expect(result.stderr).toBe("Harpoc MCP bridge → http://127.0.0.1:2 (stdio)\n");
    expect(result.stdout).toBe("");
    expect(result.code).toBe(0);
    expect(readdirSync(vaultDir)).toEqual(["token.jwt"]);
  }, 30_000);

  it("control: the engine path resolves @harpoc/core under the same hook", async () => {
    const result = await spawnMcp(
      [],
      childEnv({ HARPOC_TOKEN: BRIDGE_CONTROL_TOKEN, HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
      ["--import", tripwire],
    );
    expect(result.stderr).toContain(`${FORBIDDEN_MODULE_MARKER} @harpoc/core`);
    expect(result.stderr).toContain("Error: Vault is locked.");
    expect(result.code).toBe(1);
  }, 30_000);
});

/**
 * The bridge loads the SDK and no `@harpoc/core`, so node's own dispatcher for
 * `NODE_USE_ENV_PROXY` stands in it: the rows drive `list_secrets` through an MCP client over
 * the binary's standard input, both proxy variables at a recorder.
 */
describe("harpoc-mcp --url under NODE_USE_ENV_PROXY=1 (spawned binary)", () => {
  const SECRET = {
    handle: "secret://env-proxy-row",
    name: "env-proxy-row",
    type: "api_key",
    project: null,
    status: "active",
    version: 1,
    createdAt: 1_000,
    updatedAt: 2_000,
    expiresAt: null,
  };
  let recorder: ProxyRecorder;
  let target: Server;
  let targetBase: string;
  const received: unknown[] = [];

  beforeAll(async () => {
    recorder = await startProxyRecorder();
    target = createServer((req, res) => {
      const { authorization, "user-agent": userAgent } = req.headers;
      received.push({ method: req.method, url: req.url, authorization, userAgent });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: [SECRET] }));
    });
    await new Promise<void>((resolvePromise) => {
      target.listen(0, "127.0.0.1", resolvePromise);
    });
    targetBase = `http://127.0.0.1:${String((target.address() as AddressInfo).port)}`;
    const probe = await probeEnvProxy();
    const slots = `undici's dispatcher slots: ${probe.slots.map(String).join(", ")}`;
    expect(probe, slots).toMatchObject({ installed: true });
  }, 30_000);

  afterAll(async () => {
    await recorder.close();
    await new Promise<void>((resolvePromise) => {
      target.closeAllConnections();
      target.close(() => resolvePromise());
    });
  });

  async function bridgeTo(base: string): Promise<Client> {
    const tokenFile = join(vaultDir, "token.jwt");
    writeFileSync(tokenFile, `${BRIDGE_PROXY_ROW_TOKEN}\n`, "utf8");
    const env = envProxyEnv(recorder.url, childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }));
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [MCP_ENTRY, "--url", base, "--token-file", tokenFile],
      env,
      cwd: vaultDir,
      stderr: "pipe",
    });
    const client = new Client({ name: "harpoc-env-proxy-row", version: "1.0.0" });
    await client.connect(transport);
    return client;
  }

  it("list_secrets on an https: base URL goes to the server itself, and the proxy receives nothing", async () => {
    let connections = 0;
    const tlsTarget = await listenOnLoopback(
      createTcpServer((socket) => {
        connections += 1;
        socket.destroy();
      }),
    );
    recorder.seen.length = 0;
    const client = await bridgeTo(`https://127.0.0.1:${String(tlsTarget.port)}`);
    try {
      const result = await client.callTool({ name: "list_secrets", arguments: {} });

      expect({ proxy: recorder.seen, connections }).toEqual({ proxy: [], connections: 1 });
      expect(result.isError).toBe(true);
    } finally {
      await client.close();
      await tlsTarget.close();
    }
  }, 30_000);

  it("answers list_secrets from the server at --url, the bearer sent to it, the proxy receiving nothing", async () => {
    recorder.seen.length = 0;
    const client = await bridgeTo(targetBase);
    try {
      const result = await client.callTool({ name: "list_secrets", arguments: {} });
      const content = result.content as Array<{ type: string; text?: string }>;

      expect({
        proxy: recorder.seen,
        answer: JSON.parse(content[0]?.text ?? "null") as unknown,
      }).toEqual({
        proxy: [],
        answer: [
          {
            handle: SECRET.handle,
            name: SECRET.name,
            type: SECRET.type,
            project: null,
            status: SECRET.status,
            version: SECRET.version,
            created_at: SECRET.createdAt,
            updated_at: SECRET.updatedAt,
            expires_at: null,
          },
        ],
      });
      expect(received).toEqual([
        {
          method: "GET",
          url: "/api/v1/secrets",
          authorization: `Bearer ${BRIDGE_PROXY_ROW_TOKEN}`,
          userAgent: `harpoc-sdk/${HARPOC_VERSION}`,
        },
      ]);
    } finally {
      await client.close();
    }
  }, 30_000);
});

/**
 * The listener's engine is a daemon's: `--http` declares it, with no path of its own, once the
 * engine is built; on its standard input alone the server declares nothing. A preload wraps
 * `declareDaemon` on the engine module the binary itself resolves (core's entry through
 * mcp-server's own link, with links followed as Node's resolver follows them) and writes each call
 * to fd 2; both starts then meet the empty directory's locked vault.
 */
describe("harpoc-mcp declares the daemon under --http alone (spawned binary)", () => {
  const DECLARED = "DAEMON_DECLARED";
  const preload = enginePreload(
    "const declare = VaultEngine.prototype.declareDaemon;\n" +
      "VaultEngine.prototype.declareDaemon = function (paths) {\n" +
      `  writeSync(2, "${DECLARED} " + JSON.stringify(paths) + "\\n");\n` +
      "  return declare.call(this, paths);\n" +
      "};\n",
  );

  it("harpoc-mcp --http declares the daemon with no path, once, before the vault is found locked", async () => {
    const result = await spawnMcp(
      ["--vault-dir", vaultDir, "--http"],
      childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
      ["--import", preload],
    );
    expect(result.stderr).toContain(`${DECLARED} {"protectedDirs":[],"protectedFiles":[]}\n`);
    expect(result.stderr.split(DECLARED).length - 1).toBe(1);
    expect(result.stderr).toContain("Error: Vault is locked.");
    expect(result.code).toBe(1);
  }, 30_000);

  it("harpoc-mcp on its standard input alone declares no daemon", async () => {
    const result = await spawnMcp(
      ["--vault-dir", vaultDir],
      childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
      ["--import", preload],
    );
    expect(result.stderr).not.toContain(DECLARED);
    expect(result.stderr).toContain("Error: Vault is locked.");
    expect(result.code).toBe(1);
  }, 30_000);
});

/**
 * A start whose session load answers false erases the session file where it has expired, and
 * only there, before it refuses with the locked line. The session file is written by hand (none
 * protector, as the child runs under `HARPOC_SESSION_KEYSTORE=off`), the vault's id by the store.
 */
describe("harpoc-mcp's start over a session file it cannot load (spawned binary)", () => {
  const LOCKED = {
    code: 1,
    failures: ["Error: Vault is locked. Run `harpoc unlock` first."],
  };

  function writeSessionFile(overrides: Partial<SessionFile>): string {
    const b64 = (text: string): string => Buffer.from(text).toString("base64");
    const sessionPath = join(vaultDir, SESSION_FILE_NAME);
    const session = SessionManager.createSessionData(
      "01890000-0000-7000-8000-000000000001",
      "vault-1",
      b64("session-key"),
      b64("a"),
      b64("b"),
      b64("c"),
      b64("d"),
      b64("e"),
      b64("f"),
      b64("g"),
      b64("h"),
      b64("i"),
    );
    writeFileSync(sessionPath, JSON.stringify({ ...session, ...overrides }));
    return sessionPath;
  }

  function runLocked(): Promise<McpResult> {
    return spawnMcp(
      ["--vault-dir", vaultDir],
      childEnv({ HARPOC_SESSION_KEYSTORE: "off", HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
    );
  }

  it("an expired session file: the locked line, exit 1, the file erased", async () => {
    const sessionPath = writeSessionFile({ expires_at: Date.now() - 1_000 });

    const result = await runLocked();

    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual(LOCKED);
    expect(existsSync(sessionPath)).toBe(false);
  }, 30_000);

  it("a misspelt --vault-dir is refused by its place, exit 1: the default vault, which the start would open in its stead, keeps its expired session file", async () => {
    const defaultVault = join(vaultDir, VAULT_DIR_NAME);
    mkdirSync(defaultVault);
    const sessionPath = join(defaultVault, SESSION_FILE_NAME);
    renameSync(writeSessionFile({ expires_at: Date.now() - 1_000 }), sessionPath);

    const result = await spawnMcp(
      ["--valut-dir", join(vaultDir, "elsewhere")],
      childEnv({ HARPOC_SESSION_KEYSTORE: "off", HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
    );

    expect({ ...result, kept: existsSync(sessionPath) }).toEqual({
      code: 1,
      stdout: "",
      stderr: untaken(1),
      kept: true,
    });
  }, 30_000);

  it("a live session file of another vault: the locked line, exit 1, the file as it was", async () => {
    const store = new SqliteStore(join(vaultDir, VAULT_DB_NAME));
    try {
      store.setMeta("vault_id", "vault-2");
    } finally {
      store.close();
    }
    const sessionPath = writeSessionFile({ vault_id: "vault-1" });
    const before = readFileSync(sessionPath);

    const result = await runLocked();

    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual(LOCKED);
    expect(readFileSync(sessionPath).equals(before)).toBe(true);
  }, 30_000);
});

/**
 * A failed start and the last resort print fixed words and no stack: each preload makes core's
 * `loadSession` fail its own way on the empty directory's vault.
 */
describe("harpoc-mcp's failed start and last resort (spawned binary)", () => {
  const STACK_FRAME = /\n\s+at /;
  const STOP_DURING_LOAD = "preload: a stop arrived during the session load";
  const STOP_DURING_ERASE = "preload: a stop arrived during the session erase";

  function runWithPreload(patch: string): Promise<McpResult> {
    return spawnMcp(
      ["--vault-dir", vaultDir],
      childEnv({ HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
      ["--import", enginePreload(patch)],
    );
  }

  it("a start that rejects with a plain Error prints one fixed Fatal line", async () => {
    const result = await runWithPreload(
      "VaultEngine.prototype.loadSession = function () {\n" +
        `  return Promise.reject(new Error(${JSON.stringify(MARKER)}));\n` +
        "};\n",
    );
    expectAbsent(result.stderr, MARKER, "stderr");
    expect(STACK_FRAME.test(result.stderr)).toBe(false);
    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual({
      code: 1,
      failures: ["Fatal: the start failed unexpectedly"],
    });
    expect(result.stdout).toBe("");
  }, 30_000);

  it("a start that rejects behind the engine's load with a code its load would name prints the line without it", async () => {
    const result = await runWithPreload(
      "VaultEngine.prototype.loadSession = function () {\n" +
        '  return Promise.reject(Object.assign(new Error("x"), { code: "ERR_DLOPEN_FAILED" }));\n' +
        "};\n",
    );
    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual({
      code: 1,
      failures: ["Fatal: the start failed unexpectedly"],
    });
    expect(result.stdout).toBe("");
  }, 30_000);

  it.each([
    {
      label: "an unhandled rejection",
      raise: `Promise.reject(new Error(${JSON.stringify(MARKER)}));`,
    },
    {
      label: "an uncaught exception",
      raise: `throw new Error(${JSON.stringify(MARKER)});`,
    },
    { label: "a rejection with undefined", raise: "Promise.reject(undefined);" },
    { label: "a thrown string", raise: `throw ${JSON.stringify(MARKER)};` },
    {
      label: "a thrown object whose message getter throws",
      raise: `throw Object.defineProperty({}, "message", { get() { throw new Error(${JSON.stringify(MARKER)}); } });`,
    },
  ])(
    "$label prints the last resort",
    async ({ raise }) => {
      const result = await runWithPreload(
        "VaultEngine.prototype.loadSession = function () {\n" +
          `  setTimeout(() => { ${raise} }, 0);\n` +
          "  return new Promise(() => {});\n" +
          "};\n",
      );
      expectAbsent(result.stderr, MARKER, "stderr");
      expect(STACK_FRAME.test(result.stderr)).toBe(false);
      expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual({
        code: 1,
        failures: ["Fatal: the process failed unexpectedly"],
      });
      expect(result.stdout).toBe("");
    },
    30_000,
  );

  it("a VaultError's message prints on the last resort's one line", async () => {
    const result = await runWithPreload(
      `import { VaultError } from ${JSON.stringify(SHARED_ENTRY)};\n` +
        "VaultEngine.prototype.loadSession = function () {\n" +
        '  setTimeout(() => { Promise.reject(new VaultError("INTERNAL_ERROR", "a fixed text")); }, 0);\n' +
        "  return new Promise(() => {});\n" +
        "};\n",
    );
    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual({
      code: 1,
      failures: ["Fatal: a fixed text"],
    });
    expect(result.stdout).toBe("");
  }, 30_000);

  it("a stop during the load of a locked vault exits 0 in silence", async () => {
    const result = await runWithPreload(
      "const load = VaultEngine.prototype.loadSession;\n" +
        "VaultEngine.prototype.loadSession = function (...args) {\n" +
        `  writeSync(2, ${JSON.stringify(`${STOP_DURING_LOAD}\n`)});\n` +
        '  process.emit("SIGTERM");\n' +
        "  return load.apply(this, args);\n" +
        "};\n",
    );
    expect(result.stderr).toContain(STOP_DURING_LOAD);
    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual({
      code: 0,
      failures: [],
    });
    expect(result.stdout).toBe("");
  }, 30_000);

  it("a stop during the erase of a locked vault's expired session exits 0 in silence", async () => {
    const result = await runWithPreload(
      "const erase = VaultEngine.prototype.eraseExpiredSession;\n" +
        "VaultEngine.prototype.eraseExpiredSession = function (...args) {\n" +
        `  writeSync(2, ${JSON.stringify(`${STOP_DURING_ERASE}\n`)});\n` +
        '  process.emit("SIGTERM");\n' +
        "  return erase.apply(this, args);\n" +
        "};\n",
    );
    expect(result.stderr).toContain(STOP_DURING_ERASE);
    expect({ code: result.code, failures: failureLines(result.stderr) }).toEqual({
      code: 0,
      failures: [],
    });
    expect(result.stdout).toBe("");
  }, 30_000);
});

/**
 * Each node outside the range is the running one under a preload; a real one runs in ci.yml's
 * `below-floor` job. The binary loads twice: its own graph, then the engine's, which the bridge
 * never asks for. The stub refuses before either, the bridge included.
 */
describe("harpoc-mcp and the node range (spawned binary)", () => {
  const NEED =
    "Harpoc needs Node.js 24.21 or later on the 24 line, or 26.15.1 or later, with OpenSSL 3.5 or later";
  const LOCKED = "Error: Vault is locked. Run `harpoc unlock` first.\n";
  const LOADED = "zq-main-loaded\n";
  /**
   * Node 26 itself writes the place in its own loader ahead of the line where a module throws
   * undefined, with CRLF on win32: that frame or nothing, its source line without the `:`, `/`
   * or `\` that a path, a stack frame or an error's own line holds.
   */
  const UNLOADED_BEHIND_NODES_FRAME: unknown = expect.stringMatching(
    /^(?:\r?\nnode:internal\/[\w/]+:\d+\r?\n +[^\r\n:/\\]+\r?\n *\^\r?\n)?Fatal: the program could not be loaded\n$/,
  );
  const LOADS = [
    {
      of: "own graph",
      module: "/mcp-server/dist/bridge.js",
      words: "the program could not be loaded",
    },
    { of: "engine", module: "/core/dist/index.js", words: "the start failed unexpectedly" },
  ];

  function runUnder(preloads: string[], args: string[]): Promise<McpResult> {
    return spawnMcp(
      args,
      childEnv({ HARPOC_SESSION_KEYSTORE: "off", HOME: vaultDir, USERPROFILE: vaultDir }),
      vaultDir,
      preloads.flatMap((url) => ["--import", url]),
    );
  }

  it.each(
    (
      [
        ["22.24.0", "3.0.17"],
        ["24.21.0", "3.0.15"],
      ] as const
    ).flatMap(([node, openssl]) =>
      (["--vault-dir", "--url"] as const).map((start) => [node, openssl, start] as const),
    ),
  )(
    "node %s on OpenSSL %s, %s: the refusal alone, exit 1",
    async (node, openssl, start) => {
      const bridge = start === "--url";
      const tokenFile = join(vaultDir, "token");
      if (bridge) writeFileSync(tokenFile, BRIDGE_FILE_TOKEN);
      const result = await runUnder(
        [
          nodeVersionImportUrl(node, { openssl }),
          modulePreludeImportUrl(
            "/mcp-server/dist/main.js",
            `process.stderr.write(${JSON.stringify(LOADED)});`,
          ),
        ],
        bridge
          ? ["--url", "http://127.0.0.1:1", "--token-file", tokenFile]
          : ["--vault-dir", vaultDir],
      );
      expect(result).toEqual({
        code: 1,
        stdout: "",
        stderr: `Error: ${NEED}; this is v${node} with OpenSSL ${openssl}\n`,
      });
      expect(readdirSync(vaultDir)).toEqual(bridge ? ["token"] : []);
    },
    30_000,
  );

  it("importing the library and the binary's entry on a node outside the range prints nothing and exits 0", async () => {
    const entries = [resolve(dirname(MCP_ENTRY), "lib.js"), MCP_ENTRY];
    expect(
      await spawnNode(
        [
          "--import",
          nodeVersionImportUrl("22.24.0", { openssl: "3.0.17" }),
          "--input-type=module",
          "-e",
          entries.map((path) => `import ${JSON.stringify(pathToFileURL(path).href)};`).join("\n"),
        ],
        "an import of the library and the entry",
        childEnv(),
        vaultDir,
      ),
    ).toEqual({ code: 0, stdout: "", stderr: "" });
  }, 30_000);

  it("the running node: the locked line alone on standard error", async () => {
    expect(await runUnder([], ["--vault-dir", vaultDir])).toEqual({
      code: 1,
      stdout: "",
      stderr: LOCKED,
    });
  }, 30_000);

  it.each([
    {
      label: "a module of its own graph that throws",
      module: "/mcp-server/dist/bridge.js",
      prelude: `throw new Error(${JSON.stringify(MARKER)});`,
      line: "Fatal: the program could not be loaded\n",
    },
    {
      label: "a rejection nobody handles as it loads",
      module: "/mcp-server/dist/bridge.js",
      prelude: `Promise.reject(new Error(${JSON.stringify(MARKER)}));\nawait new Promise(() => {});`,
      line: "Fatal: the process failed unexpectedly\n",
    },
    {
      label: "a module of the engine that throws",
      module: "/core/dist/index.js",
      prelude: `throw new Error(${JSON.stringify(MARKER)});`,
      line: "Fatal: the start failed unexpectedly\n",
    },
    ...LOADS.flatMap(({ of, module, words }) => [
      {
        label: `${of}: a listed code`,
        module,
        prelude: `throw Object.assign(new Error(${JSON.stringify(MARKER)}), { code: "ERR_DLOPEN_FAILED" });`,
        line: `Fatal: ${words} (ERR_DLOPEN_FAILED)\n`,
      },
      {
        label: `${of}: an unlisted code`,
        module,
        prelude: `throw Object.assign(new Error("x"), { code: ${JSON.stringify(MARKER)} });`,
        line: `Fatal: ${words}\n`,
      },
      {
        label: `${of}: a code that is no string`,
        module,
        prelude: 'throw Object.assign(new Error("x"), { code: ["ERR_DLOPEN_FAILED"] });',
        line: `Fatal: ${words}\n`,
      },
    ]),
    {
      label: "own graph: undefined thrown",
      module: "/mcp-server/dist/bridge.js",
      prelude: "throw undefined;",
      line: UNLOADED_BEHIND_NODES_FRAME,
    },
    {
      label: "own graph: a code getter that throws",
      module: "/mcp-server/dist/bridge.js",
      prelude: `throw Object.defineProperty({}, "code", { get() { throw new Error(${JSON.stringify(MARKER)}); } });`,
      line: "Fatal: the program could not be loaded\n",
    },
    {
      label: "engine: an unlisted errno code",
      module: "/core/dist/index.js",
      prelude: 'throw Object.assign(new Error("x"), { code: "EPERM" });',
      line: "Fatal: the start failed unexpectedly (EPERM)\n",
    },
  ])(
    "in the range, $label: one fixed line, exit 1",
    async ({ module, prelude, line }) => {
      const result = await runUnder(
        [modulePreludeImportUrl(module, prelude)],
        ["--vault-dir", vaultDir],
      );
      expectAbsent(result.stderr, MARKER, "stderr");
      expect(result).toEqual({ code: 1, stdout: "", stderr: line });
    },
    30_000,
  );

  it("in the range, a load of its own graph that never settles: nothing printed, exit 1", async () => {
    expect(
      await runUnder(
        [modulePreludeImportUrl("/mcp-server/dist/bridge.js", "await new Promise(() => {});")],
        ["--vault-dir", vaultDir],
      ),
    ).toEqual({ code: 1, stdout: "", stderr: "" });
  }, 30_000);

  it("in the range, a load of the engine that never settles: nothing printed, exit 1", async () => {
    expect(
      await runUnder(
        [modulePreludeImportUrl("/core/dist/index.js", "await new Promise(() => {});")],
        ["--vault-dir", vaultDir],
      ),
    ).toEqual({ code: 1, stdout: "", stderr: "" });
  }, 30_000);
});

describe("harpoc-mcp's built entry's mode", () => {
  it.runIf(process.platform !== "win32")(
    "dist/index.js carries the execute bits a link to it runs by",
    () => {
      expect(statSync(MCP_ENTRY).mode & 0o111).toBe(0o111);
    },
  );
});
