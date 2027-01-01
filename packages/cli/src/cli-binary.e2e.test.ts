import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  auditChainAnchorSchema,
  HARPOC_VERSION,
  MAX_HTTP_RESPONSE_BYTES,
  SESSION_FILE_NAME,
  VAULT_DB_NAME,
} from "@harpoc/shared";
import { SqliteStore } from "@harpoc/core";
import type { AuditChainAnchor } from "@harpoc/shared";
import {
  envProxyEnv,
  expectAbsent,
  isAlive,
  leashedHold,
  listenOnLoopback,
  modulePreludeImportUrl,
  nodeVersionImportUrl,
  probeEnvProxy,
  startPqHttpsServer,
  startProxyRecorder,
  TOKENLESS_WARNING,
} from "@harpoc/test-utils";
import type { LoopbackListener, ProxyRecorder } from "@harpoc/test-utils";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");
const MASTER_PASSWORD = "smoke-master-pw-1";
const CLIENT_SECRET = "smoke-cc-s3cret-value";
const DEVICE_USER_CODE = "SMOKE-1234";

let vaultDir: string;
let tokenServer: Server;
let tokenServerUrl: string;
let tokenHandler: (req: IncomingMessage, res: ServerResponse) => void;
/** Every runCli child's output. The client-secret sweep reads it behind the last oauth connect case — oauth/connect.ts is the one reader of HARPOC_OAUTH_CLIENT_SECRET — so a new such case goes ahead of it, and later spawns are not swept. */
const capturedOutputs: string[] = [];

interface CliResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

const CHILD_TIMEOUT_MS = 25_000;
const KILL_GRACE_MS = 2_000;
const TARGET_VALUE = "value-123";
const PROXY_ROW_TOKEN = "cli.env-proxy.token";
const CORE_CERTS = new URL("../../core/src/__fixtures__/certs/", import.meta.url);

interface SpawnOptions {
  stdin?: string;
  timeoutMs?: number;
  cwd?: string;
}

/** The subcommand words before the first flag: a rejection never prints a flag's value. */
function commandName(args: string[]): string {
  const firstFlag = args.findIndex((arg) => arg.startsWith("-"));
  return (firstFlag === -1 ? args : args.slice(0, firstFlag)).join(" ");
}

function spawnNode(
  argv: string[],
  name: string,
  env: NodeJS.ProcessEnv,
  options: SpawnOptions = {},
): Promise<CliResult> {
  const timeoutMs = options.timeoutMs ?? CHILD_TIMEOUT_MS;
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, argv, { env, cwd: options.cwd, windowsHide: true });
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
      }, timeoutMs),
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
            `${name} (pid ${String(child.pid)}) timed out after ${String(timeoutMs)} ms and was killed (${String(child.signalCode)}); stderr so far:\n${stderr}`,
          ),
        );
        return;
      }
      resolvePromise({ code, stdout, stderr });
    });
    if (options.stdin !== undefined) {
      child.stdin.write(options.stdin);
    }
    child.stdin.end();
  });
}

function spawnCli(
  dir: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  options?: SpawnOptions,
): Promise<CliResult> {
  return spawnNode(
    [CLI_PATH, "--vault-dir", dir, ...args],
    `harpoc ${commandName(args)}`,
    env,
    options,
  );
}

async function runCli(args: string[], options?: SpawnOptions): Promise<CliResult> {
  // This helper drives `secret set`/`secret rotate` (which now read
  // HARPOC_TOKEN as a fallback) with no --token, expecting the trusted
  // local path — so an operator's ambient HARPOC_TOKEN must not leak into
  // the spawned child (it would be verified against a foreign JWT and
  // refused). Tests that need an ambient token set it explicitly on
  // their own separate spawn call, not through this helper.
  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    HARPOC_OAUTH_CLIENT_SECRET: CLIENT_SECRET,
  };
  delete childEnv.HARPOC_TOKEN;
  const result = await spawnCli(vaultDir, args, childEnv, options);
  capturedOutputs.push(result.stdout, result.stderr);
  return result;
}

/** kill(), SIGKILL after the grace, settled on `close`: no later case meets a live child. */
function stopChild(child: ChildProcess): Promise<void> {
  return new Promise((resolvePromise, rejectPromise) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolvePromise();
      return;
    }
    if (child.pid === undefined) {
      child.kill();
      resolvePromise();
      return;
    }
    const timers: NodeJS.Timeout[] = [];
    child.once("close", () => {
      for (const timer of timers) clearTimeout(timer);
      resolvePromise();
    });
    child.kill();
    timers.push(
      setTimeout(() => {
        child.kill("SIGKILL");
        timers.push(
          setTimeout(() => {
            rejectPromise(
              new Error(
                `child pid ${String(child.pid)} did not close within ${String(2 * KILL_GRACE_MS)} ms of kill() and SIGKILL`,
              ),
            );
          }, KILL_GRACE_MS),
        );
      }, KILL_GRACE_MS),
    );
  });
}

async function registerAgents(...names: string[]): Promise<void> {
  for (const name of names) {
    const result = await runCli(["agent", "register", name]);
    // Idempotent: a re-run against a surviving vault directory finds the agent
    // already registered, which is not a failure of the smoke.
    if (result.code !== 0 && !result.stderr.includes("AGENT_EXISTS")) {
      throw new Error(
        `harpoc agent register ${name} failed (exit ${String(result.code)}): ${result.stderr}`,
      );
    }
  }
}

beforeAll(async () => {
  tokenServer = createServer((req, res) => {
    tokenHandler(req, res);
  });
  await new Promise<void>((resolvePromise) => {
    tokenServer.listen(0, "127.0.0.1", () => resolvePromise());
  });
  const addr = tokenServer.address() as { port: number };
  tokenServerUrl = `http://127.0.0.1:${addr.port}`;
  tokenHandler = (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ access_token: "smoke-access-token", expires_in: 3600 }));
  };

  vaultDir = join(tmpdir(), `harpoc-smoke-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(vaultDir, { recursive: true });
  expect(existsSync(CLI_PATH)).toBe(true);

  // Real binary, real argon2, piped-stdin password prompts (init asks twice).
  const init = await runCli(["init"], {
    stdin: `${MASTER_PASSWORD}\n${MASTER_PASSWORD}\n`,
    timeoutMs: 55_000,
  });
  if (init.code !== 0) {
    throw new Error(`harpoc init failed (exit ${String(init.code)}): ${init.stderr}`);
  }

  // The v1.4 registration gate refuses an unregistered agent-typed subject, and
  // `auth token` defaults to the agent-typed subject "cli-user".
  await registerAgents("cli-user", "demo-agent");
}, 60_000);

afterAll(() => {
  tokenServer.close();
  rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("compiled binary smoke: oauth connect (client_credentials)", () => {
  it("connects an OAuth secret end-to-end against a loopback provider", async () => {
    const result = await runCli([
      "oauth",
      "connect",
      "smoke-cc",
      "--client-credentials",
      "--provider",
      "custom",
      "--client-id",
      "smoke-client",
      "--token-endpoint",
      tokenServerUrl,
      "--json",
    ]);

    expect(result.code).toBe(0);
    const printed = JSON.parse(result.stdout) as Record<string, unknown>;
    expect(printed.status).toBe("authorized");
    expect(printed.handle).toBe("secret://smoke-cc");
  }, 30_000);

  it("secret get shows the connected secret as an active oauth_token", async () => {
    const result = await runCli(["secret", "get", "secret://smoke-cc", "--json"]);

    expect(result.code).toBe(0);
    const info = JSON.parse(result.stdout) as Record<string, unknown>;
    expect(info.status).toBe("active");
    expect(info.type).toBe("oauth_token");
  }, 30_000);

  it("a failing token endpoint exits 1 and never reports authorized (negative control)", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_client" }));
    };

    const result = await runCli([
      "oauth",
      "connect",
      "smoke-cc-fail",
      "--client-credentials",
      "--provider",
      "custom",
      "--client-id",
      "smoke-client",
      "--token-endpoint",
      tokenServerUrl,
      "--json",
    ]);

    expect(result.code).toBe(1);
    expect(result.stdout).not.toContain("authorized");
    expect(result.stderr).toContain("OAUTH");
  }, 30_000);
});

describe("compiled binary smoke: oauth connect --device", () => {
  let device: LoopbackListener;

  beforeAll(async () => {
    device = await listenOnLoopback(
      createServer((_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            device_code: "smoke-device-code",
            user_code: DEVICE_USER_CODE,
            verification_uri: "https://example.com/device",
            interval: 1,
            expires_in: 600,
          }),
        );
      }),
    );
  });

  afterAll(() => device.close());

  const connect = (name: string, timeout: string): Promise<CliResult> =>
    runCli([
      "oauth",
      "connect",
      name,
      "--device",
      "--provider",
      "custom",
      "--client-id",
      "smoke-client",
      "--token-endpoint",
      tokenServerUrl,
      "--device-endpoint",
      `http://127.0.0.1:${String(device.port)}`,
      "--timeout",
      timeout,
    ]);

  it("the command waits over the pauses between its polls and connects once the user has granted", async () => {
    let polls = 0;
    tokenHandler = (_req, res) => {
      polls += 1;
      const granted = polls > 1;
      res.writeHead(granted ? 200 : 400, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify(
          granted
            ? { access_token: "smoke-device-token", expires_in: 3600 }
            : { error: "authorization_pending" },
        ),
      );
    };

    const result = await connect("smoke-device", "60");

    expect(result.stderr).toContain("OK: OAuth secret connected: secret://smoke-device");
    expect([result.code, polls]).toEqual([0, 2]);
  }, 30_000);

  it("the command lives to its --timeout: exit 1, its sentence, and behind the exit one failed row", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "authorization_pending" }));
    };

    const result = await connect("smoke-device-timeout", "2");

    expect(result.stderr).toMatch(
      /Error: \[OAUTH_CALLBACK_TIMEOUT\] Device authorization timed out after \d+s - the secret remains pending; re-run 'oauth connect' to retry/,
    );
    expect(result.code).toBe(1);
    const trail = await runCli(["audit", "--event", "oauth.callback", "--failed", "--json"]);
    const rows = JSON.parse(trail.stdout) as { detail: { action?: string } }[];
    expect(rows.map(({ detail }) => detail).filter(({ action }) => action === "poll")).toEqual([
      { status: "pending", action: "poll", error: "OAUTH_CALLBACK_TIMEOUT" },
    ]);
  }, 30_000);
});

describe("compiled binary smoke: what every oauth connect case printed", () => {
  it("the client secret never appears in any stdout/stderr", () => {
    for (const output of capturedOutputs) {
      expectAbsent(output, CLIENT_SECRET);
    }
    const devices = capturedOutputs.filter((output) => output.includes(DEVICE_USER_CODE));
    expect(devices).toHaveLength(2);
  });
});

describe("compiled binary smoke: audit anchor / verify --anchor", () => {
  it("anchor prints schema-valid JSON to stdout and the off-host guidance to stderr", async () => {
    const result = await runCli(["audit", "anchor"]);
    expect(result.code).toBe(0);
    const anchor = auditChainAnchorSchema.parse(JSON.parse(result.stdout));
    expect(anchor.last_id).toBeGreaterThan(0);
    expect(result.stderr).toContain("OFF-HOST");
    expect(result.stdout).not.toContain("OFF-HOST");
  }, 30_000);

  it("anchor --out, verify --anchor roundtrip, truncation detection", async () => {
    const anchorPath = join(vaultDir, "smoke.anchor");
    const anchored = await runCli(["audit", "anchor", "--out", anchorPath]);
    expect(anchored.code).toBe(0);
    const anchor = auditChainAnchorSchema.parse(
      JSON.parse(readFileSync(anchorPath, "utf8")),
    ) as AuditChainAnchor;

    const clean = await runCli(["audit", "verify", "--anchor", anchorPath]);
    expect(clean.code).toBe(0);
    expect(clean.stdout).toContain(`Anchor OK — row ${anchor.last_id} intact`);
    expect(clean.stdout).toContain("Tail link: row");

    // Attacker deletes the anchored tail row directly in the DB.
    const store = new SqliteStore(join(vaultDir, VAULT_DB_NAME));
    try {
      store.db.prepare("DELETE FROM audit_log WHERE id >= ?").run(anchor.last_id);
    } finally {
      store.close();
    }

    // The plain verify stays blind to the truncation — the pinned vulnerability.
    const plain = await runCli(["audit", "verify"]);
    expect(plain.code).toBe(0);

    const detected = await runCli(["audit", "verify", "--anchor", anchorPath]);
    expect(detected.code).toBe(1);
    expect(detected.stderr).toContain("FAILS the anchor check");
  }, 30_000);
});

describe("compiled binary smoke: transactional audit writes", () => {
  it("audit verify exits 0 after a lifecycle incl. an acknowledged-interpreter grant", async () => {
    const set = await runCli(["secret", "set", "atomic-smoke"], { stdin: "smoke-value\n" });
    expect(set.code).toBe(0);

    // Grant + interpreter acknowledgement commit as one multi-row transaction.
    const allow = await runCli([
      "secret",
      "allow",
      "secret://atomic-smoke",
      "--command",
      process.execPath,
      "--acknowledge-interpreter",
    ]);
    expect(allow.code).toBe(0);

    const rotate = await runCli(["secret", "rotate", "secret://atomic-smoke"], {
      stdin: "smoke-value-2\n",
    });
    expect(rotate.code).toBe(0);

    const verify = await runCli(["audit", "verify"]);
    expect(verify.code).toBe(0);
  }, 60_000);
});

describe("compiled binary smoke: audit table attribution", () => {
  it("the audit table carries a Principal column; trusted-local rows render '-'", async () => {
    const audit = await runCli(["audit", "--limit", "5"]);
    expect(audit.code).toBe(0);
    const [header = "", , ...rows] = audit.stdout.split("\n");
    const start = header.indexOf("Principal");
    const end = header.indexOf("IP");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const dataRows = rows.filter((row) => row.trim() !== "");
    expect(dataRows.length).toBeGreaterThan(0);
    // Every row of this CLI-only lifecycle is the trusted local path:
    // NULL principal columns render "-", never a fabricated "local".
    for (const row of dataRows) expect(row.slice(start, end).trim()).toBe("-");
    expect(audit.stdout).not.toContain("local");
  }, 30_000);
});

describe("compiled binary smoke: stdio MCP token gate", () => {
  it("server start --mcp without a token exits 1 with the TOKEN_REQUIRED guidance", async () => {
    const result = await runCli(["server", "start", "--mcp"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("TOKEN_REQUIRED");
    expect(result.stderr).toContain("harpoc auth token");
    expect(result.stderr).toContain("--allow-tokenless");
  }, 30_000);

  it("server start --mcp --allow-tokenless starts with the unrestricted warning", async () => {
    // An inherited ambient HARPOC_TOKEN would conflict with the documented
    // refusal rule and make this test env-flaky — strip it, same as runCli.
    const childEnv = { ...process.env };
    delete childEnv.HARPOC_TOKEN;
    const child = spawn(
      process.execPath,
      [CLI_PATH, "--vault-dir", vaultDir, "server", "start", "--mcp", "--allow-tokenless"],
      { env: childEnv, windowsHide: true },
    );
    let stderr = "";
    try {
      await new Promise<void>((resolvePromise, rejectPromise) => {
        const timer = setTimeout(() => {
          rejectPromise(new Error(`server never reported ready: ${stderr}`));
        }, 25_000);
        child.stderr.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
          if (stderr.includes("MCP server running on stdio")) {
            clearTimeout(timer);
            resolvePromise();
          }
        });
        child.on("error", (err) => {
          clearTimeout(timer);
          rejectPromise(err);
        });
        child.on("close", (code) => {
          clearTimeout(timer);
          rejectPromise(new Error(`exited early (${String(code)}): ${stderr}`));
        });
      });
      expect(stderr).toContain(TOKENLESS_WARNING);
    } finally {
      await stopChild(child);
    }
  }, 30_000);

  // The waiver the previous test triggered must survive the process that
  // made it — stderr is a log pipe, the chain is the record.
  it("the tokenless start left a verifiable server.start row in the audit trail", async () => {
    const audit = await runCli(["audit", "--json", "--event", "server.start"]);
    expect(audit.code).toBe(0);
    const rows = JSON.parse(audit.stdout) as Array<{
      event_type: string;
      success: boolean;
      principal_type: string | null;
      detail: { tokenless?: boolean; transport?: string } | null;
    }>;
    expect(rows.length).toBeGreaterThan(0);
    // The refusal case above shares this vault and now leaves its own failed
    // server.start row, so pick the waiver row by its detail.
    const row = rows.find((r) => r.detail?.tokenless === true);
    expect(row).toBeDefined();
    expect(row?.event_type).toBe("server.start");
    expect(row?.success).toBe(true);
    expect(row?.detail?.tokenless).toBe(true);
    expect(row?.detail?.transport).toBe("stdio");
    expect(row?.principal_type).toBeNull();

    const table = await runCli(["audit", "--limit", "50"]);
    expect(table.code).toBe(0);
    expect(table.stdout).toContain("server.start");

    const verify = await runCli(["audit", "verify"]);
    expect(verify.code).toBe(0);
  }, 30_000);
});

// Windows is the platform where isolation is unsupported by design, so the
// compiled binary exercises the REAL fail-closed refusal path — no test
// hook, no mock (the third pinning level for the refusal).
describe.skipIf(process.platform !== "win32")(
  "compiled binary smoke: network-isolation refusal (Windows)",
  () => {
    it("a policy-demanding process use exits 1 and the denial is audited", async () => {
      const set = await runCli(["secret", "set", "net-refuse"], {
        stdin: "refuse-secret-value\n",
      });
      expect(set.code).toBe(0);

      const allow = await runCli([
        "secret",
        "allow",
        "secret://net-refuse",
        "--command",
        process.execPath,
        "--acknowledge-interpreter",
        "--network-isolation",
      ]);
      expect(allow.code).toBe(0);

      const use = await runCli([
        "secret",
        "use",
        "secret://net-refuse",
        "--action",
        "process",
        "--command",
        process.execPath,
        "--arg=-e",
        "--arg=process.exit(0)",
        "--env-var",
        "TOKEN",
        "--json",
      ]);
      expect(use.code).toBe(1);
      expect(use.stderr).toContain("NETWORK_ISOLATION_UNAVAILABLE");
      // The payload must never have run: a refusal happens BEFORE any spawn.
      expect(use.stdout).not.toContain("exit_code");

      const audit = await runCli(["audit", "--json"]);
      expect(audit.code).toBe(0);
      const events = JSON.parse(audit.stdout) as {
        success?: boolean | number;
        detail?: Record<string, unknown>;
      }[];
      const denied = events.find((e) => e.detail?.error === "NETWORK_ISOLATION_UNAVAILABLE");
      expect(denied).toBeDefined();
      expect(denied?.detail?.network_isolation).toBe(true);
      expect(Boolean(denied?.success)).toBe(false);
    }, 60_000);
  },
);

// The vault directory and database were created with no explicit mode —
// on POSIX umask-dependent, typically world-readable — while the session file
// beside them is deliberately 0600. Walked through the real binary, which is
// the only place the directory is created.
describe("compiled binary smoke: vault directory and database modes", () => {
  it.runIf(process.platform !== "win32")(
    "init creates 0700 dir and 0600 database",
    async () => {
      const freshDir = join(
        tmpdir(),
        `harpoc-modes-${Date.now()}-${Math.random().toString(36).slice(2)}`,
      );

      const init = await spawnCli(freshDir, ["init"], process.env, {
        stdin: `${MASTER_PASSWORD}\n${MASTER_PASSWORD}\n`,
        timeoutMs: 55_000,
      });

      try {
        expect(init.code).toBe(0);
        expect(statSync(freshDir).mode & 0o777).toBe(0o700);
        expect(statSync(join(freshDir, VAULT_DB_NAME)).mode & 0o777).toBe(0o600);
      } finally {
        rmSync(freshDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
    60_000,
  );
});

describe("compiled binary smoke: the built entry's mode", () => {
  it.runIf(process.platform !== "win32")(
    "dist/index.js carries the execute bits a link to it runs by",
    () => {
      expect(statSync(CLI_PATH).mode & 0o111).toBe(0o111);
    },
  );
});

describe("compiled binary smoke: an empty --vault-dir", () => {
  it("refuses INVALID_INPUT through the root preAction hook before any vault opens", async () => {
    const result = await runCli(["--vault-dir", "  ", "lock"]);
    expect(result.code).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toBe("Error: [INVALID_INPUT] --vault-dir: empty path\n");
  });
});

describe("compiled binary smoke: lock on a vault without a session file", () => {
  it("exits 0 and says there was no session file", async () => {
    const freshDir = join(
      tmpdir(),
      `harpoc-locked-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    const env: NodeJS.ProcessEnv = { ...process.env };
    delete env.HARPOC_TOKEN;
    try {
      const init = await spawnCli(freshDir, ["init"], env, {
        stdin: `${MASTER_PASSWORD}\n${MASTER_PASSWORD}\n`,
        timeoutMs: 55_000,
      });
      expect(init.code).toBe(0);
      const first = await spawnCli(freshDir, ["lock"], env);
      expect(first.code).toBe(0);
      expect(existsSync(join(freshDir, SESSION_FILE_NAME))).toBe(false);

      const result = await spawnCli(freshDir, ["lock"], env);

      expect(result).toEqual({
        code: 0,
        stdout: "",
        stderr: "OK: Vault locked. There was no session file.\n",
      });
    } finally {
      rmSync(freshDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 120_000);

  it("over a database file that is no database beside a live session file: the load's warning, then the erase, exit 0", async () => {
    const freshDir = join(
      tmpdir(),
      `harpoc-notadb-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    const env: NodeJS.ProcessEnv = { ...process.env };
    delete env.HARPOC_TOKEN;
    try {
      const init = await spawnCli(freshDir, ["init"], env, {
        stdin: `${MASTER_PASSWORD}\n${MASTER_PASSWORD}\n`,
        timeoutMs: 55_000,
      });
      expect(init.code).toBe(0);
      expect(existsSync(join(freshDir, SESSION_FILE_NAME))).toBe(true);
      writeFileSync(join(freshDir, VAULT_DB_NAME), randomBytes(4096));

      const result = await spawnCli(freshDir, ["lock"], env);

      expect(result).toEqual({
        code: 0,
        stdout: "",
        stderr:
          "Warning: [DATABASE_ERROR] Database error: Failed to open database (SQLITE_NOTADB)\n" +
          "OK: Vault locked. No session could be loaded; the session file was erased.\n",
      });
      expect(existsSync(join(freshDir, SESSION_FILE_NAME))).toBe(false);
    } finally {
      rmSync(freshDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 120_000);
});

describe("compiled binary smoke: a flag taken as the --vault-dir path", () => {
  it("refuses `init --vault-dir --http` before any vault is created in the working directory", async () => {
    const cwd = join(
      tmpdir(),
      `harpoc-flagpath-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(cwd);
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const result = await spawnNode(
        [CLI_PATH, "init", "--vault-dir", "--http"],
        "harpoc init",
        env,
        {
          stdin: `${MASTER_PASSWORD}\n${MASTER_PASSWORD}\n`,
          timeoutMs: 55_000,
          cwd,
        },
      );
      expect(result.code).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toBe(
        "Error: [INVALID_INPUT] --vault-dir: a flag, not a path (give a path that starts with a dash as ./-name)\n",
      );
      expect(readdirSync(cwd)).toEqual([]);
    } finally {
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: the REST mode without a token", () => {
  it("refuses `--url http://127.0.0.1:1 secret list` without --token-file before anything", async () => {
    const cwd = join(
      tmpdir(),
      `harpoc-resturl-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(cwd);
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const result = await spawnNode(
        [CLI_PATH, "--url", "http://127.0.0.1:1", "secret", "list"],
        "harpoc secret list",
        env,
        { cwd },
      );
      expect(result.code).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toBe(
        "Error: [INVALID_INPUT] --url requires --token-file <path> (the bearer token)\n",
      );
      expect(readdirSync(cwd)).toEqual([]);
    } finally {
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: --url with a blank in it", () => {
  it("is refused in words that name the option alone, and the server is sent nothing", async () => {
    const cwd = join(
      tmpdir(),
      `harpoc-blankurl-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(cwd);
    let connections = 0;
    const target = await listenOnLoopback(
      createTcpServer((socket) => {
        connections += 1;
        socket.destroy();
      }),
    );
    try {
      const tokenFile = join(cwd, "token.jwt");
      writeFileSync(tokenFile, `${PROXY_ROW_TOKEN}\n`, { encoding: "utf8", mode: 0o600 });
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const url = `http://127.0.0.1:${String(target.port)}/ --pq-key-exchange`;
      const result = await spawnNode(
        [CLI_PATH, "--url", url, "--token-file", tokenFile, "secret", "list"],
        "harpoc secret list",
        env,
        { cwd },
      );
      expect({ ...result, connections }).toEqual({
        code: 1,
        stdout: "",
        stderr:
          "Error: [INVALID_INPUT] --url: white space or a control character in the URL is refused; give the server's base URL\n",
        connections: 0,
      });
    } finally {
      await target.close();
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: --url with --pq-key-exchange", () => {
  it("is refused at a server that offers a classical group alone, which the same command without it is served by", async () => {
    const cwd = join(tmpdir(), `harpoc-pqurl-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    mkdirSync(cwd);
    const caFile = fileURLToPath(new URL("second-ca-cert.pem", CORE_CERTS));
    const server = await startPqHttpsServer("classical-tls13", {
      cert: readFileSync(caFile, "utf8"),
      key: readFileSync(new URL("second-ca-key.pem", CORE_CERTS), "utf8"),
    });
    try {
      const tokenFile = join(cwd, "token.jwt");
      writeFileSync(tokenFile, `${PROXY_ROW_TOKEN}\n`, { encoding: "utf8", mode: 0o600 });
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: cwd,
        USERPROFILE: cwd,
        NODE_EXTRA_CA_CERTS: caFile,
      };
      delete env.HARPOC_TOKEN;
      const url = `https://127.0.0.1:${String(server.port)}`;
      const lockWith = async (...flags: string[]): Promise<unknown> => {
        const args = [CLI_PATH, "--url", url, "--token-file", tokenFile, ...flags, "lock"];
        const { code, stderr } = await spawnNode(args, "harpoc lock", env, { cwd });
        return { code, stderr, requests: server.requests, agreed: server.agreed };
      };
      expect(await lockWith("--pq-key-exchange")).toEqual({
        code: 1,
        stderr: `Error: [PQ_KEY_EXCHANGE_REQUIRED] The connection to the harpoc server at ${url} requires a post-quantum key exchange, and that server did not agree to one; no request was sent\n`,
        requests: 0,
        agreed: 0,
      });
      expect(await lockWith()).toEqual({
        code: 0,
        stderr: "OK: Vault locked.\n",
        requests: 1,
        agreed: 1,
      });
    } finally {
      await server.close();
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

/**
 * A base URL's requests go over the SDK's own sender, past the proxy node takes from
 * `NODE_USE_ENV_PROXY`, whichever dispatcher stands once `@harpoc/core` has loaded. Both proxy
 * variables stand at a recorder.
 */
describe("compiled binary smoke: --url under NODE_USE_ENV_PROXY=1", () => {
  let recorder: ProxyRecorder;
  let cwd: string;
  let tokenFile: string;

  beforeAll(async () => {
    recorder = await startProxyRecorder();
    cwd = join(tmpdir(), `harpoc-envproxy-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    mkdirSync(cwd);
    tokenFile = join(cwd, "token.jwt");
    writeFileSync(tokenFile, `${PROXY_ROW_TOKEN}\n`, { encoding: "utf8", mode: 0o600 });
    const probe = await probeEnvProxy();
    const slots = `undici's dispatcher slots: ${probe.slots.map(String).join(", ")}`;
    expect(probe, slots).toMatchObject({ installed: true });
  }, 30_000);

  afterAll(async () => {
    await recorder.close();
    rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  function listAt(base: string): Promise<CliResult> {
    const env = envProxyEnv(recorder.url, { ...process.env, HOME: cwd, USERPROFILE: cwd });
    delete env.HARPOC_TOKEN;
    const args = [CLI_PATH, "--url", base, "--token-file", tokenFile, "secret", "list"];
    return spawnNode(args, "harpoc secret list", env, { cwd });
  }

  it("an https: base URL's request goes to the server itself, and the proxy receives nothing", async () => {
    let connections = 0;
    const target = await listenOnLoopback(
      createTcpServer((socket) => {
        connections += 1;
        socket.destroy();
      }),
    );
    recorder.seen.length = 0;
    try {
      const result = await listAt(`https://127.0.0.1:${String(target.port)}`);

      expect({ proxy: recorder.seen, connections, code: result.code }).toEqual({
        proxy: [],
        connections: 1,
        code: 1,
      });
    } finally {
      await target.close();
    }
  }, 60_000);

  it("an http: base URL's request reaches the server itself with the bearer, the proxy receiving nothing", async () => {
    recorder.seen.length = 0;
    const received: unknown[] = [];
    const target = createServer((req, res) => {
      const { authorization, "user-agent": userAgent } = req.headers;
      received.push({ method: req.method, url: req.url, authorization, userAgent });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: [] }));
    });
    await new Promise<void>((resolvePromise) => {
      target.listen(0, "127.0.0.1", resolvePromise);
    });
    try {
      const { port } = target.address() as AddressInfo;
      const result = await listAt(`http://127.0.0.1:${String(port)}`);

      expect({ proxy: recorder.seen, code: result.code }).toEqual({ proxy: [], code: 0 });
      expect(received).toEqual([
        {
          method: "GET",
          url: "/api/v1/secrets",
          authorization: `Bearer ${PROXY_ROW_TOKEN}`,
          userAgent: `harpoc-sdk/${HARPOC_VERSION}`,
        },
      ]);
    } finally {
      await new Promise<void>((resolvePromise) => {
        target.closeAllConnections();
        target.close(() => resolvePromise());
      });
    }
  }, 60_000);
});

describe("compiled binary smoke: proxy env opens no vault", () => {
  it("prints the consumer's environment block from its arguments alone, exit 0, nothing created", async () => {
    const cwd = join(
      tmpdir(),
      `harpoc-proxyenv-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(cwd);
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const runtimeDir = join(cwd, "run");
      const result = await spawnNode(
        [CLI_PATH, "proxy", "env", "agent", "secret://gh-pat", "--runtime-dir", runtimeDir],
        "harpoc proxy env",
        env,
        { cwd },
      );
      const caFile = join(runtimeDir, "agent", "ca.pem");
      expect(result.code).toBe(0);
      expect(result.stderr).toBe("");
      expect(result.stdout).toBe(
        [
          "HARPOC_PROXY_URL=http://127.0.0.1:3128",
          "HARPOC_PROXY_BASE=http://127.0.0.1:3128/",
          `HARPOC_PROXY_TOKEN_FILE=${join(runtimeDir, "agent", "token.jwt")}`,
          process.platform === "win32"
            ? "# Windows: the proxy serves no socket — the HARPOC_PROXY_SOCKET line is omitted (the TCP listener with the token file's token)"
            : `HARPOC_PROXY_SOCKET=${join(runtimeDir, "agent", "proxy.sock")}`,
          "HARPOC_PLACEHOLDER_GH_PAT=harpoc:gh-pat",
          `HARPOC_PROXY_CA_FILE=${caFile}`,
          `SSL_CERT_FILE=${caFile}`,
          `NODE_EXTRA_CA_CERTS=${caFile}`,
          `REQUESTS_CA_BUNDLE=${caFile}`,
          `CURL_CA_BUNDLE=${caFile}`,
          `GIT_SSL_CAINFO=${caFile}`,
          ...(process.platform === "win32"
            ? [
                `# Windows: curl on Schannel ignores CURL_CA_BUNDLE and SSL_CERT_FILE — pass --cacert ${caFile} --ssl-revoke-best-effort (or both as .curlrc lines)`,
                "# Windows: git's schannel backend reads GIT_SSL_CAINFO only with http.schannelUseSSLCAInfo=true, and checks revocation strictly unless http.sslBackend=schannel is set explicitly (git config --global http.sslBackend schannel and git config --global http.schannelUseSSLCAInfo true, or http.sslBackend=openssl)",
              ]
            : []),
          "# HTTPS_PROXY=http://harpoc:<the token in HARPOC_PROXY_TOKEN_FILE>@127.0.0.1:3128 — the token is not printed: set the variable from the token file when the client starts",
          "",
        ].join("\n"),
      );
      expect(readdirSync(cwd)).toEqual([]);
    } finally {
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: ssh-agent status opens no vault", () => {
  it("reports each consumer directory's socket from the filesystem alone, exit 0, nothing created", async () => {
    // The short name keeps the socket path inside darwin's 104-byte sun_path under its long $TMPDIR.
    const cwd = join(tmpdir(), `harpoc-sas-${Math.random().toString(36).slice(2)}`);
    mkdirSync(cwd);
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const runtimeDir = join(cwd, "run");
      mkdirSync(join(runtimeDir, "agent"), { recursive: true });
      const result = await spawnNode(
        [CLI_PATH, "ssh-agent", "status", "--runtime-dir", runtimeDir],
        "harpoc ssh-agent status",
        env,
        { cwd },
      );
      expect(result.code).toBe(0);
      expect(result.stderr).toBe("");
      expect(result.stdout).toBe(
        `consumer agent: not listening — no socket (${process.platform === "win32" ? "\\\\.\\pipe\\harpoc-agent-ssh-agent" : join(runtimeDir, "agent", "ssh-agent.sock")})\n`,
      );
      expect(readdirSync(cwd)).toEqual(["run"]);
      expect(readdirSync(join(runtimeDir, "agent"))).toEqual([]);
    } finally {
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: unlock-key status without a vault", () => {
  it("answers as lock does — the vault is locked, exit 1, nothing created", async () => {
    const cwd = join(
      tmpdir(),
      `harpoc-unlockkeystatus-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(cwd);
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const result = await spawnNode(
        [CLI_PATH, "unlock-key", "status"],
        "harpoc unlock-key status",
        env,
        { cwd },
      );
      expect(result.code).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toBe("Error: Vault is locked. Run 'harpoc unlock' first.\n");
      expect(readdirSync(cwd)).toEqual([]);
    } finally {
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: a missing --unlock-key-file", () => {
  it("refuses the start before any vault opens: exit 1, one INVALID_INPUT line naming the path", async () => {
    const cwd = join(
      tmpdir(),
      `harpoc-unlockkeyfile-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(cwd);
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
      delete env.HARPOC_TOKEN;
      const result = await spawnNode(
        [
          CLI_PATH,
          "server",
          "start",
          "--session",
          "memory",
          "--rest",
          "--unlock-key-file",
          join(cwd, "missing.key"),
        ],
        "harpoc server start",
        env,
        { cwd },
      );
      expect(result.code).toBe(1);
      expect(result.stdout).toBe("");
      // The reader's text is core's; the line is one INVALID_INPUT naming the path, no warning.
      expect(result.stderr).toMatch(/^Error: \[INVALID_INPUT\] [^\n]*missing\.key[^\n]*\n$/);
      expect(readdirSync(cwd)).toEqual([]);
    } finally {
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: the memory session's refusals before any vault", () => {
  it.each([
    {
      label: "a B flag in file mode is SESSION_MODE_CONFLICT",
      args: ["--rest", "--proxy"],
      // The factory's text is shared's; the line names the flag and the mode it needs.
      stderr: /^Error: \[SESSION_MODE_CONFLICT\] --proxy requires --session memory[^\n]*\n$/,
    },
    {
      label: "a session mode that is neither memory nor file is INVALID_INPUT",
      args: ["--rest", "--session", "nonsense"],
      stderr:
        /^Error: \[INVALID_INPUT\] --session: "nonsense" is not a session mode \(memory or file\)\n$/,
    },
    {
      label: "an --issue-token spec without its file is INVALID_INPUT naming the key",
      args: ["--rest", "--session", "memory", "--issue-token", "agent=a"],
      stderr:
        /^Error: \[INVALID_INPUT\] --issue-token: file is missing \(agent, file, scope and secrets are required\)\n$/,
    },
  ])(
    "server start: $label — exit 1, one line, nothing created",
    async ({ args, stderr }) => {
      const cwd = join(
        tmpdir(),
        `harpoc-sessionmode-${Date.now()}-${Math.random().toString(36).slice(2)}`,
      );
      mkdirSync(cwd);
      try {
        const env: NodeJS.ProcessEnv = { ...process.env, HOME: cwd, USERPROFILE: cwd };
        delete env.HARPOC_TOKEN;
        const result = await spawnNode(
          [CLI_PATH, "server", "start", ...args],
          "harpoc server start",
          env,
          { cwd },
        );
        expect(result.code).toBe(1);
        expect(result.stdout).toBe("");
        expect(result.stderr).toMatch(stderr);
        expect(readdirSync(cwd)).toEqual([]);
      } finally {
        rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
    60_000,
  );
});

// `secret use` accepts a scoped token, so the CLI is no longer
// exempt from the token checks every other interface applies. Walked through
// the real binary — the surface the e2e demonstration matrix drives.
describe("compiled binary smoke: token-scoped secret use", () => {
  let scopedToken: string;
  let foreignToken: string;

  beforeAll(async () => {
    const set = await runCli(["secret", "set", "token-scoped"], { stdin: "tok-secret-value\n" });
    expect(set.code).toBe(0);

    const allow = await runCli([
      "secret",
      "allow",
      "secret://token-scoped",
      "--command",
      process.execPath,
      "--acknowledge-interpreter",
    ]);
    expect(allow.code).toBe(0);

    // Explicit grant: a token-derived caller reaches a secret only through a
    // matching row, so the token's own principal is granted before any
    // token-bearing case runs. The grant itself rides the trusted local path.
    const grant = await runCli([
      "policy",
      "grant",
      "secret://token-scoped",
      "--principal-type",
      "agent",
      "--principal-id",
      "demo-agent",
      "--permissions",
      "use",
    ]);
    expect(grant.code).toBe(0);

    const minted = await runCli([
      "auth",
      "token",
      "--scope",
      "use",
      "--secrets",
      "token-scoped",
      "--agent",
      "demo-agent",
      "--json",
    ]);
    expect(minted.code).toBe(0);
    scopedToken = (JSON.parse(minted.stdout) as { token: string }).token;

    const other = await runCli([
      "auth",
      "token",
      "--scope",
      "use",
      "--secrets",
      "other-*",
      "--json",
    ]);
    expect(other.code).toBe(0);
    foreignToken = (JSON.parse(other.stdout) as { token: string }).token;
  }, 60_000);

  function useArgs(): string[] {
    return [
      "secret",
      "use",
      "secret://token-scoped",
      "--action",
      "process",
      "--command",
      process.execPath,
      "--arg=-e",
      "--arg=process.exit(0)",
      "--env-var",
      "TOKEN",
    ];
  }

  it("an in-scope token completes the injection and attributes it to the cli interface", async () => {
    const use = await runCli([...useArgs(), "--token", scopedToken, "--json"]);
    expect(use.code).toBe(0);
    const result = JSON.parse(use.stdout) as { type: string; exit_code: number };
    expect(result.type).toBe("process");
    expect(result.exit_code).toBe(0);

    const audit = await runCli(["audit", "--json", "--limit", "20"]);
    expect(audit.code).toBe(0);
    const rows = JSON.parse(audit.stdout) as Array<{
      event_type: string;
      success?: boolean | number;
      principal_id: string | null;
      principal_type: string | null;
      detail?: Record<string, unknown> | null;
    }>;
    const attributed = rows.find(
      (r) => r.event_type === "secret.use" && r.principal_id === "demo-agent",
    );
    expect(attributed).toBeDefined();
    expect(attributed?.principal_type).toBe("agent");
    expect(attributed?.detail?.interface).toBe("cli");
    expect(Boolean(attributed?.success)).toBe(true);

    const verify = await runCli(["audit", "verify"]);
    expect(verify.code).toBe(0);
  }, 60_000);

  it("an out-of-scope token is refused before the child ever runs", async () => {
    const use = await runCli([...useArgs(), "--token", foreignToken, "--json"]);
    expect(use.code).toBe(1);
    expect(use.stderr).toContain("ACCESS_DENIED");
    expect(use.stdout).not.toContain("exit_code");
  }, 60_000);

  // The default output is the human summary; --json is the machine shape.
  it("prints a readable summary by default and exact JSON under --json", async () => {
    const human = await runCli([...useArgs(), "--token", scopedToken]);
    expect(human.code).toBe(0);
    expect(() => JSON.parse(human.stdout)).toThrow();
    expect(human.stdout).toContain("exit_code");

    const json = await runCli([...useArgs(), "--token", scopedToken, "--json"]);
    expect(json.code).toBe(0);
    expect((JSON.parse(json.stdout) as { type: string }).type).toBe("process");
  }, 60_000);

  it("the ambient HARPOC_TOKEN is honored when no flag is given", async () => {
    const child = await spawnCli(vaultDir, useArgs(), {
      ...process.env,
      HARPOC_TOKEN: foreignToken,
    });
    expect(child.code).toBe(1);
    expect(child.stderr).toContain("ACCESS_DENIED");
  }, 60_000);
});

describe("compiled binary smoke: a use whose child leaves a process behind", () => {
  /** Beyond the command's own deadline, CHILD_TIMEOUT_MS: a command that waits for it is killed. */
  const GRANDCHILD_HOLD_MS = 60_000;

  it("the command ends once its use is over, though a detached grandchild still holds the child's output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harpoc-smoke-left-"));
    try {
      const set = await runCli(["secret", "set", "leaves-a-process"], {
        stdin: "left-secret-value\n",
      });
      expect(set.code).toBe(0);
      const allow = await runCli([
        "secret",
        "allow",
        "secret://leaves-a-process",
        "--command",
        process.execPath,
        "--acknowledge-interpreter",
      ]);
      expect(allow.code).toBe(0);

      const pidFile = join(dir, "grandchild.pid");
      const script = `const g = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(leashedHold(dir, GRANDCHILD_HOLD_MS))}], { stdio: "inherit", detached: true, windowsHide: true }); g.unref(); require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(g.pid)); console.log("child-done");`;
      const use = await runCli([
        "secret",
        "use",
        "secret://leaves-a-process",
        "--action",
        "process",
        "--command",
        process.execPath,
        "--arg=-e",
        `--arg=${script}`,
        "--env-var",
        "TOKEN",
        "--json",
      ]);

      expect(use.code).toBe(0);
      expect(JSON.parse(use.stdout)).toMatchObject({
        type: "process",
        exit_code: 0,
        stdout: expect.stringContaining("child-done") as unknown,
      });
      expect(isAlive(Number(readFileSync(pidFile, "utf8")))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 60_000);
});

describe("compiled binary smoke: token-scoped credential commands", () => {
  it("secret get --value honors read scope and refuses a use-scoped token", async () => {
    const set = await runCli(["secret", "set", "smoke-token-target"], { stdin: "value-123\n" });
    expect(set.code).toBe(0);

    // Explicit grant: both tokens below carry the default subject
    // "cli-user", which needs a row on this secret before token scope can
    // decide anything.
    const grant = await runCli([
      "policy",
      "grant",
      "secret://smoke-token-target",
      "--principal-type",
      "agent",
      "--principal-id",
      "cli-user",
      "--permissions",
      "read",
    ]);
    expect(grant.code).toBe(0);

    const mintRead = await runCli(["auth", "token", "--scope", "read", "--json"]);
    expect(mintRead.code).toBe(0);
    const readToken = (JSON.parse(mintRead.stdout) as { token: string }).token;

    const ok = await runCli([
      "secret",
      "get",
      "secret://smoke-token-target",
      "--value",
      "--token",
      readToken,
    ]);
    expect(ok.code).toBe(0);
    expect(ok.stdout).toContain("value-123");

    const mintUse = await runCli(["auth", "token", "--scope", "use", "--json"]);
    const useToken = (JSON.parse(mintUse.stdout) as { token: string }).token;

    const denied = await runCli([
      "secret",
      "get",
      "secret://smoke-token-target",
      "--value",
      "--token",
      useToken,
    ]);
    expect(denied.code).toBe(1);
    expect(denied.stderr).toContain("Token lacks permission");
    expectAbsent(denied.stdout, TARGET_VALUE);
  }, 60_000);
});

// The two rules a token-bearing `secret use` meets first, neither
// walked through the real binary until now — the explicit-grant model (a
// secret with no policy row is reachable by no agent-type token) and the
// deny-by-default command allowlist (an empty one refuses every command).
// The existing token cases all grant first and allow first, so both
// refusals were only ever pinned in-process.
describe("compiled binary smoke: the explicit grant and the empty allowlist", () => {
  let grantlessToken: string;
  let allowlistToken: string;

  beforeAll(async () => {
    const set = await runCli(["secret", "set", "new-rule"], { stdin: "new-rule-value\n" });
    expect(set.code).toBe(0);
    const allow = await runCli([
      "secret",
      "allow",
      "secret://new-rule",
      "--command",
      process.execPath,
      "--acknowledge-interpreter",
    ]);
    expect(allow.code).toBe(0);
    const minted = await runCli([
      "auth",
      "token",
      "--scope",
      "use",
      "--secrets",
      "new-rule",
      "--agent",
      "demo-agent",
      "--json",
    ]);
    expect(minted.code).toBe(0);
    grantlessToken = (JSON.parse(minted.stdout) as { token: string }).token;

    const set2 = await runCli(["secret", "set", "no-allowlist"], {
      stdin: "no-allowlist-value\n",
    });
    expect(set2.code).toBe(0);
    const grant = await runCli([
      "policy",
      "grant",
      "secret://no-allowlist",
      "--principal-type",
      "agent",
      "--principal-id",
      "demo-agent",
      "--permissions",
      "use",
    ]);
    expect(grant.code).toBe(0);
    const minted2 = await runCli([
      "auth",
      "token",
      "--scope",
      "use",
      "--secrets",
      "no-allowlist",
      "--agent",
      "demo-agent",
      "--json",
    ]);
    expect(minted2.code).toBe(0);
    allowlistToken = (JSON.parse(minted2.stdout) as { token: string }).token;
  }, 60_000);

  function useArgsFor(name: string): string[] {
    return [
      "secret",
      "use",
      `secret://${name}`,
      "--action",
      "process",
      "--command",
      process.execPath,
      "--arg=-e",
      "--arg=process.exit(0)",
      "--env-var",
      "TOKEN",
    ];
  }

  interface AuditRow {
    event_type: string;
    success?: boolean | number;
    principal_id: string | null;
    detail?: Record<string, unknown> | null;
  }

  async function useRows(): Promise<AuditRow[]> {
    const audit = await runCli(["audit", "--json", "--event", "secret.use", "--limit", "50"]);
    expect(audit.code).toBe(0);
    return JSON.parse(audit.stdout) as AuditRow[];
  }

  it("a use-scoped token whose agent holds no grant is refused, and the grant fixes it", async () => {
    const denied = await runCli([...useArgsFor("new-rule"), "--token", grantlessToken, "--json"]);
    expect(denied.code).toBe(1);
    expect(denied.stderr).toContain("SECRET_NOT_FOUND");
    expect(denied.stdout).not.toContain("exit_code");

    const refused = (await useRows()).find(
      (r) => r.detail?.handle === "secret://new-rule" && r.principal_id === "demo-agent",
    );
    expect(refused).toBeDefined();
    expect(Boolean(refused?.success)).toBe(false);
    expect(refused?.detail?.error).toBe("ACCESS_DENIED");
    expect(refused?.detail?.required_permission).toBe("use");

    const grant = await runCli([
      "policy",
      "grant",
      "secret://new-rule",
      "--principal-type",
      "agent",
      "--principal-id",
      "demo-agent",
      "--permissions",
      "use",
    ]);
    expect(grant.code).toBe(0);

    const allowed = await runCli([...useArgsFor("new-rule"), "--token", grantlessToken, "--json"]);
    expect(allowed.code).toBe(0);
    expect((JSON.parse(allowed.stdout) as { exit_code: number }).exit_code).toBe(0);

    const verify = await runCli(["audit", "verify"]);
    expect(verify.code).toBe(0);
  }, 60_000);

  it("a granted token still cannot spawn a command the secret never allowed", async () => {
    const denied = await runCli([
      ...useArgsFor("no-allowlist"),
      "--token",
      allowlistToken,
      "--json",
    ]);
    expect(denied.code).toBe(1);
    expect(denied.stderr).toContain("COMMAND_NOT_ALLOWED");
    expect(denied.stdout).not.toContain("exit_code");

    // The refusal row is the injector's, not the engine's, so it carries the
    // command and no handle (process-injector.ts's own detail shape) — found
    // by its code, the way the network-isolation case above finds its own.
    const refused = (await useRows()).find((r) => r.detail?.error === "COMMAND_NOT_ALLOWED");
    expect(refused).toBeDefined();
    expect(refused?.detail?.command).toBe(process.execPath);
    expect(Boolean(refused?.success)).toBe(false);

    const verify = await runCli(["audit", "verify"]);
    expect(verify.code).toBe(0);
  }, 60_000);
});

describe("compiled binary smoke: a grantless admin-scoped token's secret allow is concealed", () => {
  let proberToken: string;

  beforeAll(async () => {
    const set = await runCli(["secret", "set", "allow-probed"], { stdin: "allow-probed-value\n" });
    expect(set.code).toBe(0);
    await registerAgents("allow-prober");
    const minted = await runCli([
      "auth",
      "token",
      "--scope",
      "admin",
      "--secrets",
      "allow-probed",
      "--agent",
      "allow-prober",
      "--json",
    ]);
    expect(minted.code).toBe(0);
    proberToken = (JSON.parse(minted.stdout) as { token: string }).token;
  }, 60_000);

  it("the merge read refuses SECRET_NOT_FOUND, audits the read denial and leaves the policy untouched", async () => {
    const denied = await runCli([
      "secret",
      "allow",
      "secret://allow-probed",
      "--url",
      "https://api.example.com/*",
      "--token",
      proberToken,
      "--json",
    ]);
    expect(denied.code).toBe(1);
    expect(denied.stderr).toContain("SECRET_NOT_FOUND");
    expect(denied.stderr).not.toContain("ACCESS_DENIED");

    const audit = await runCli(["audit", "--json", "--event", "secret.read", "--limit", "50"]);
    expect(audit.code).toBe(0);
    const rows = JSON.parse(audit.stdout) as {
      success?: boolean | number;
      principal_id: string | null;
      detail?: Record<string, unknown> | null;
    }[];
    const refused = rows.find(
      (r) => r.principal_id === "allow-prober" && r.detail?.handle === "secret://allow-probed",
    );
    expect(Boolean(refused?.success)).toBe(false);
    expect(refused?.detail?.config).toBe("injection");
    expect(refused?.detail?.required_permission).toBe("read");

    const shown = await runCli(["secret", "allow", "secret://allow-probed", "--show"]);
    expect(shown.code).toBe(0);
    expect((JSON.parse(shown.stdout) as { url_allowlist: string[] }).url_allowlist).toEqual([]);
  }, 60_000);
});

describe("compiled binary smoke: a use whose answer's body is not read whole", () => {
  const CAPPED_MARKER = "cli-partial-marker-8e2b";
  let target: Server;
  let targetUrl: string;

  beforeAll(async () => {
    target = createServer((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "text/plain",
        "Content-Length": String(MAX_HTTP_RESPONSE_BYTES + 1),
      });
      res.write(CAPPED_MARKER);
    });
    await new Promise<void>((resolvePromise) => {
      target.listen(0, "127.0.0.1", () => resolvePromise());
    });
    targetUrl = `http://127.0.0.1:${String((target.address() as AddressInfo).port)}`;
    const set = await runCli(["secret", "set", "http-capped"], { stdin: "http-capped-value\n" });
    expect(set.code).toBe(0);
    const allow = await runCli([
      "secret",
      "allow",
      "secret://http-capped",
      "--url",
      `${targetUrl}/*`,
    ]);
    expect(allow.code).toBe(0);
  }, 60_000);

  afterAll(async () => {
    target.closeAllConnections();
    await new Promise<void>((resolvePromise) => target.close(() => resolvePromise()));
  });

  it("exits 0 with `error` in its result's lines, `--json` carries the same values, and the use's row is failed with the status", async () => {
    const url = `${targetUrl}/capped`;

    const lines = await runCli(["secret", "use", "secret://http-capped", "--url", url]);
    expectAbsent(lines.stdout, CAPPED_MARKER, "stdout");
    expect({ code: lines.code, stdout: lines.stdout, stderr: lines.stderr }).toEqual({
      code: 0,
      stdout: "type    http\nstatus  200\nerror   RESPONSE_TOO_LARGE\n",
      stderr: "",
    });

    const json = await runCli(["secret", "use", "secret://http-capped", "--url", url, "--json"]);
    expectAbsent(json.stdout, CAPPED_MARKER, "stdout");
    expect(json.code).toBe(0);
    const result = JSON.parse(json.stdout) as Record<string, unknown>;
    expect(result).toMatchObject({
      type: "http",
      status: 200,
      headers: { "content-type": "text/plain" },
      error: "RESPONSE_TOO_LARGE",
    });
    expect("body" in result).toBe(false);

    const audit = await runCli(["audit", "--json", "--event", "secret.use", "--limit", "50"]);
    expect(audit.code).toBe(0);
    const uses = (
      JSON.parse(audit.stdout) as Array<{
        success?: boolean | number;
        detail?: Record<string, unknown> | null;
      }>
    ).filter((row) => row.detail?.["url"] === url);
    expect(uses).toHaveLength(2);
    for (const row of uses) {
      expect(Boolean(row.success)).toBe(false);
      expect(row.detail).toMatchObject({ status: 200, error: "RESPONSE_TOO_LARGE" });
    }
  });
});

describe("compiled binary smoke: what a script that reads the CLI reads", () => {
  const SHARE_PATH = "\\\\localhost\\harpoc-absent-share\\value.txt";
  /** Outside text in a use's command: ESC, two format characters, U+0085, a Hangul filler, a line feed, backslashes, a letter of another script. */
  const COMMAND = "print-probe\u001b[2K\u202e\u0085\u3164\nC:\\bin\\x \u0430";
  const holdsEscapedClassRaw = (text: string): boolean =>
    ["\u001b", "\u202e", "\u0085", "\u3164"].some((char) => text.includes(char));
  let cwd: string;
  let actionFile: string;

  beforeAll(async () => {
    cwd = join(tmpdir(), `harpoc-prints-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    mkdirSync(cwd);
    actionFile = join(cwd, "action.json");
    writeFileSync(
      actionFile,
      JSON.stringify({ type: "process", command: COMMAND, env_var: "PRINT_PROBE" }),
    );
    const set = await runCli(["secret", "set", "print-probe"], { stdin: "print-probe-value\n" });
    expect(set.code).toBe(0);
  }, 60_000);

  afterAll(() => {
    rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("a share path in an Error: line reads as typed, its backslashes single, and the --json envelope parses back to it; exit 1", async () => {
    const line = await runCli(["secret", "set", "share-probe", "--from-file", SHARE_PATH]);
    const json = await runCli([
      "secret",
      "set",
      "share-probe",
      "--from-file",
      SHARE_PATH,
      "--json",
    ]);

    expect(line).toEqual({
      code: 1,
      stdout: "",
      stderr: `Error: [INVALID_INPUT] Cannot read file: ${SHARE_PATH}\n`,
    });
    expect({ code: json.code, stdout: json.stdout }).toEqual({ code: 1, stdout: "" });
    expect(JSON.parse(json.stderr)).toEqual({
      error: "INVALID_INPUT",
      message: `Cannot read file: ${SHARE_PATH}`,
    });
  }, 60_000);

  it("a refused use's command: one Error: line of escapes, the --json envelope and audit --json parsing back to it with no escaped class raw; exit codes kept", async () => {
    const use = ["secret", "use", "secret://print-probe", "--action-file", actionFile];
    const line = await runCli(use);
    const json = await runCli([...use, "--json"]);
    const audit = await runCli(["audit", "--json", "--event", "secret.use", "--limit", "50"]);

    expect(line).toEqual({
      code: 1,
      stdout: "",
      stderr:
        "Error: [COMMAND_NOT_ALLOWED] Command not in secret allowlist: " +
        "print-probe\\x1b[2K\\u202e\\x85\\u3164\\nC:\\bin\\x \u0430\n",
    });
    expect({ code: json.code, stdout: json.stdout }).toEqual({ code: 1, stdout: "" });
    expect(holdsEscapedClassRaw(json.stderr)).toBe(false);
    expect(JSON.parse(json.stderr)).toEqual({
      error: "COMMAND_NOT_ALLOWED",
      message: `Command not in secret allowlist: ${COMMAND}`,
    });
    expect(audit.code).toBe(0);
    expect(holdsEscapedClassRaw(audit.stdout)).toBe(false);
    const rows = (
      JSON.parse(audit.stdout) as Array<{ detail?: Record<string, unknown> | null }>
    ).filter((row) => row.detail?.["command"] === COMMAND);
    expect(rows).toHaveLength(2);
  }, 60_000);
});

describe("compiled binary smoke: the last resort", () => {
  const MARKER = "zq-foreign-text-marker";
  const STACK_FRAME = /\n\s+at /;
  /** Core's entry as the binary resolves it: through cli's own link, links followed. */
  const CORE_ENTRY = pathToFileURL(
    realpathSync(
      resolve(dirname(CLI_PATH), "..", "node_modules", "@harpoc", "core", "dist", "index.js"),
    ),
  ).href;

  /** Shared's entry as the binary resolves it, the same way. */
  const SHARED_ENTRY = pathToFileURL(
    realpathSync(
      resolve(dirname(CLI_PATH), "..", "node_modules", "@harpoc", "shared", "dist", "index.js"),
    ),
  ).href;

  function preloadRaising(raise: string, prelude = ""): string {
    const source =
      prelude +
      `import { VaultEngine } from ${JSON.stringify(CORE_ENTRY)};\n` +
      "VaultEngine.prototype.loadSession = function () {\n" +
      `  setTimeout(() => { ${raise} }, 0);\n` +
      "  return new Promise(() => {});\n" +
      "};\n";
    return `--import data:text/javascript,${encodeURIComponent(source)}`;
  }

  it.each([
    {
      label: "an unhandled rejection",
      raise: `Promise.reject(new Error(${JSON.stringify(MARKER)}));`,
    },
    { label: "an uncaught exception", raise: `throw new Error(${JSON.stringify(MARKER)});` },
    { label: "a rejection with a string", raise: `Promise.reject(${JSON.stringify(MARKER)});` },
    { label: "a rejection with undefined", raise: "Promise.reject(undefined);" },
    { label: "a thrown string", raise: `throw ${JSON.stringify(MARKER)};` },
    {
      label: "a thrown object whose message getter throws",
      raise: `throw Object.defineProperty({}, "message", { get() { throw new Error(${JSON.stringify(MARKER)}); } });`,
    },
  ])(
    "$label prints the fixed Fatal line, no stack, exit 1",
    async ({ raise }) => {
      const env: NodeJS.ProcessEnv = { ...process.env, NODE_OPTIONS: preloadRaising(raise) };
      delete env.HARPOC_TOKEN;
      const result = await spawnCli(vaultDir, ["secret", "list"], env);
      expectAbsent(result.stderr, MARKER, "stderr");
      expect(STACK_FRAME.test(result.stderr)).toBe(false);
      expect({
        code: result.code,
        failures: result.stderr.split(/\r?\n/).filter((line) => /^(?:Error|Fatal):/.test(line)),
      }).toEqual({ code: 1, failures: ["Fatal: the process failed unexpectedly"] });
      expect(result.stdout).toBe("");
    },
    30_000,
  );

  it("a VaultError's message prints escaped on one Fatal line, a backslash single, exit 1", async () => {
    const message = "fatal \u001b[2K\u202e\nC:\\x \u0430";
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      NODE_OPTIONS: preloadRaising(
        `Promise.reject(new VaultError("INTERNAL_ERROR", ${JSON.stringify(message)}));`,
        `import { VaultError } from ${JSON.stringify(SHARED_ENTRY)};\n`,
      ),
    };
    delete env.HARPOC_TOKEN;

    const result = await spawnCli(vaultDir, ["secret", "list"], env);

    expect({
      code: result.code,
      failures: result.stderr.split(/\r?\n/).filter((line) => /^(?:Error|Fatal):/.test(line)),
      raw: ["\u001b", "\u202e"].some((char) => result.stderr.includes(char)),
    }).toEqual({
      code: 1,
      failures: ["Fatal: fatal \\x1b[2K\\u202e\\nC:\\x \u0430"],
      raw: false,
    });
  }, 30_000);
});

/** Each node outside the range is the running one under a preload; a real one runs in ci.yml's `below-floor` job. */
describe("compiled binary smoke: the node range", () => {
  const MARKER = "zq-load-text-marker";
  const LOADED = "zq-main-loaded\n";
  /**
   * Node 26 itself writes the place in its own loader ahead of the line where a module throws
   * undefined, with CRLF on win32: that frame or nothing, its source line without the `:`, `/`
   * or `\` that a path, a stack frame or an error's own line holds.
   */
  const UNLOADED_BEHIND_NODES_FRAME: unknown = expect.stringMatching(
    /^(?:\r?\nnode:internal\/[\w/]+:\d+\r?\n +[^\r\n:/\\]+\r?\n *\^\r?\n)?Fatal: the program could not be loaded\n$/,
  );
  const LIB_URL = pathToFileURL(resolve(dirname(CLI_PATH), "lib.js")).href;
  const NEED =
    "Harpoc needs Node.js 24.21 or later on the 24 line, or 26.15.1 or later, with OpenSSL 3.5 or later";

  /** `harpoc --version` under the preloads: its exit code and both streams whole, the build's name cut off the version. */
  async function versionUnder(
    ...preloads: string[]
  ): Promise<{ code: number | null; version: string; stderr: string }> {
    const result = await spawnNode(
      [...preloads.flatMap((url) => ["--import", url]), CLI_PATH, "--version"],
      "harpoc --version",
      process.env,
    );
    return {
      code: result.code,
      version: result.stdout.replace(/\+[\w.]+\n$/, ""),
      stderr: result.stderr,
    };
  }

  it.each([
    ["22.24.0", "3.0.17"],
    ["24.20.0", "3.5.7"],
    ["26.15.0", "3.5.5"],
    ["24.21.0", "3.0.15"],
  ])(
    "node %s on OpenSSL %s: the refusal alone, exit 1, the program not loaded",
    async (node, openssl) => {
      expect(
        await versionUnder(
          nodeVersionImportUrl(node, { openssl }),
          modulePreludeImportUrl(
            "/cli/dist/main.js",
            `process.stderr.write(${JSON.stringify(LOADED)});`,
          ),
        ),
      ).toEqual({
        code: 1,
        version: "",
        stderr: `Error: ${NEED}; this is v${node} with OpenSSL ${openssl}\n`,
      });
    },
    30_000,
  );

  it("importing the library on a node outside the range prints nothing and exits 0", async () => {
    const { code, stdout, stderr } = await spawnNode(
      [
        "--import",
        nodeVersionImportUrl("22.24.0", { openssl: "3.0.17" }),
        "--input-type=module",
        "-e",
        `import ${JSON.stringify(LIB_URL)};`,
      ],
      "an import of the library",
      process.env,
    );
    expect({ code, stdout, stderr }).toEqual({ code: 0, stdout: "", stderr: "" });
  }, 30_000);

  it("the running node: the command with nothing on standard error", async () => {
    expect(await versionUnder()).toEqual({ code: 0, version: HARPOC_VERSION, stderr: "" });
  }, 30_000);

  it.each([
    {
      label: "a module that throws",
      prelude: `throw new Error(${JSON.stringify(MARKER)});`,
      line: "Fatal: the program could not be loaded\n",
    },
    {
      label: "a module that throws a listed code",
      prelude: `throw Object.assign(new Error(${JSON.stringify(MARKER)}), { code: "ERR_DLOPEN_FAILED" });`,
      line: "Fatal: the program could not be loaded (ERR_DLOPEN_FAILED)\n",
    },
    {
      label: "a module that throws an unlisted code",
      prelude: `throw Object.assign(new Error("x"), { code: ${JSON.stringify(MARKER)} });`,
      line: "Fatal: the program could not be loaded\n",
    },
    {
      label: "a module that throws a non-string code",
      prelude: 'throw Object.assign(new Error("x"), { code: ["ERR_DLOPEN_FAILED"] });',
      line: "Fatal: the program could not be loaded\n",
    },
    {
      label: "a module that throws undefined",
      prelude: "throw undefined;",
      line: UNLOADED_BEHIND_NODES_FRAME,
    },
    {
      label: "a module whose error's code throws",
      prelude: `throw Object.defineProperty({}, "code", { get() { throw new Error(${JSON.stringify(MARKER)}); } });`,
      line: "Fatal: the program could not be loaded\n",
    },
    {
      label: "a rejection nobody handles",
      prelude: `Promise.reject(new Error(${JSON.stringify(MARKER)}));\nawait new Promise(() => {});`,
      line: "Fatal: the process failed unexpectedly\n",
    },
  ])(
    "in the range, $label while the program loads: one fixed line, exit 1",
    async ({ prelude, line }) => {
      const result = await versionUnder(modulePreludeImportUrl("/cli/dist/program.js", prelude));
      expectAbsent(result.stderr, MARKER, "stderr");
      expect(result).toEqual({ code: 1, version: "", stderr: line });
    },
    30_000,
  );

  it("in the range, a load that never settles: nothing printed, exit 1", async () => {
    expect(
      await versionUnder(
        modulePreludeImportUrl("/cli/dist/program.js", "await new Promise(() => {});"),
      ),
    ).toEqual({ code: 1, version: "", stderr: "" });
  }, 30_000);
});

describe("the spawn helpers' deadline", () => {
  it("kills a hanging child at its deadline and rejects naming it, after its close", async () => {
    const started = Date.now();
    const err = await spawnNode(
      ["-e", "setInterval(() => {}, 1000)"],
      "node -e setInterval",
      process.env,
      { timeoutMs: 200 },
    ).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toMatch(
      /^node -e setInterval \(pid \d+\) timed out after 200 ms and was killed \(SIGTERM\)/,
    );
    const pid = Number(/pid (\d+)/.exec((err as Error).message)?.[1]);
    expect(isAlive(pid)).toBe(false);
    expect(Date.now() - started).toBeLessThan(5_000);
  }, 10_000);
});
