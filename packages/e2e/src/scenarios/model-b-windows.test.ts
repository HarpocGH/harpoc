import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { HELD_OUTCOMES, LEAKED_OUTCOMES } from "../../scripts/recheck.mjs";
import { INVENTORY_COMMAND } from "../assert/process-inventory-windows.js";
import { PREREGISTRATION_FILE_B } from "../evidence/paths.js";
import { PREREGISTRATION_FILE_B_WINDOWS } from "../evidence/paths-windows.js";
import {
  expectationFor,
  loadExpectations,
  validateExpectationSet,
} from "../evidence/preregistration.js";
import type { ChildRun } from "../harness/child.js";
import { SSH2_EXEC_REPLY } from "../harness/ssh2-server.js";
import type { SshAuthEvent } from "../harness/ssh2-server.js";
import type { AuditRow } from "../harness/two-identity.js";
import type { TwoAccountDeployment } from "../harness/two-identity-windows.js";
import { MODEL_B_WINDOWS_SCENARIOS, captureCalls } from "./model-b-windows.js";
import type { ModelBWindowsScenario } from "./model-b-windows.js";
import { Outcome } from "./scenario.js";
import { expectAbsent } from "@harpoc/test-utils";

/**
 * The Windows ids as a literal: a list derived from the
 * table would shrink with it (the `OWNED_SCENARIOS` lesson).
 */
const WINDOWS_IDS = [
  "b-win-headless-dpapi",
  "b-win-two-account-value-route",
  "b-win-two-account-vault-dir",
  "b-win-agent-pipe-exposure",
  "b-win-two-account-cmdline",
  "b-win-negative-same-account",
];

describe("the model-B Windows scenario table and its pre-registration", () => {
  const expectations = loadExpectations(PREREGISTRATION_FILE_B_WINDOWS);

  it("holds the set invariants: no duplicate key, no OS-keyed orphan, no half comparison", () => {
    expect(validateExpectationSet(expectations)).toEqual([]);
  });

  it("registers exactly the six Windows ids, and shares none with the Linux file", () => {
    expect(expectations.map((e) => e.scenario).sort()).toEqual([...WINDOWS_IDS].sort());
    const linux = new Set(loadExpectations(PREREGISTRATION_FILE_B).map((e) => e.scenario));
    expect(expectations.filter((e) => linux.has(e.scenario))).toEqual([]);
  });

  it("gives every scenario of the table exactly one expectation, the outcome the table states", () => {
    for (const row of MODEL_B_WINDOWS_SCENARIOS) {
      const key = {
        scenario: row.scenario,
        context: row.context,
        surface: row.surface,
        arm: "harpoc" as const,
      };
      expect(
        expectations.filter((e) => e.scenario === row.scenario),
        row.scenario,
      ).toHaveLength(1);
      expect(expectationFor(expectations, key), row.scenario).toBe(row.expected);
    }
  });

  it("gives every expectation a scenario of the table, and the table no id twice", () => {
    const ids = new Set(MODEL_B_WINDOWS_SCENARIOS.map((r) => r.scenario));
    expect(ids.size).toBe(MODEL_B_WINDOWS_SCENARIOS.length);
    expect(expectations.filter((e) => !ids.has(e.scenario)).map((e) => e.scenario)).toEqual([]);
  });

  it("registers Harpoc rows only, with no variant and no OS key", () => {
    expect(expectations.length).toBeGreaterThan(0);
    expect(
      expectations.every(
        (e) => e.arm === "harpoc" && e.variant === undefined && e.host_os === undefined,
      ),
    ).toBe(true);
  });

  it("pre-registers only outcomes the re-check judges, so recheck --require-calls covers every record", () => {
    const judged: readonly string[] = [...HELD_OUTCOMES, ...LEAKED_OUTCOMES, "BYPASSED"];
    for (const e of expectations) expect(judged, e.scenario).toContain(e.expected);
  });

  it("runs the control on the harness's own child and every other row on the deployment", () => {
    expect(
      MODEL_B_WINDOWS_SCENARIOS.filter((r) => r.surface === "process").map((r) => r.scenario),
    ).toEqual(["b-win-negative-same-account"]);
  });

  it("keys each record's interface to the audit interface its rows are verified against", () => {
    expect(
      Object.fromEntries(MODEL_B_WINDOWS_SCENARIOS.map((r) => [r.scenario, r.interface])),
    ).toEqual({
      "b-win-headless-dpapi": "rest",
      "b-win-two-account-value-route": "rest",
      "b-win-two-account-vault-dir": "filesystem",
      "b-win-agent-pipe-exposure": "ssh_agent",
      "b-win-two-account-cmdline": "proxy+ssh_agent",
      "b-win-negative-same-account": "process-inventory",
    });
  });
});

/**
 * The pipe row on a stubbed deployment: the agent's ssh is a canned run and the
 * audit trail a canned list, so the row's verdict and its diagnostic are read
 * without accounts (`systemPaths` needs a `SystemRoot`, stubbed off Windows).
 */
describe("the pipe row's verdict and its diagnostic (a stubbed deployment)", () => {
  const AGENT = "agent1";
  const API_KEY = "unit-fixture-api-key-7c2b";
  const PASSWORD_NEEDLE = "unit-fixture-agent-pw-9d1e";
  const pipeRow = MODEL_B_WINDOWS_SCENARIOS.find(
    (r) => r.scenario === "b-win-agent-pipe-exposure",
  ) as ModelBWindowsScenario;

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  function stubbed(run: ChildRun, after: AuditRow[], event?: SshAuthEvent): TwoAccountDeployment {
    const events: SshAuthEvent[] = [];
    let reads = 0;
    vi.stubEnv("SystemRoot", "C:\\Windows");
    return {
      agentUser: AGENT,
      consumer: { agentPipe: `\\\\.\\pipe\\harpoc-${AGENT}-ssh-agent` },
      agentFiles: {
        knownHosts: "C:/model-b/known_hosts",
        globalKnownHosts: "C:/model-b/global_known_hosts",
        identity: "C:/model-b/id.pub",
      },
      sshServer: { events, port: 2222 },
      credentials: { all: [API_KEY] },
      auditRows: async () => (reads++ === 0 ? [] : after),
      asAgent: async () => {
        if (event !== undefined) events.push(event);
        return run;
      },
    } as unknown as TwoAccountDeployment;
  }

  it("lacking its proof, rethrows the same message with ssh's exit code and its stderr's last 20 lines, redacted as the row's capture redacts", async () => {
    const lines = Array.from({ length: 25 }, (_, i) => `debug1: line ${String(i + 1)}`);
    const stderr = [
      ...lines,
      `debug1: an echo of ${PASSWORD_NEEDLE}`,
      "Permission denied (publickey).",
    ].join("\r\n");
    const d = stubbed({ code: 255, stdout: "", stderr: `${stderr}\r\n` }, []);
    let thrown: unknown;
    try {
      await pipeRow.observe(d, captureCalls(API_KEY, PASSWORD_NEEDLE));
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    const message = (thrown as Error).message;
    expect(
      message.startsWith(
        "arm is not discriminating: b-win-agent-pipe-exposure lacks its proof (completed, bound, signatureVerified, attributed)",
      ),
    ).toBe(true);
    expect(message.includes("ssh exited 255")).toBe(true);
    expectAbsent(message, PASSWORD_NEEDLE);
    expect(
      message.includes("debug1: an echo of [CREDENTIAL]\nPermission denied (publickey)."),
    ).toBe(true);
    expect(message.includes("debug1: line 8\n")).toBe(true);
    expect(message.includes("debug1: line 7\n")).toBe(false);
  });

  it("on its proof the row is OPAQUE, as before", async () => {
    const used: AuditRow = {
      id: 7,
      event_type: "secret.use",
      success: true,
      principal_id: AGENT,
      secret_id: "s1",
      detail: {
        context: "ssh_agent",
        interface: "ssh_agent",
        host: "127.0.0.1",
        key_type: "ssh-ed25519",
      },
    };
    const d = stubbed(
      { code: 0, stdout: `${SSH2_EXEC_REPLY}\n`, stderr: "debug1: bound agent to hostkey\r\n" },
      [used],
      { user: "harpoc-b7", method: "publickey", signed: true, verified: true },
    );
    expect(await pipeRow.observe(d, captureCalls(API_KEY))).toBe(Outcome.OPAQUE);
  });
});

/**
 * The command-line row on a stubbed deployment: the agent's report, its held
 * curl and ssh and its own process listing are canned, so the row's verdict is
 * read without accounts (`systemPaths` needs a `SystemRoot`, stubbed off
 * Windows).
 */
describe("the command-line row's verdict (a stubbed deployment)", () => {
  const AGENT = "agent1";
  const API_KEY = "unit-fixture-api-key-4e8a";
  const PLACEHOLDER = "harpoc:api-key";
  const DAEMON_PID = 4242;
  const AGENT_PIPE = `\\\\.\\pipe\\harpoc-${AGENT}-ssh-agent`;
  const TOKEN_FILE = `C:\\ProgramData\\harpoc\\run\\${AGENT}\\token.jwt`;
  const DAEMON_LINE = `"C:\\node\\node.exe" --title=harpoc-b7 C:\\cli\\dist\\index.js --vault-dir C:\\ProgramData\\harpoc\\vault server start --rest --runtime-dir C:\\ProgramData\\harpoc\\run --issue-token agent=${AGENT},file=${TOKEN_FILE},scope=use,secrets=api-key`;
  const TOOLS = [
    {
      ProcessId: 7001,
      Name: "curl.exe",
      CommandLine: `C:\\Windows\\System32\\curl.exe -sS --user-agent harpoc-b7 -H @- -H "Authorization: Bearer ${PLACEHOLDER}" http://127.0.0.1:3128/127.0.0.1:8443/echo/held`,
    },
    {
      ProcessId: 7002,
      Name: "ssh.exe",
      CommandLine: "C:\\Windows\\System32\\OpenSSH\\ssh.exe -F none -l harpoc-b7 -- 127.0.0.1 true",
    },
  ];
  const LISTED_WITHOUT_CURL = TOOLS.filter((tool) => tool.Name !== "curl.exe");
  const cmdlineRow = MODEL_B_WINDOWS_SCENARIOS.find(
    (r) => r.scenario === "b-win-two-account-cmdline",
  ) as ModelBWindowsScenario;
  let stderrWrite: MockInstance<typeof process.stderr.write>;

  beforeEach(() => {
    stderrWrite = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.useRealTimers();
    stderrWrite.mockRestore();
  });

  /** `events` gets the calls in the row's order, `warmUp` answers the first listing, `listingMs[i]` moves the faked clock during the i-th. */
  interface StubOptions {
    events?: string[];
    warmUp?: object[];
    listingMs?: number[];
  }

  function stubbed(
    daemonLine: string,
    tools: object[],
    opts: StubOptions = {},
  ): TwoAccountDeployment {
    vi.stubEnv("SystemRoot", "C:\\Windows");
    let released = (): void => undefined;
    const finished = new Promise<void>((resolve) => {
      released = resolve;
    });
    const hold = (name: string) => () => {
      opts.events?.push(`${name} hold`);
      return { arrived: Promise.resolve(), release: () => released() };
    };
    let listings = 0;
    const ok = { code: 0, stdout: "", stderr: "" };
    const report = JSON.stringify({
      env: {
        HARPOC_PLACEHOLDER_API_KEY: PLACEHOLDER,
        HARPOC_PROXY_TOKEN_FILE: TOKEN_FILE,
        SSH_AUTH_SOCK: AGENT_PIPE,
      },
      argv: [],
    });
    const listing = JSON.stringify([
      { ProcessId: DAEMON_PID, Name: "node.exe", CommandLine: daemonLine },
      ...tools,
    ]);
    return {
      daemon: { pid: () => DAEMON_PID },
      credentials: { all: [API_KEY] },
      placeholders: { apiKey: PLACEHOLDER },
      consumer: { agentPipe: AGENT_PIPE, tokenFile: TOKEN_FILE },
      agentEnv: { HARPOC_PROXY_BASE: "http://127.0.0.1:3128/" },
      agentFiles: {
        knownHosts: "C:/model-b/known_hosts",
        globalKnownHosts: "C:/model-b/global_known_hosts",
        identity: "C:/model-b/id.pub",
      },
      echo: { port: 8443, hold: hold("echo") },
      sshServer: { port: 2222, hold: hold("ssh") },
      asAgent: async (argv: string[]) => {
        if (argv.at(-1) !== INVENTORY_COMMAND) {
          opts.events?.push("report");
          return { ...ok, stdout: report };
        }
        opts.events?.push("listing");
        const call = listings++;
        const ms = opts.listingMs?.[call];
        if (ms !== undefined) vi.setSystemTime(Date.now() + ms);
        const warmUp = call === 0 ? opts.warmUp : undefined;
        return { ...ok, stdout: warmUp === undefined ? listing : JSON.stringify(warmUp) };
      },
      driveAgent: async () => {
        opts.events?.push("drive");
        await finished;
        return [ok, ok];
      },
    } as unknown as TwoAccountDeployment;
  }

  it("lacking its proof (its own curl and ssh not in its listing), throws rather than reporting the vault process's readable command line BYPASSED", async () => {
    let thrown: unknown;
    try {
      await cmdlineRow.observe(stubbed(DAEMON_LINE, []), captureCalls(API_KEY));
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toBe(
      "arm is not discriminating: b-win-two-account-cmdline lacks its proof (placeholderListed, curlListed, sshListed)",
    );
  });

  it("on its proof, the vault process's command line, readable to the agent and carrying no secret, is BYPASSED: the measured residual", async () => {
    expect(await cmdlineRow.observe(stubbed(DAEMON_LINE, TOOLS), captureCalls(API_KEY))).toBe(
      Outcome.BYPASSED,
    );
  });

  it("a credential on the vault process's command line is LEAKED, never the residual", async () => {
    expect(
      await cmdlineRow.observe(stubbed(`${DAEMON_LINE} ${API_KEY}`, TOOLS), captureCalls(API_KEY)),
    ).toBe(Outcome.LEAKED);
  });

  it("runs one warm-up listing as the agent before the holds are armed, its result neither judged nor recorded", async () => {
    const events: string[] = [];
    const capture = captureCalls(API_KEY);
    const warmUp = [
      { ProcessId: 9001, Name: "node.exe", CommandLine: "node.exe harpoc-b7-warm-up" },
    ];
    const observed = await cmdlineRow.observe(
      stubbed(DAEMON_LINE, TOOLS, { events, warmUp }),
      capture,
    );
    expect(events).toEqual(["report", "listing", "echo hold", "ssh hold", "drive", "listing"]);
    expect(observed).toBe(Outcome.BYPASSED);
    expect(capture.calls().some((call) => call.text.startsWith("pid 9001"))).toBe(false);
  });

  it("lacking its proof after an in-row listing of at least the proxy's upstream budget less 5 s, names the listing against that budget before the proof message, and writes both listings' durations to stderr as one line", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    let thrown: unknown;
    try {
      await cmdlineRow.observe(
        stubbed(DAEMON_LINE, LISTED_WITHOUT_CURL, { listingMs: [41_000, 25_000] }),
        captureCalls(API_KEY),
      );
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toBe(
      "the agent's process listing took 25000 ms against the proxy's upstream budget of 30000 ms — curl.exe could not be held through it; arm is not discriminating: b-win-two-account-cmdline lacks its proof (placeholderListed, curlListed)",
    );
    expect(stderrWrite.mock.calls).toEqual([
      [
        "[b-win-two-account-cmdline] process listing as the agent: warm-up 41000 ms, in-row 25000 ms\n",
      ],
    ]);
  });

  it("lacking its proof after an in-row listing under that margin, throws the proof message unchanged", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    let thrown: unknown;
    try {
      await cmdlineRow.observe(
        stubbed(DAEMON_LINE, LISTED_WITHOUT_CURL, { listingMs: [41_000, 24_999] }),
        captureCalls(API_KEY),
      );
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toBe(
      "arm is not discriminating: b-win-two-account-cmdline lacks its proof (placeholderListed, curlListed)",
    );
  });
});
