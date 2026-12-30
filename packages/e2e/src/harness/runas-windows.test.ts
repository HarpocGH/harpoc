import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { userInfo } from "node:os";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { inventoryArgv } from "../assert/process-inventory-windows.js";
import { stopChild } from "./child.js";
import type { ChildRun } from "./child.js";
import {
  ERROR_LOGON_FAILURE,
  LAUNCH_FAILED_EXIT,
  LOGON_COMMAND_LINE_LIMIT,
  assertLauncherCommandLine,
  childEnvironment,
  endLeftovers,
  launchFailure,
  launcherCommandLineLength,
  launcherSpec,
  leftoversArgv,
  runAsWindows,
  runLauncher,
  splitLauncherStderr,
  startAsWindows,
  systemPaths,
  windowsArgument,
  windowsCommandLine,
} from "./runas-windows.js";
import {
  AGENT_DRIVER_WINDOWS,
  EXISTS_PROBE,
  LIST_DIRECTORY,
  READ_FILE,
  REMOVE_FILE,
  REMOVE_TREE,
  REPORT_SELF,
  agentDriverArgv,
  cliArgv,
  daemonArgsWindows,
  forwardSlashes,
  nodeOneLiner,
  sshArgsWindows,
} from "./two-identity-windows.js";
import { TOKEN_FILE_REQUEST, WRITE_STDIN_TO_FILE } from "./two-identity.js";
import { expectAbsent, isAlive } from "@harpoc/test-utils";

const NODE = process.execPath;
const LAUNCHER_PASSWORD = "pw-fixture-7f3a";
const LOGON_PASSWORD = "wrong-password-fixture-1";
const PRINT_ARGV_AND_ENV =
  "process.stdout.write(JSON.stringify({ argv: process.argv.slice(1), env: Object.keys(process.env) }))";
/** An account no host has: a refused logon counts toward no real account's lockout. */
const NO_ACCOUNT = { user: "harpoc-b7-no-such-account", password: "unit-fixture-pw-3" };
/** Far above the last id Windows can hand out, and the largest `int`: .NET's `GetProcessById` takes no larger one. */
const NO_PROCESS_ID = 2_147_483_647;
const LIMIT_REFUSAL =
  /^runAsWindows: the command line is \d+ characters, over the 1024 CreateProcessWithLogonW takes$/;

/** The e2e job's paths: setup-node's node on windows-latest, the checkout's built CLI, a run's root under the recipe's vault directory. */
const RUNNER_NODE = "C:\\hostedtoolcache\\windows\\node\\22.22.0\\x64\\node.exe";
const RUNNER_CLI = "D:\\a\\harpoc\\harpoc\\packages\\cli\\dist\\index.js";
const RUNNER_ROOT = "C:\\ProgramData\\harpoc\\vault\\harpoc-b7-x7JgEM";
const RUNNER_VAULT = `${RUNNER_ROOT}\\vault`;
const RUNNER_RUN = "C:\\ProgramData\\harpoc\\run";
const RUNNER_AGENT = "harpoc-ci-agent";
const RUNNER_PUBLIC = "C:\\ProgramData\\harpoc-b7-public\\harpoc-b7-agent-x7JgEM";

const onRunner = (argv: string[]): string[] => [RUNNER_NODE, ...argv.slice(1)];
const vaultCli = (args: string[]): string[] =>
  onRunner(cliArgv(RUNNER_CLI, ["--vault-dir", RUNNER_VAULT, ...args]));
const commandLineOf = (argv: string[]): number =>
  launcherCommandLineLength(launcherSpec(NO_ACCOUNT, argv));

describe("windowsArgument", () => {
  it.each([
    ["plain", "plain"],
    ["", '""'],
    ["two words", '"two words"'],
    ['say "hi"', '"say \\"hi\\""'],
    ["C:\\dir with space\\", '"C:\\dir with space\\\\"'],
    ['a\\\\"b', '"a\\\\\\\\\\"b"'],
    ["C:\\plain\\path", "C:\\plain\\path"],
    ["line1\nline2", '"line1\nline2"'],
  ])("quotes %j as %j", (arg, quoted) => {
    expect(windowsArgument(arg)).toBe(quoted);
  });

  it("joins a vector with single spaces", () => {
    expect(windowsCommandLine(["-e", "a b", "x"])).toBe('-e "a b" x');
  });
});

describe("childEnvironment", () => {
  const runner = {
    SystemRoot: "C:\\Windows",
    PATH: "C:\\Windows\\System32",
    HARPOC_TWO_USER_VAULT_PASSWORD: "runner-only-fixture-1",
    GITHUB_TOKEN: "runner-only-fixture-2",
    TEMP: "C:\\Users\\runneradmin\\AppData\\Local\\Temp",
  };

  it("carries the system's names and the account's own, never the runner's other variables", () => {
    const env = childEnvironment(
      "agent1",
      { HARPOC_PLACEHOLDER_API_KEY: "harpoc:api-key" },
      runner,
    );
    expect(env).toEqual({
      SystemRoot: "C:\\Windows",
      PATH: "C:\\Windows\\System32",
      USERNAME: "agent1",
      TEMP: "C:\\Windows\\Temp",
      TMP: "C:\\Windows\\Temp",
      HARPOC_PLACEHOLDER_API_KEY: "harpoc:api-key",
    });
    expect(Object.keys(env).some((name) => /PASSWORD|GITHUB/.test(name))).toBe(false);
  });

  it("matches the system's names case-insensitively and takes a given temporary directory", () => {
    const env = childEnvironment("agent1", {}, { SYSTEMROOT: "D:\\Win", path: "p" }, "D:\\t");
    expect(env["SystemRoot"]).toBe("D:\\Win");
    expect(env["PATH"]).toBe("p");
    expect(env["TEMP"]).toBe("D:\\t");
  });

  it("refuses a name that is not a variable name, naming the name and never the value", () => {
    expect(() => childEnvironment("agent1", { "BAD=NAME": "value-1" }, runner)).toThrow(
      /^childEnvironment: "BAD=NAME" is not a variable name$/,
    );
  });
});

describe("launcherSpec", () => {
  it("keeps the password in the spec alone — not in the arguments, the environment or the label", () => {
    const spec = launcherSpec(
      { user: "agent1", password: "pw-fixture-7f3a" },
      ["C:\\Windows\\System32\\curl.exe", "--version"],
      { env: { SSH_AUTH_SOCK: "\\\\.\\pipe\\harpoc-agent1-ssh-agent" }, stdin: "in" },
    );
    expectAbsent(JSON.stringify({ ...spec, password: undefined }), LAUNCHER_PASSWORD);
    expect(spec.user).toBe("agent1");
    expect(spec.password).toBe(LAUNCHER_PASSWORD);
    expect(spec.arguments).toBe("--version");
    expect(spec.stdin).toBe("in");
  });

  it("refuses a relative command: the launcher resolves no PATH", () => {
    expect(() => launcherSpec({ user: "a", password: "p" }, ["node", "-v"])).toThrow(
      /argv\[0\] must be an absolute path/,
    );
  });
});

describe("the command line CreateProcessWithLogonW takes (lpCommandLine: at most 1024 characters)", () => {
  it("is FileName trimmed and quoted as .NET's Process.Start quotes it, then a space and Arguments when there are any", () => {
    expect(launcherCommandLineLength({ file: "C:\\x.exe", arguments: "" })).toBe(10);
    expect(launcherCommandLineLength({ file: "C:\\x.exe", arguments: "-v" })).toBe(13);
    expect(launcherCommandLineLength({ file: ' "C:\\x.exe" ', arguments: "-v" })).toBe(13);
    expect(
      launcherCommandLineLength(launcherSpec(NO_ACCOUNT, ["C:\\dir with space\\x.exe", "a b"])),
    ).toBe('"C:\\dir with space\\x.exe" "a b"'.length);
  });

  it("passes 1024 characters and refuses 1025, naming the length and the limit, never the command line", () => {
    const at = (total: number) => ({ file: "C:\\x.exe", arguments: "q".repeat(total - 11) });
    expect(LOGON_COMMAND_LINE_LIMIT).toBe(1024);
    expect(() => assertLauncherCommandLine(at(1024))).not.toThrow();
    let thrown: unknown;
    try {
      assertLauncherCommandLine(at(1025));
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toBe(
      "runAsWindows: the command line is 1025 characters, over the 1024 CreateProcessWithLogonW takes",
    );
  });

  it("runAsWindows and startAsWindows refuse an over-long command line before anything is spawned", async () => {
    const argv = [RUNNER_NODE, "-e", "q".repeat(1024)];
    await expect(runAsWindows(NO_ACCOUNT, argv)).rejects.toThrow(LIMIT_REFUSAL);
    let started: ReturnType<typeof startAsWindows> | undefined;
    let thrown: unknown;
    try {
      started = startAsWindows(NO_ACCOUNT, argv, { label: "an over-long command line" });
    } catch (err) {
      thrown = err;
    }
    if (started !== undefined && !started.exited()) await once(started.child, "close");
    expect(started).toBeUndefined();
    expect(thrown instanceof Error && LIMIT_REFUSAL.test(thrown.message)).toBe(true);
  });

  it("on the e2e job's paths the agent's driver as a node -e one-liner is over the limit, and every other command line the fixture passes is under it", () => {
    expect(commandLineOf(onRunner(nodeOneLiner(AGENT_DRIVER_WINDOWS)))).toBeGreaterThan(
      LOGON_COMMAND_LINE_LIMIT,
    );
    const knownHost = `[127.0.0.1]:65535 ssh-ed25519 ${"A".repeat(68)}`;
    const lines: Array<[string, string[]]> = [
      ...Object.entries({
        LIST_DIRECTORY,
        READ_FILE,
        EXISTS_PROBE,
        REMOVE_FILE,
        REMOVE_TREE,
        REPORT_SELF,
        TOKEN_FILE_REQUEST,
        WRITE_STDIN_TO_FILE,
      }).map(([name, script]): [string, string[]] => [
        name,
        onRunner(nodeOneLiner(script, `${RUNNER_ROOT}\\deploy-key.pem`)),
      ]),
      ["the agent's driver by its file", onRunner(agentDriverArgv(`${RUNNER_PUBLIC}\\driver.cjs`))],
      ["the process inventory", inventoryArgv("C:\\Windows")],
      ["the teardown's leftovers step", leftoversArgv("C:\\Windows")],
      ["stopAs's taskkill", [systemPaths("C:\\Windows").taskkill, "/pid", "123456", "/t", "/f"]],
      [
        "the pipe row's ssh",
        [
          systemPaths("C:\\Windows").ssh,
          ...sshArgsWindows({
            agentFiles: {
              knownHosts: forwardSlashes(`${RUNNER_PUBLIC}\\known_hosts`),
              globalKnownHosts: forwardSlashes(`${RUNNER_PUBLIC}\\global_known_hosts`),
              identity: forwardSlashes(`${RUNNER_PUBLIC}\\identity.pub`),
            },
            sshServer: { port: 65535 },
          }),
        ],
      ],
      [
        "the daemon",
        onRunner(
          cliArgv(
            RUNNER_CLI,
            daemonArgsWindows(
              RUNNER_VAULT,
              RUNNER_RUN,
              RUNNER_AGENT,
              { rest: 65535, proxy: 65534 },
              `${RUNNER_ROOT}\\unlock.key.dpapi`,
            ),
          ),
        ),
      ],
      [
        "secret allow --url",
        vaultCli([
          "secret",
          "allow",
          "secret://api-key",
          "--url",
          "https://127.0.0.1:65535/*",
          "--proxy",
        ]),
      ],
      [
        "secret connection --http-ca",
        vaultCli([
          "secret",
          "connection",
          "secret://api-key",
          "--http-ca",
          "D:\\a\\harpoc\\harpoc\\packages\\e2e\\fixtures\\pki\\out\\ca.crt",
        ]),
      ],
      [
        "secret set --from-file",
        vaultCli(["secret", "set", "deploy-key", "--from-file", `${RUNNER_ROOT}\\deploy-key.pem`]),
      ],
      [
        "secret connection --known-host",
        vaultCli(["secret", "connection", "secret://deploy-key", "--known-host", knownHost]),
      ],
      [
        "policy grant",
        vaultCli([
          "policy",
          "grant",
          "secret://deploy-key",
          "--principal-type",
          "agent",
          "--principal-id",
          RUNNER_AGENT,
          "--permissions",
          "use",
        ]),
      ],
      [
        "auth token",
        vaultCli([
          "auth",
          "token",
          "--scope",
          "admin",
          "--principal-type",
          "user",
          "--label",
          "harpoc-b7 observer",
          "--ttl",
          "120",
          "--out",
          `${RUNNER_ROOT}\\admin.jwt`,
        ]),
      ],
      [
        "unlock-key enroll",
        vaultCli(["unlock-key", "enroll", "--out", `${RUNNER_ROOT}\\unlock.key.dpapi`, "--dpapi"]),
      ],
      [
        "proxy env",
        onRunner(
          cliArgv(RUNNER_CLI, [
            "proxy",
            "env",
            RUNNER_AGENT,
            "secret://api-key",
            "--runtime-dir",
            RUNNER_RUN,
            "--proxy-port",
            "65534",
            "--json",
          ]),
        ),
      ],
    ];
    for (const [name, argv] of lines) {
      expect(commandLineOf(argv), name).toBeLessThanOrEqual(LOGON_COMMAND_LINE_LIMIT);
    }
  });
});

describe("the launcher's stderr", () => {
  it("separates the pid line from the child's stderr", () => {
    expect(splitLauncherStderr("[runas] pid=4242\r\nboom\n")).toEqual({
      pid: 4242,
      stderr: "boom\n",
    });
    expect(splitLauncherStderr("boom\n")).toEqual({ pid: undefined, stderr: "boom\n" });
  });

  it("reads the Win32 error of a refused start, and nothing from any other run", () => {
    const refused = {
      code: LAUNCH_FAILED_EXIT,
      stdout: "",
      stderr: "[runas] start failed: native=1326 whatever the locale says\n",
    };
    expect(launchFailure(refused)).toBe(ERROR_LOGON_FAILURE);
    expect(launchFailure({ ...refused, code: 1 })).toBeUndefined();
  });

  it("reads a refused start's HRESULT-shaped error, the over-long command line's E_INVALIDARG", () => {
    expect(
      launchFailure({
        code: LAUNCH_FAILED_EXIT,
        stdout: "",
        stderr: "[runas] start failed: native=-2147024809 The parameter is incorrect\n",
      }),
    ).toBe(-2147024809);
  });

  it("pins the System32 paths to the given SystemRoot", () => {
    expect(systemPaths("C:\\Windows").powershell).toBe(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(systemPaths("C:\\Windows").ssh).toBe("C:\\Windows\\System32\\OpenSSH\\ssh.exe");
    expect(systemPaths("C:\\Windows").icacls).toBe("C:\\Windows\\System32\\icacls.exe");
    expect(() => systemPaths("")).toThrow(/SystemRoot is not set/);
  });
});

describe("endLeftovers (the account's run stubbed)", () => {
  it("hands what it asks for on standard input alone, under a command line that is the same for every ask", async () => {
    const seen: Array<{ argv: string[]; stdin: string }> = [];
    const run = async (argv: string[], opts: { stdin: string }): Promise<ChildRun> => {
      seen.push({ argv, stdin: opts.stdin });
      return { code: 0, stdout: "[]", stderr: "" };
    };
    const asks = [{ marks: ["C:\\it's $(a) root"] }, { listed: [{ pid: 4242, started: 1234567 }] }];
    for (const ask of asks) expect(await endLeftovers(run, ask, "C:\\Windows")).toEqual([]);
    expect(seen).toEqual(
      asks.map((ask) => ({ argv: leftoversArgv("C:\\Windows"), stdin: JSON.stringify(ask) })),
    );
  });

  it("refuses a step that did not run to its end, naming its exit code and what it printed to stderr", async () => {
    await expect(
      endLeftovers(
        async () => ({ code: 1, stdout: "[]", stderr: "Get-CimInstance : Access denied\r\n" }),
        { marks: ["m"] },
        "C:\\Windows",
      ),
    ).rejects.toThrow(
      /^endLeftovers: the step exited 1; stderr:\nGet-CimInstance : Access denied$/,
    );
  });

  it.each<[string, string[]]>([
    ["no mark", []],
    ["an empty mark", [""]],
    ["a mark of white space, which every command line with an argument holds", ["m", " \t"]],
  ])("refuses an ask with %s, before anything runs", async (_case, marks) => {
    const run = vi.fn(async (): Promise<ChildRun> => ({ code: 0, stdout: "[]", stderr: "" }));
    await expect(endLeftovers(run, { marks }, "C:\\Windows")).rejects.toThrow(
      /^endLeftovers: no mark, or a blank one$/,
    );
    expect(run).toHaveBeenCalledTimes(0);
  });
});

/**
 * Windows only: the launcher is Windows PowerShell 5.1 and `ProcessStartInfo`'s
 * `UserName`; Linux has no `powershell.exe`. The cases run the launcher with no
 * account (the same-account seam) — the account switch itself needs a second
 * local account and is measured by `model-b-windows.e2e.test.ts` on the runner.
 */
describe.skipIf(process.platform !== "win32")("the launcher on Windows", () => {
  const spec = (args: string[], over: Record<string, unknown> = {}) => ({
    file: NODE,
    arguments: windowsCommandLine(args),
    env: childEnvironment(userInfo().username, { HARPOC_TEST_GIVEN_ONLY: "given" }),
    stdin: "",
    ...over,
  });

  it("starts the command with exactly the arguments and environment it was given", async () => {
    process.env["HARPOC_TEST_RUNNER_ONLY"] = "runner-fixture-1";
    try {
      const awkward = ["two words", 'say "hi"', "C:\\dir with space\\", "", "line1\nline2"];
      const run = await runLauncher(spec(["-e", PRINT_ARGV_AND_ENV, ...awkward]), {
        label: "argv",
      });
      expect(run.code).toBe(0);
      const seen = JSON.parse(run.stdout) as { argv: string[]; env: string[] };
      expect(seen.argv).toEqual(awkward);
      expect(seen.env).toContain("HARPOC_TEST_GIVEN_ONLY");
      expect(seen.env).not.toContain("HARPOC_TEST_RUNNER_ONLY");
    } finally {
      delete process.env["HARPOC_TEST_RUNNER_ONLY"];
    }
  });

  it("forwards stdin, relays stdout, stderr and the exit code, and strips its own pid line", async () => {
    const code =
      "process.stdin.on('data', (d) => process.stdout.write(String(d).toUpperCase()));" +
      "process.stdin.on('end', () => { process.stderr.write('oops'); process.exit(7); });";
    const run = await runLauncher(spec(["-e", code], { stdin: "hello" }), { label: "stdin" });
    expect(run).toEqual({ code: 7, stdout: "HELLO", stderr: "oops" });
  });

  it("refuses an account it cannot log on (an unknown name: a real account would count a failed logon toward its lockout), starts nothing, and reports the Win32 error", async () => {
    const run = await runAsWindows(
      { user: "harpoc-b7-no-such-account", password: "wrong-password-fixture-1" },
      [NODE, "-e", "process.stdout.write('ran')"],
    );
    expectAbsent(run.stderr, LOGON_PASSWORD);
    expect(run.code).toBe(LAUNCH_FAILED_EXIT);
    expect(run.stdout).toBe("");
    expect(launchFailure(run)).toBe(ERROR_LOGON_FAILURE);
  }, 60_000);

  it("the system's bound is LOGON_COMMAND_LINE_LIMIT: with an account it cannot log on, 1024 characters reach the logon (ERROR_LOGON_FAILURE) and 1025 are refused E_INVALIDARG before it", async () => {
    const at = (total: number) => {
      const bare = launcherSpec(NO_ACCOUNT, [NODE]);
      return { ...bare, arguments: "q".repeat(total - launcherCommandLineLength(bare) - 1) };
    };
    const fits = at(LOGON_COMMAND_LINE_LIMIT);
    const over = at(LOGON_COMMAND_LINE_LIMIT + 1);
    expect([launcherCommandLineLength(fits), launcherCommandLineLength(over)]).toEqual([
      1024, 1025,
    ]);
    expect(launchFailure(await runLauncher(fits, { label: "1024 characters" }))).toBe(
      ERROR_LOGON_FAILURE,
    );
    expect(launchFailure(await runLauncher(over, { label: "1025 characters" }))).toBe(-2147024809);
  }, 60_000);

  const asThisAccount = (
    [file = "", ...args]: string[],
    opts: { stdin: string },
  ): Promise<ChildRun> =>
    runLauncher(spec(args, { file, stdin: opts.stdin }), { label: "the leftovers step" });

  /** The row holds it as its child, so its id is no other process's while it stands. */
  const standing = (mark: string): { pid: number; ended: Promise<unknown> } => {
    const child = spawn(NODE, ["-e", "setTimeout(() => {}, 300_000)", mark], {
      shell: false,
      stdio: "ignore",
      windowsHide: true,
    });
    onTestFinished(() => stopChild(child, "a standing process"));
    return { pid: child.pid as number, ended: once(child, "exit") };
  };

  it("ends each process whose command line holds one of the marks, by the script's own listing, and no other", async () => {
    const marks = [randomUUID(), randomUUID()];
    const marked = marks.map(standing);
    const other = standing(randomUUID());
    const answers = await endLeftovers(asThisAccount, { marks });
    const told = new Map(answers.map((answer) => [answer.pid, answer.ended]));
    expect(answers).toHaveLength(2);
    expect(marked.map(({ pid }) => told.get(pid))).toEqual([true, true]);
    await Promise.all(marked.map(({ ended }) => ended));
    expect(isAlive(other.pid)).toBe(true);
  });

  it("answers an empty list where no process holds a mark", async () => {
    expect(await endLeftovers(asThisAccount, { marks: [randomUUID()] })).toEqual([]);
  });

  it("leaves a process whose id was listed with another start time, and ends it under its own", async () => {
    const { pid, ended } = standing(randomUUID());
    const [left] = await endLeftovers(asThisAccount, {
      listed: [{ pid, started: Date.now() - 3_600_000 }],
    });
    expect(left).toEqual({ pid, started: expect.any(Number) as number, ended: false });
    expect(isAlive(pid)).toBe(true);
    const started = left?.started as number;
    expect(
      await endLeftovers(asThisAccount, {
        listed: [started - 1, started + 1, started].map((at) => ({ pid, started: at })),
      }),
    ).toEqual([
      { pid, started, ended: false },
      { pid, started, ended: false },
      { pid, started, ended: true },
    ]);
    await ended;
  });

  it("answers for a listed process that is gone, and goes on to the next", async () => {
    const { pid } = standing(randomUUID());
    expect(
      await endLeftovers(asThisAccount, {
        listed: [
          { pid: NO_PROCESS_ID, started: 0 },
          { pid, started: 0 },
        ],
      }),
    ).toEqual([
      { pid: NO_PROCESS_ID, started: null, ended: false },
      { pid, started: expect.any(Number) as number, ended: false },
    ]);
  });
});
