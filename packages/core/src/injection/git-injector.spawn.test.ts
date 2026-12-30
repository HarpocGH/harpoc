import { execFile, execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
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
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join, posix, sep } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ConnectionConfig, GitAction, InjectionPolicy } from "@harpoc/shared";
import { ErrorCode, maxUnixSocketPathBytes, VaultError } from "@harpoc/shared";
import type { AuditLogger } from "../audit/audit-logger.js";
import { localStepWords } from "./__fixtures__/git-local-steps.js";
import {
  FORCED,
  GIT_DEADLINE_MS,
  GIT_DIR_ARG_INDEX,
  gitDirArg,
  gitSubcommand,
  OK_STEP,
} from "./__fixtures__/git-suite.js";
import { preferNativeSsh, resolveNativeSshClient } from "./__fixtures__/native-ssh-client.js";
import { tierRequired } from "./__fixtures__/platform-tier.js";
import {
  answerSshList,
  askAgent,
  CLASSICAL_LIST,
  KEX_NAME_UNKNOWN,
  KEX_NOT_AGREED,
  KEX_OPTION,
  PQ_LIST,
  sshListCalls,
} from "./__fixtures__/ssh-kex.js";
import { resolveSupportedGit } from "./__fixtures__/supported-git.js";
import type { readGitVersion } from "./git-injector-version.js";
import { GitInjector } from "./git-injector.js";
import { redactCaptured, spawnCaptured } from "./spawn-captured.js";
import type { SpawnCapturedResult } from "./spawn-captured.js";
import { baseSshEnv, sshHardeningArgs, writeIdentityFile } from "./ssh-common.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { overrideTempEnv, restoreTempEnv } from "./__fixtures__/temp-env.js";

const readVersion = vi.hoisted(() => vi.fn<typeof readGitVersion>());

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFile: vi.fn(actual.execFile) };
});
vi.mock("./git-injector-version.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./git-injector-version.js")>();
  return { ...actual, readGitVersion: readVersion };
});
vi.mock("./spawn-captured.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./spawn-captured.js")>();
  return { ...actual, spawnCaptured: vi.fn() };
});
vi.mock("./ssh-common.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./ssh-common.js")>();
  return { ...actual, writeIdentityFile: vi.fn(actual.writeIdentityFile) };
});

const { writeIdentityFile: realWriteIdentityFile } =
  await vi.importActual<typeof import("./ssh-common.js")>("./ssh-common.js");
const { readGitVersion: realReadGitVersion } = await vi.importActual<
  typeof import("./git-injector-version.js")
>("./git-injector-version.js");

beforeEach(() => {
  readVersion.mockReset();
  readVersion.mockResolvedValue({ major: 2, minor: 51, patch: 0 });
});

// On Windows the ephemeral agent listens on a named pipe, which only the native
// Win32-OpenSSH client consumes through SSH_AUTH_SOCK; an MSYS build (the
// Git-bundled ssh a Git-Bash PATH resolves first) finds no agent and is refused
// before any spawn. The git injector resolves ssh for GIT_SSH_COMMAND against
// the process PATH, so the native directory has to lead there
// (ssh-live-auth.test.ts pins the same client for the same reason).
preferNativeSsh();

const GIT = resolveSupportedGit();
const SSH = resolveNativeSshClient("ssh");
// Skipped where git (and, for the SSH transport, the native ssh client) does not resolve.
const describeGit = describe.skipIf(GIT === null);
const describeGitSsh = describe.skipIf(GIT === null || SSH === null);

// A leg that exports the ssh-live tier ships git as well: where no supported git resolves
// on such a leg, this guard fails the file instead of letting the HTTPS, target-control
// and isolation suites below skip silently.
it("ssh-live tier: required legs fail instead of skipping when git is unresolvable", () => {
  if (GIT === null && tierRequired("ssh-live")) {
    throw new Error(
      'HARPOC_REQUIRE_PLATFORM_TESTS demands the "ssh-live" tier but no supported git resolves',
    );
  }
});

/** The sh git would run GIT_SSH_COMMAND through: /bin/sh, or Git-for-Windows'. */
function findRoundtripSh(): string | null {
  if (process.platform !== "win32") return "/bin/sh";
  const candidates = [
    ...(GIT ? [join(dirname(dirname(GIT)), "usr", "bin", "sh.exe")] : []),
    "C:\\Program Files\\Git\\usr\\bin\\sh.exe",
    "C:\\Program Files\\Git\\bin\\sh.exe",
  ];
  return candidates.find((c) => existsSync(c)) ?? null;
}

const { spawnCaptured: realSpawnCaptured } =
  await vi.importActual<typeof import("./spawn-captured.js")>("./spawn-captured.js");

const NULL_GIT_CONFIG = process.platform === "win32" ? "NUL" : "/dev/null";

/**
 * An empty repository for the working-tree steps of a relayed pull or push. With a real git behind
 * them the version is read for real too: what the vault decides by it has to fit the git it then
 * starts.
 */
function initRepo(): string {
  readVersion.mockImplementation(realReadGitVersion);
  const wd = mkdtempSync(join(tmpdir(), "harpoc-git-wd-"));
  execFileSync(GIT as string, ["init", "-q", wd], {
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: NULL_GIT_CONFIG },
    timeout: GIT_DEADLINE_MS,
    killSignal: "SIGKILL",
  });
  return wd;
}

/** The working-tree probes run for real; the network step and the final pull answer OK_STEP. */
function relayWithRealProbes(): void {
  vi.mocked(spawnCaptured).mockImplementation((cmd, args, opts) =>
    ["fetch", "push", "pull"].includes(gitSubcommand(args) ?? "")
      ? Promise.resolve(OK_STEP)
      : realSpawnCaptured(cmd, args, opts),
  );
}

const GIT_TOKEN = "s3cret-token-value";
const PEM_ARMOR = "PRIVATE KEY";
const SHORT_USERNAME = "ab";
const GIT_USERNAME = "git-user";
const THREE_LETTER_USERNAME = "abc";
const FINE_GRAINED_TOKEN = "ghp-fixture-0001-token-value";

function policy(overrides: Partial<InjectionPolicy> = {}): InjectionPolicy {
  return {
    url_allowlist: [],
    command_allowlist: [],
    env_allowlist: [],
    host_allowlist: [],
    response_mode: "filtered",
    response_header_allowlist: [],
    network_isolation: false,
    fs_isolation: false,
    smtp_recipient_allowlist: [],
    imap_read_only: false,
    strict_tree_exit: false,
    proxy: false,
    ssh_agent_socket: false,
    local_dirs: [],
    ssh_bootstrap: null,
    render: { entries: [], approvals: [] },
    kept_response_headers: [],
    proxy_path_prefix: null,
    pq_key_exchange: false,
    ...overrides,
  };
}

type SpawnCall = [
  string,
  string[],
  { env: Record<string, string>; cwd?: string; redact?: string[] },
];

// Positive-path assertions on the spawned git command: the credential must
// reach git via the vault-authored GIT_ASKPASS helper through the child
// environment — never argv — and the SSH transport must carry the hardening
// args in GIT_SSH_COMMAND.
describeGit("GitInjector HTTPS credential handling (git resolvable)", () => {
  const injector = new GitInjector(null);
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_STEP);
  });

  it("passes the credential via GIT_ASKPASS env vars, never argv", async () => {
    const action: GitAction = {
      type: "git",
      operation: "clone",
      repository: "https://8.8.8.8/org/repo.git",
    };
    const result = await injector.executeWithSecret(
      action,
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({
        command_allowlist: [GIT as string],
        url_allowlist: ["https://8.8.8.8/*"],
      }),
      undefined,
    );

    expect(result.exit_code).toBe(0);
    const calls = spawnMock.mock.calls as SpawnCall[];
    // The clone's two credential-bearing steps (ls-remote, fetch) run in the
    // relay; the third makes the clone from it.
    expect(calls.map(([, a]) => gitSubcommand(a))).toEqual(["ls-remote", "fetch", "clone"]);
    for (const [command, args, opts] of calls.slice(0, 2)) {
      expect(command).toBe(GIT);
      expect(args.slice(0, 10)).toEqual(["-c", "http.followRedirects=false", ...FORCED]);
      expect(opts.env.GIT_ASKPASS).toBeTruthy();
      expect(opts.env.HARPOC_GIT_USERNAME).toBe(GIT_USERNAME);
      expect(opts.env.HARPOC_GIT_PASSWORD).toBe(GIT_TOKEN);
      expect(opts.env.GIT_TERMINAL_PROMPT).toBe("0");
      expect(opts.redact).toContain(GIT_TOKEN);
    }
    // The ls-remote is the parse step: it carries the secret's own material alone and its
    // output is parsed, and returned only when the step fails, through the full list, while
    // the fetch's output is redacted of both halves.
    const [, , listOpts] = calls[0] as SpawnCall;
    const [, , fetchOpts] = calls[1] as SpawnCall;
    expect(
      JSON.stringify(listOpts.redact) ===
        JSON.stringify([`${GIT_USERNAME}:${GIT_TOKEN}`, GIT_TOKEN]),
    ).toBe(true);
    expect((fetchOpts.redact ?? []).includes(GIT_USERNAME)).toBe(true);
    const [, , cloneOpts] = calls[2] as SpawnCall;
    expect(cloneOpts.env.GIT_ASKPASS).toBe("");
    expect(cloneOpts.env.HARPOC_GIT_PASSWORD).toBeUndefined();

    // The credential appears in no argv element of any step in any form.
    for (const [, args] of calls) {
      for (const arg of args) {
        expectAbsent(arg, GIT_TOKEN, "an argument");
        expectAbsent(arg, GIT_USERNAME, "an argument");
      }
    }
  });

  it("push: the network step is the forced config, --git-dir of the relay, the operation, the caller's options, `--`, then the repository; the working-tree steps carry no credential", async () => {
    const wd = initRepo();
    relayWithRealProbes();
    try {
      const result = await injector.executeWithSecret(
        {
          type: "git",
          operation: "push",
          repository: "https://8.8.8.8/org/repo.git",
          args: ["--force-with-lease", "--follow-tags"],
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({
          command_allowlist: [GIT as string],
          url_allowlist: ["https://8.8.8.8/*"],
        }),
        undefined,
      );

      expect(result.exit_code).toBe(0);
      const calls = spawnMock.mock.calls as SpawnCall[];
      expect(calls.map(([, a]) => gitSubcommand(a))).toEqual([
        "rev-parse",
        "config",
        "symbolic-ref",
        "for-each-ref",
        "push",
      ]);
      const [command, args, opts] = calls[4] as SpawnCall;
      expect(command).toBe(GIT);
      expect(args).toEqual([
        "-c",
        "http.followRedirects=false",
        ...FORCED,
        expect.stringMatching(/^--git-dir=.+harpoc-git-relay-/),
        "push",
        "--force-with-lease",
        "--follow-tags",
        "--",
        "https://8.8.8.8/org/repo.git",
      ]);
      expect(opts.cwd).toBe(gitDirArg(args).slice("--git-dir=".length));
      expect(opts.env.GIT_ASKPASS).toBeTruthy();
      expect(opts.env.HARPOC_GIT_ORIGIN).toBe("https://8.8.8.8");
      for (const [, local, localOpts] of calls.slice(0, 4)) {
        expect(local.slice(0, 8)).toEqual(FORCED);
        expect(localOpts.cwd).toBe(realpathSync.native(wd));
        expect(localOpts.env.GIT_ASKPASS).toBe("");
        expect(localOpts.env.HARPOC_GIT_PASSWORD).toBeUndefined();
        expect(localOpts.env.HARPOC_GIT_USERNAME).toBeUndefined();
      }
      for (const [, stepArgs] of calls) {
        for (const arg of stepArgs) {
          expectAbsent(arg, GIT_TOKEN, "an argument");
          expectAbsent(arg, GIT_USERNAME, "an argument");
        }
      }
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  // The child environment is built, not inherited (§4.5.3 layer 3). Both
  // git transports were unpinned here, so `{ ...process.env }` in either
  // initializer would have handed the vault process's whole environment —
  // proxy settings, operator-exported tokens, GIT_* overrides — to git.
  it("hands git a built environment, not the vault's own", async () => {
    process.env.HARPOC_TEST_GIT_AMBIENT = "ambient-value";
    process.env.HARPOC_TEST_GIT_ALLOWED = "allowed-value";
    try {
      await injector.executeWithSecret(
        { type: "git", operation: "clone", repository: "https://8.8.8.8/org/repo.git" },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({
          command_allowlist: [GIT as string],
          url_allowlist: ["https://8.8.8.8/*"],
          env_allowlist: ["HARPOC_TEST_GIT_ALLOWED"],
        }),
        undefined,
      );

      const [, , opts] = spawnMock.mock.calls[0] as SpawnCall;
      expect(opts.env.HARPOC_TEST_GIT_AMBIENT).toBeUndefined();
      expect(opts.env.HARPOC_TEST_GIT_ALLOWED).toBe("allowed-value");

      const expected = new Set([
        "PATH",
        "SystemRoot",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_GLOBAL",
        "GIT_ASKPASS",
        "GIT_TERMINAL_PROMPT",
        "HARPOC_GIT_USERNAME",
        "HARPOC_GIT_PASSWORD",
        "HARPOC_GIT_ORIGIN",
        "HARPOC_TEST_GIT_ALLOWED",
      ]);
      expect(Object.keys(opts.env).filter((k) => !expected.has(k))).toEqual([]);
    } finally {
      delete process.env.HARPOC_TEST_GIT_AMBIENT;
      delete process.env.HARPOC_TEST_GIT_ALLOWED;
    }
  });

  it("no git run reads a system or global config, and an allowlist entry cannot reintroduce either", async () => {
    const saved = {
      nosystem: process.env.GIT_CONFIG_NOSYSTEM,
      global: process.env.GIT_CONFIG_GLOBAL,
    };
    process.env.GIT_CONFIG_NOSYSTEM = "0";
    process.env.GIT_CONFIG_GLOBAL = join(tmpdir(), "harpoc-ambient.gitconfig");
    const wd = initRepo();
    relayWithRealProbes();
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: "https://8.8.8.8/org/repo.git",
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({
          command_allowlist: [GIT as string],
          url_allowlist: ["https://8.8.8.8/*"],
          env_allowlist: ["GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL"],
        }),
        undefined,
      );
      const calls = spawnMock.mock.calls as SpawnCall[];
      expect(calls.length).toBeGreaterThan(1);
      for (const [, , opts] of calls) {
        expect(opts.env.GIT_CONFIG_NOSYSTEM).toBe("1");
        expect(opts.env.GIT_CONFIG_GLOBAL).toBe(NULL_GIT_CONFIG);
      }
    } finally {
      if (saved.nosystem === undefined) delete process.env.GIT_CONFIG_NOSYSTEM;
      else process.env.GIT_CONFIG_NOSYSTEM = saved.nosystem;
      if (saved.global === undefined) delete process.env.GIT_CONFIG_GLOBAL;
      else process.env.GIT_CONFIG_GLOBAL = saved.global;
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("every spawn of a pull, the local steps included, gets a built environment", async () => {
    process.env.HARPOC_TEST_GIT_AMBIENT = "ambient-value";
    process.env.HARPOC_TEST_GIT_ALLOWED = "allowed-value";
    const wd = initRepo();
    relayWithRealProbes();
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: "https://8.8.8.8/org/repo.git",
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({
          command_allowlist: [GIT as string],
          url_allowlist: ["https://8.8.8.8/*"],
          env_allowlist: ["HARPOC_TEST_GIT_ALLOWED"],
        }),
        undefined,
      );

      const calls = spawnMock.mock.calls as SpawnCall[];
      expect(calls.some(([, , opts]) => opts.env.GIT_ASKPASS === "")).toBe(true);
      const own = new Set([
        "PATH",
        "SystemRoot",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_GLOBAL",
        "GIT_ASKPASS",
        "GIT_ALLOW_PROTOCOL",
        "GIT_PROXY_COMMAND",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_NO_LAZY_FETCH",
        "GIT_TERMINAL_PROMPT",
        "HARPOC_GIT_USERNAME",
        "HARPOC_GIT_PASSWORD",
        "HARPOC_GIT_ORIGIN",
        "LC_ALL",
        "HARPOC_TEST_GIT_ALLOWED",
      ]);
      for (const [, , opts] of calls) {
        expect(opts.env.HARPOC_TEST_GIT_AMBIENT).toBeUndefined();
        expect(opts.env.HARPOC_TEST_GIT_ALLOWED).toBe("allowed-value");
        expect(Object.keys(opts.env).filter((k) => !own.has(k))).toEqual([]);
      }
    } finally {
      delete process.env.HARPOC_TEST_GIT_AMBIENT;
      delete process.env.HARPOC_TEST_GIT_ALLOWED;
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("the clone repository rides behind `--`, after every caller argument", async () => {
    const dest = join(tmpdir(), "harpoc-positional-dest");
    await injector.executeWithSecret(
      {
        type: "git",
        operation: "clone",
        repository: "https://8.8.8.8/org/repo.git",
        args: ["--depth", "1", "https://8.8.8.8/org/other.git"],
        working_directory: dest,
      },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
    );
    const calls = spawnMock.mock.calls as SpawnCall[];
    // The local clone takes the caller's arguments, then `--`, the repository, the destination.
    const [, args] = calls[2] as SpawnCall;
    expect(args.slice(args.indexOf("clone"))).toEqual([
      "clone",
      "--depth",
      "1",
      "https://8.8.8.8/org/other.git",
      "--",
      "https://8.8.8.8/org/repo.git",
      join(realpathSync.native(tmpdir()), "harpoc-positional-dest"),
    ]);
    // The credential-bearing steps name the repository behind `--` and no caller positional.
    for (const [, network] of calls.slice(0, 2)) {
      expect(network[network.indexOf("--") + 1]).toBe("https://8.8.8.8/org/repo.git");
      expect(network).not.toContain("https://8.8.8.8/org/other.git");
    }
  });

  it("a clone's credential-bearing steps — ls-remote, then fetch — run in the relay, never the destination; the clone itself runs from the relay without the credential", async () => {
    const dest = join(tmpdir(), "harpoc-clone-dest");
    const result = await injector.executeWithSecret(
      {
        type: "git",
        operation: "clone",
        repository: "https://8.8.8.8/org/repo.git",
        args: ["--depth", "1", "--branch", "main"],
        working_directory: dest,
      },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
    );

    expect(result.exit_code).toBe(0);
    const calls = spawnMock.mock.calls as SpawnCall[];
    expect(calls.map(([, a]) => gitSubcommand(a))).toEqual(["ls-remote", "fetch", "clone"]);
    const [, lsArgs, lsOpts] = calls[0] as SpawnCall;
    const [, fetchArgs, fetchOpts] = calls[1] as SpawnCall;
    const [, cloneArgs, cloneOpts] = calls[2] as SpawnCall;
    const relay = gitDirArg(fetchArgs).slice("--git-dir=".length);
    expect(lsArgs).toEqual([
      "-c",
      "http.followRedirects=false",
      ...FORCED,
      expect.stringMatching(/^--git-dir=.+harpoc-git-relay-/),
      "ls-remote",
      "--symref",
      "--",
      "https://8.8.8.8/org/repo.git",
      "HEAD",
    ]);
    expect(fetchArgs).toEqual([
      "-c",
      "http.followRedirects=false",
      ...FORCED,
      expect.stringMatching(/^--git-dir=.+harpoc-git-relay-/),
      "fetch",
      "--quiet",
      "--no-write-fetch-head",
      "--depth=1",
      "--",
      "https://8.8.8.8/org/repo.git",
      "+refs/heads/*:refs/heads/*",
      "+refs/tags/*:refs/tags/*",
    ]);
    for (const [, args, opts] of [calls[0], calls[1]] as SpawnCall[]) {
      expect(opts.cwd).toBe(gitDirArg(args).slice("--git-dir=".length));
      expect(args.some((a) => a.includes("harpoc-clone-dest"))).toBe(false);
      expect(opts.env.GIT_ASKPASS).toBeTruthy();
      expect(opts.env.HARPOC_GIT_PASSWORD).toBe(GIT_TOKEN);
    }
    expect(fetchOpts.cwd).toBe(relay);
    expect(lsOpts.cwd).toBe(relay);
    const fileRelay = relay.replace(/\\/g, "/");
    expect(cloneArgs).toEqual([
      ...FORCED,
      // The credential-free local hop speaks no transport but file.
      ...localStepWords(NULL_GIT_CONFIG),
      "-c",
      `url.file://${fileRelay.startsWith("/") ? "" : "/"}${fileRelay}.insteadOf=https://8.8.8.8/org/repo.git`,
      "clone",
      "--depth",
      "1",
      "--branch",
      "main",
      "--",
      "https://8.8.8.8/org/repo.git",
      join(realpathSync.native(tmpdir()), "harpoc-clone-dest"),
    ]);
    expect(cloneOpts.cwd).toBeUndefined();
    expect(cloneOpts.env.GIT_ASKPASS).toBe("");
    expect(cloneOpts.env.HARPOC_GIT_PASSWORD).toBeUndefined();
    expect(cloneOpts.env.HARPOC_GIT_USERNAME).toBeUndefined();
    expect(cloneOpts.env.HARPOC_GIT_ORIGIN).toBeUndefined();
    expect(cloneOpts.env.GIT_TERMINAL_PROMPT).toBe("0");
    expect(existsSync(relay)).toBe(false);
  });

  it("the clone options that shape the transfer reach the relay's fetch, normalized; the rest stay with the local clone", async () => {
    const args = [
      "--dep",
      "2",
      "--shallow-since=2020-01-01",
      "--shallow-exclude",
      "old",
      "--no-tags",
      "-4",
      "--server-option=trace",
      "-o",
      "upstream",
      "--branch",
      "main",
      "--single-branch",
      "-qn",
    ];
    await injector.executeWithSecret(
      {
        type: "git",
        operation: "clone",
        repository: "https://8.8.8.8/org/repo.git",
        args,
        working_directory: join(tmpdir(), "harpoc-clone-dest"),
      },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
    );
    const calls = spawnMock.mock.calls as SpawnCall[];
    const [, fetchArgs] = calls[1] as SpawnCall;
    expect(fetchArgs.slice(fetchArgs.indexOf("fetch"))).toEqual([
      "fetch",
      "--quiet",
      "--no-write-fetch-head",
      "--depth=2",
      "--shallow-since=2020-01-01",
      "--shallow-exclude=old",
      "--no-tags",
      "--ipv4",
      "--server-option=trace",
      "--",
      "https://8.8.8.8/org/repo.git",
      "+refs/heads/*:refs/heads/*",
    ]);
    const [, cloneArgs] = calls[2] as SpawnCall;
    expect(cloneArgs.slice(cloneArgs.indexOf("clone") + 1, cloneArgs.indexOf("--"))).toEqual(args);
  });

  it.each([
    {
      remote: "a symref HEAD",
      listing: `ref: refs/heads/trunk\tHEAD\n${"a".repeat(40)}\tHEAD\n`,
      fetchHead: "ref: refs/heads/trunk\n",
      cloneHead: "ref: refs/heads/trunk\n",
      sha256: false,
      extraRefspec: [],
    },
    {
      remote: "a sha256 repository",
      listing: `ref: refs/heads/main\tHEAD\n${"b".repeat(64)}\tHEAD\n`,
      fetchHead: "ref: refs/heads/main\n",
      cloneHead: "ref: refs/heads/main\n",
      sha256: true,
      extraRefspec: [],
    },
    {
      remote: "a detached HEAD",
      listing: `${"c".repeat(40)}\tHEAD\n`,
      fetchHead: "ref: refs/heads/master\n",
      cloneHead: `${"c".repeat(40)}\n`,
      sha256: false,
      extraRefspec: ["+HEAD:refs/harpoc/remote-head"],
    },
    {
      remote: "an empty repository",
      listing: "",
      fetchHead: "ref: refs/heads/master\n",
      cloneHead: "ref: refs/heads/master\n",
      sha256: false,
      extraRefspec: [],
    },
    // A symref that is no well-formed refname is not written into the relay;
    // the advertised oid is taken as a detached HEAD instead.
    {
      remote: "a HEAD symref that is no well-formed refname",
      listing: `ref: refs/heads/../../x\tHEAD\n${"d".repeat(40)}\tHEAD\n`,
      fetchHead: "ref: refs/heads/master\n",
      cloneHead: `${"d".repeat(40)}\n`,
      sha256: false,
      extraRefspec: ["+HEAD:refs/harpoc/remote-head"],
    },
  ])(
    "the relay follows $remote as ls-remote reports it",
    async ({ listing, fetchHead, cloneHead, sha256, extraRefspec }) => {
      const seen: {
        lsRelay?: string;
        fetchRelay?: string;
        fetchHead?: string;
        config?: string;
        cloneHead?: string;
      } = {};
      spawnMock.mockImplementation((_cmd, args) => {
        const sub = gitSubcommand(args);
        if (sub === "ls-remote") {
          seen.lsRelay = gitDirArg(args).slice("--git-dir=".length);
          return Promise.resolve({ ...OK_STEP, stdout: listing });
        }
        if (sub === "fetch") {
          seen.fetchRelay = gitDirArg(args).slice("--git-dir=".length);
          seen.fetchHead = readFileSync(join(seen.fetchRelay, "HEAD"), "utf8");
          seen.config = readFileSync(join(seen.fetchRelay, "config"), "utf8");
          expect(args.slice(args.indexOf("--") + 2)).toEqual([
            "+refs/heads/*:refs/heads/*",
            "+refs/tags/*:refs/tags/*",
            ...extraRefspec,
          ]);
        }
        if (sub === "clone") {
          seen.cloneHead = readFileSync(join(seen.fetchRelay as string, "HEAD"), "utf8");
        }
        return Promise.resolve(OK_STEP);
      });
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "clone",
          repository: "https://8.8.8.8/org/repo.git",
          working_directory: join(tmpdir(), "harpoc-clone-dest"),
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      );
      expect(seen.fetchHead).toBe(fetchHead);
      expect(seen.cloneHead).toBe(cloneHead);
      expect(seen.config?.includes("objectFormat = sha256")).toBe(sha256);
      expect(seen.fetchRelay === seen.lsRelay).toBe(!sha256);
      expect(existsSync(seen.lsRelay as string)).toBe(false);
      expect(existsSync(seen.fetchRelay as string)).toBe(false);
    },
  );

  it("a pull's one credential-bearing step fetches the remote's HEAD into the relay; the final pull reads the relay without the credential", async () => {
    const wd = initRepo();
    relayWithRealProbes();
    try {
      const result = await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: "https://8.8.8.8/org/repo.git",
          args: ["--ff-only"],
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      );

      expect(result.exit_code).toBe(0);
      const calls = spawnMock.mock.calls as SpawnCall[];
      expect(calls.map(([, a]) => gitSubcommand(a))).toEqual([
        "rev-parse",
        "config",
        "rev-parse",
        "for-each-ref",
        "fetch",
        "config",
        "config",
        "pull",
      ]);
      const [, fetchArgs, fetchOpts] = calls[4] as SpawnCall;
      expect(fetchArgs).toEqual([
        "-c",
        "http.followRedirects=false",
        ...FORCED,
        expect.stringMatching(/^--git-dir=.+harpoc-git-relay-/),
        "fetch",
        "--quiet",
        "--no-write-fetch-head",
        "--",
        "https://8.8.8.8/org/repo.git",
        "+HEAD:refs/heads/harpoc-relay",
      ]);
      const relay = gitDirArg(fetchArgs).slice("--git-dir=".length);
      expect(fetchOpts.cwd).toBe(relay);
      expect(fetchOpts.env.HARPOC_GIT_PASSWORD).toBe(GIT_TOKEN);

      const [, pullArgs, pullOpts] = calls[7] as SpawnCall;
      expect(pullArgs).toEqual([
        ...FORCED,
        // The credential-free local hop speaks no transport but file.
        ...localStepWords(NULL_GIT_CONFIG),
        "-c",
        `url.${relay.replace(/\\/g, "/")}.insteadOf=https://8.8.8.8/org/repo.git`,
        `--work-tree=${realpathSync.native(wd)}`,
        "pull",
        "--no-recurse-submodules",
        "--upload-pack=git-upload-pack",
        "--ff-only",
        "--",
        "https://8.8.8.8/org/repo.git",
      ]);
      for (const [, , opts] of [
        calls[0],
        calls[1],
        calls[2],
        calls[3],
        calls[5],
        calls[6],
        calls[7],
      ] as SpawnCall[]) {
        expect(opts.cwd).toBe(realpathSync.native(wd));
        expect(opts.env.GIT_ASKPASS).toBe("");
        expect(opts.env.HARPOC_GIT_PASSWORD).toBeUndefined();
        expect(opts.env.HARPOC_GIT_USERNAME).toBeUndefined();
      }
      expect(pullOpts.env.GIT_TERMINAL_PROMPT).toBe("0");
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("the relay is vault-written — its own config, the caller's objects as an alternate, the caller's refs as tips — and gone after the call", async () => {
    const wd = initRepo();
    execFileSync(GIT as string, ["-C", wd, "commit", "-q", "--allow-empty", "-m", "tip"], {
      env: {
        ...process.env,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: NULL_GIT_CONFIG,
        GIT_AUTHOR_NAME: "t",
        GIT_AUTHOR_EMAIL: "t@example.com",
        GIT_COMMITTER_NAME: "t",
        GIT_COMMITTER_EMAIL: "t@example.com",
      },
      timeout: GIT_DEADLINE_MS,
      killSignal: "SIGKILL",
    });
    const tip = execFileSync(GIT as string, ["-C", wd, "rev-parse", "HEAD"], {
      encoding: "utf8",
      timeout: GIT_DEADLINE_MS,
      killSignal: "SIGKILL",
    }).trim();
    let relay = "";
    let seen: { config: string; alternates: string; packedRefs: string; head: string } | null =
      null;
    spawnMock.mockImplementation((cmd, args, opts) => {
      if (gitSubcommand(args) === "fetch") {
        relay = (args.find((a) => a.startsWith("--git-dir=")) as string).slice(10);
        seen = {
          config: readFileSync(join(relay, "config"), "utf8"),
          alternates: readFileSync(join(relay, "objects", "info", "alternates"), "utf8"),
          packedRefs: readFileSync(join(relay, "packed-refs"), "utf8"),
          head: readFileSync(join(relay, "HEAD"), "utf8"),
        };
        return Promise.resolve(OK_STEP);
      }
      if (gitSubcommand(args) === "pull") return Promise.resolve(OK_STEP);
      return realSpawnCaptured(cmd, args, opts);
    });
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: "https://8.8.8.8/org/repo.git",
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      );
      expect(seen).not.toBeNull();
      const files = seen as unknown as {
        config: string;
        alternates: string;
        packedRefs: string;
        head: string;
      };
      expect(files.config).toBe(
        [
          "[core]",
          "\trepositoryformatversion = 0",
          "\tbare = true",
          "\talternateRefsCommand = : no alternate refs",
          "[push]",
          "\tdefault = current",
          "[gc]",
          "\tauto = 0",
          "[maintenance]",
          "\tauto = false",
          "",
        ].join("\n"),
      );
      expect(realpathSync.native(files.alternates.trim())).toBe(
        realpathSync.native(join(wd, ".git", "objects")),
      );
      expect(files.packedRefs).toMatch(new RegExp(`^${tip} refs/harpoc/local/heads/`));
      expect(files.head).toBe("ref: refs/heads/harpoc-relay\n");
      expect(existsSync(relay)).toBe(false);
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("the pull options that shape the fetch reach the network step too, normalized; the rest stay with the local pull", async () => {
    const wd = initRepo();
    relayWithRealProbes();
    const args = [
      "--tags",
      // A separate value would be a positional, which a pull refuses.
      "--depth=3",
      "-4",
      "--rebase",
      "-Xtheirs",
      "--shallow-since=2020-01-01",
    ];
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: "https://8.8.8.8/org/repo.git",
          args,
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      );
      const calls = spawnMock.mock.calls as SpawnCall[];
      const [, fetchArgs] = calls.find(([, a]) => gitSubcommand(a) === "fetch") as SpawnCall;
      const fetchTail = fetchArgs.slice(fetchArgs.indexOf("fetch"));
      expect(fetchTail).toEqual([
        "fetch",
        "--quiet",
        "--no-write-fetch-head",
        "--tags",
        "--depth=3",
        "--ipv4",
        "--shallow-since=2020-01-01",
        "--",
        "https://8.8.8.8/org/repo.git",
        "+HEAD:refs/heads/harpoc-relay",
      ]);
      const [, pullArgs] = calls.find(([, a]) => gitSubcommand(a) === "pull") as SpawnCall;
      expect(pullArgs.slice(pullArgs.indexOf("pull"))).toEqual([
        "pull",
        "--no-recurse-submodules",
        "--upload-pack=git-upload-pack",
        ...args,
        "--",
        "https://8.8.8.8/org/repo.git",
      ]);
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it.each([
    ["-rt", false],
    ["-t", true],
  ])("pull %s forwards --tags to the network fetch: %s", async (arg, forwarded) => {
    const wd = initRepo();
    relayWithRealProbes();
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: "https://8.8.8.8/org/repo.git",
          args: [arg as string],
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      );
      const calls = spawnMock.mock.calls as SpawnCall[];
      const [, fetchArgs] = calls.find(([, a]) => gitSubcommand(a) === "fetch") as SpawnCall;
      expect(fetchArgs.slice(fetchArgs.indexOf("fetch")).includes("--tags")).toBe(forwarded);
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("skips a 1-2 char username in the redaction set (would shred output)", async () => {
    const action: GitAction = {
      type: "git",
      operation: "clone",
      repository: "https://8.8.8.8/org/repo.git",
    };
    await injector.executeWithSecret(
      action,
      new Uint8Array(Buffer.from(`${SHORT_USERNAME}:${GIT_TOKEN}`)),
      policy({
        command_allowlist: [GIT as string],
        url_allowlist: ["https://8.8.8.8/*"],
      }),
      undefined,
    );

    const [, , opts] = vi.mocked(spawnCaptured).mock.calls[1] as SpawnCall;
    expectAbsent(opts.redact, SHORT_USERNAME);
    expect(opts.redact).toContain(GIT_TOKEN);
  });

  it("redacts a username at the shared floor (MIN_REDACTABLE_FRAGMENT)", async () => {
    const action: GitAction = {
      type: "git",
      operation: "clone",
      repository: "https://8.8.8.8/org/repo.git",
    };
    await injector.executeWithSecret(
      action,
      new Uint8Array(Buffer.from(`${THREE_LETTER_USERNAME}:${GIT_TOKEN}`)),
      policy({
        command_allowlist: [GIT as string],
        url_allowlist: ["https://8.8.8.8/*"],
      }),
      undefined,
    );

    const [, , opts] = vi.mocked(spawnCaptured).mock.calls[1] as SpawnCall;
    expect(opts.redact).toContain(GIT_TOKEN);
    expect(opts.redact).toContain(THREE_LETTER_USERNAME);
  });

  async function cloneWith(stored: string): Promise<SpawnCall[]> {
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: "https://8.8.8.8/org/repo.git" },
      new Uint8Array(Buffer.from(stored)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
    );
    return spawnMock.mock.calls as SpawnCall[];
  }

  it.each([
    ["a user:password credential", `${GIT_USERNAME}:${GIT_TOKEN}`, `${GIT_USERNAME}:${GIT_TOKEN}`],
    ["a bare token", GIT_TOKEN, `x-access-token:${GIT_TOKEN}`],
  ])(
    "the redaction list holds the joined user:password form an HTTP Basic header encodes: %s",
    async (_title, stored, joined) => {
      const [, , fetchOpts] = (await cloneWith(stored))[1] as SpawnCall;
      expect((fetchOpts.redact ?? []).includes(joined)).toBe(true);
    },
  );

  it.each([
    [0, "ci-bot"],
    [1, "deploy7"],
    [2, GIT_USERNAME],
  ])(
    "a Basic header of the credential is redacted whole (a user name of length %i mod 3)",
    async (residue, user) => {
      expect(user.length % 3).toBe(residue);
      const [, , fetchOpts] = (await cloneWith(`${user}:${GIT_TOKEN}`))[1] as SpawnCall;
      const basic = Buffer.from(`${user}:${GIT_TOKEN}`).toString("base64");
      expect(
        redactCaptured(`Authorization: Basic ${basic}`, fetchOpts.redact) ===
          "Authorization: Basic [REDACTED]",
      ).toBe(true);
    },
  );

  it.each([
    [0, "ci-bot"],
    [1, "deploy7"],
    [2, GIT_USERNAME],
  ])(
    "a Basic header of the credential in the clone's returned listing, redacted by the parse list and then the full list, is redacted whole (a user name of length %i mod 3)",
    async (residue, user) => {
      expect(user.length % 3).toBe(residue);
      const calls = await cloneWith(`${user}:${GIT_TOKEN}`);
      const [, , listOpts] = calls[0] as SpawnCall;
      const [, , fetchOpts] = calls[1] as SpawnCall;
      const basic = Buffer.from(`${user}:${GIT_TOKEN}`).toString("base64");
      expect(
        redactCaptured(
          redactCaptured(`Authorization: Basic ${basic}`, listOpts.redact),
          fetchOpts.redact,
        ) === "Authorization: Basic [REDACTED]",
      ).toBe(true);
    },
  );

  it.each([
    [
      "a token in the user half beside the placeholder password",
      `${FINE_GRAINED_TOKEN}:x-oauth-basic`,
      (list: string[]) => list.includes(FINE_GRAINED_TOKEN),
    ],
    [
      "a token in the user half beside an empty password",
      `${FINE_GRAINED_TOKEN}:`,
      (list: string[]) => list.includes(FINE_GRAINED_TOKEN),
    ],
    [
      "a bare token",
      GIT_TOKEN,
      (list: string[]) =>
        JSON.stringify(list) === JSON.stringify([`x-access-token:${GIT_TOKEN}`, GIT_TOKEN]),
    ],
  ])(
    "the clone's ls-remote is parsed with the token redacted wherever the stored shape puts it: %s",
    async (_title, stored, holds) => {
      const [, , listOpts] = (await cloneWith(stored))[0] as SpawnCall;
      expect(holds(listOpts.redact ?? [])).toBe(true);
    },
  );

  it("the clone's ls-remote parse list holds no user half under the shared floor beside the placeholder password (MIN_REDACTABLE_FRAGMENT)", async () => {
    const [, , listOpts] = (await cloneWith(`${SHORT_USERNAME}:x-oauth-basic`))[0] as SpawnCall;
    expectAbsent(listOpts.redact, SHORT_USERNAME);
  });

  it("a successful but truncated ls-remote listing is parsed from the seam's copy: the relay's HEAD at the fetch names the default branch that carries the credential's user name", async () => {
    let headAtFetch: string | undefined;
    spawnMock.mockImplementation((_cmd, args) => {
      const sub = gitSubcommand(args);
      if (sub === "ls-remote") {
        return Promise.resolve({
          ...OK_STEP,
          truncated: true,
          stdout: `ref: refs/heads/${GIT_USERNAME}-main\tHEAD\n${"e".repeat(40)}\tHEAD\n`,
        });
      }
      if (sub === "fetch") {
        const relay = (args.find((a) => a.startsWith("--git-dir=")) as string).slice(
          "--git-dir=".length,
        );
        headAtFetch = readFileSync(join(relay, "HEAD"), "utf8");
      }
      return Promise.resolve(OK_STEP);
    });
    const result = await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: "https://8.8.8.8/org/repo.git" },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
    );
    expect(result.exit_code).toBe(0);
    expectAbsent(JSON.stringify(result), GIT_USERNAME);
    expect(headAtFetch === `ref: refs/heads/${GIT_USERNAME}-main\n`).toBe(true);
  });

  type SeamCall = [string, string[], SpawnCall[2] & { redactFailed?: string[] }];
  const FULL_LIST = JSON.stringify([`${GIT_USERNAME}:${GIT_TOKEN}`, GIT_TOKEN, GIT_USERNAME]);

  it("the clone's ls-remote, a parse step, hands the seam its parse list and, for a run that fails, the full list; the fetch and the clone hand no second list", async () => {
    const calls = await cloneWith(`${GIT_USERNAME}:${GIT_TOKEN}`);
    const [, , listOpts] = calls[0] as SeamCall;
    const [, , fetchOpts] = calls[1] as SeamCall;
    const [, , cloneOpts] = calls[2] as SeamCall;
    expect(
      JSON.stringify(listOpts.redact) ===
        JSON.stringify([`${GIT_USERNAME}:${GIT_TOKEN}`, GIT_TOKEN]),
    ).toBe(true);
    expect(JSON.stringify(listOpts.redactFailed) === FULL_LIST).toBe(true);
    expect(JSON.stringify(fetchOpts.redact) === FULL_LIST).toBe(true);
    expect("redactFailed" in fetchOpts).toBe(false);
    expect(JSON.stringify(cloneOpts.redact) === FULL_LIST).toBe(true);
    expect("redactFailed" in cloneOpts).toBe(false);
  });

  it("every working-tree probe of a push hands the seam no list for a run that succeeds and the full list for one that fails; the network step hands no second list", async () => {
    const wd = initRepo();
    relayWithRealProbes();
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "push",
          repository: "https://8.8.8.8/org/repo.git",
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      );
      const calls = spawnMock.mock.calls as SeamCall[];
      expect(
        calls.map(([, args, opts]) => [
          gitSubcommand(args),
          (opts.redact ?? []).length === 0 ? "none" : "list",
          !("redactFailed" in opts)
            ? "none"
            : JSON.stringify(opts.redactFailed) === FULL_LIST
              ? "list"
              : "other",
        ]),
      ).toEqual([
        ["rev-parse", "none", "list"],
        ["config", "none", "list"],
        ["symbolic-ref", "none", "list"],
        ["for-each-ref", "none", "list"],
        ["push", "list", "none"],
      ]);
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("a failed working-tree probe that the seam returned redacted keeps its flag: the row is sanitized", async () => {
    const wd = initRepo();
    spawnMock.mockImplementation((cmd, args, opts) => {
      const sub = gitSubcommand(args);
      if (sub === "for-each-ref") {
        return Promise.resolve({
          ...OK_STEP,
          exit_code: 128,
          stderr: "fatal: [REDACTED]\n",
          redacted: true,
        });
      }
      return sub === "push" ? Promise.resolve(OK_STEP) : realSpawnCaptured(cmd, args, opts);
    });
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    try {
      const result = await audited.executeWithSecret(
        {
          type: "git",
          operation: "push",
          repository: "https://8.8.8.8/org/repo.git",
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
        "secret-1",
      );
      expect(result.exit_code).toBe(128);
      expect(result.stderr).toBe("fatal: [REDACTED]\n");
      const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
      expect(row.detail.sanitized).toBe(true);
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });
});

// Target control for Git-over-HTTPS must survive past the initially supplied
// URL string. git asks askpass for whatever host it ends up talking to (after a
// 3xx, or for a submodule URL the cloned repo chose), so the credential is bound
// to the validated host and redirect following is turned off.
describeGit("GitInjector HTTPS target control beyond the URL string", () => {
  const injector = new GitInjector(null);
  const spawnMock = vi.mocked(spawnCaptured);

  const REPO = "https://8.8.8.8/org/repo.git";
  const CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

  function httpsPolicy(): InjectionPolicy {
    return policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] });
  }

  /** Run the vault-authored askpass helper the way its launcher does. */
  function askpass(env: Record<string, string>, prompt: string): { out: string; status: number } {
    const helper = join(dirname(env.GIT_ASKPASS as string), "askpass.mjs");
    const r = spawnSync(process.execPath, [helper, prompt], {
      env,
      encoding: "utf8",
      timeout: 30_000,
      killSignal: "SIGKILL",
    });
    if (r.error !== undefined) throw r.error;
    return { out: r.stdout ?? "", status: r.status ?? -1 };
  }

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_STEP);
  });

  it("forces http.followRedirects=false ahead of the subcommand", async () => {
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
    );
    // Both credential-bearing steps of the clone (ls-remote, fetch) carry it.
    for (const [, args] of (spawnMock.mock.calls as SpawnCall[]).slice(0, 2)) {
      expect(args.slice(0, 2)).toEqual(["-c", "http.followRedirects=false"]);
      // The forced config must precede the subcommand or git ignores it.
      expect(args.indexOf(gitSubcommand(args) as string)).toBeGreaterThan(
        args.indexOf("http.followRedirects=false"),
      );
    }
  });

  it("pins a stored git CA through vault-authored config, on a 0600 file that is removed after the call", async () => {
    let caPathSeen: string | undefined;
    let caContent: string | undefined;
    let caMode: number | undefined;
    spawnMock.mockImplementationOnce(async (_cmd: string, args: string[]) => {
      const at = args.indexOf("-c", 2);
      caPathSeen = args[at + 1]?.replace(/^http\.sslCAInfo=/, "");
      if (caPathSeen) {
        caContent = readFileSync(caPathSeen, "utf8");
        caMode = statSync(caPathSeen).mode & 0o777;
      }
      return OK_STEP;
    });

    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      { git: { ca_pem: CA_PEM } },
    );

    const caConfig = [
      "-c",
      "http.followRedirects=false",
      "-c",
      `http.sslCAInfo=${caPathSeen}`,
      "-c",
      "http.schannelUseSSLCAInfo=true",
      ...(process.platform === "win32"
        ? ["-c", "http.sslBackend=schannel", "-c", "http.schannelCheckRevoke=best-effort"]
        : []),
    ];
    // Both credential-bearing steps of the clone (ls-remote, fetch) carry the pin.
    for (const [, args] of (spawnMock.mock.calls as SpawnCall[]).slice(0, 2)) {
      expect(args.slice(0, caConfig.length)).toEqual(caConfig);
      expect(args.slice(caConfig.length, caConfig.length + 8)).toEqual(FORCED);
      expect(args[GIT_DIR_ARG_INDEX + caConfig.length - 2]).toMatch(/^--git-dir=/);
      expect(args.indexOf(gitSubcommand(args) as string)).toBe(
        GIT_DIR_ARG_INDEX + caConfig.length - 1,
      );
    }
    expect(caContent).toBe(CA_PEM);
    if (process.platform !== "win32") expect(caMode).toBe(0o600);
    expect(existsSync(caPathSeen as string)).toBe(false);
  });

  it("adds no CA config when the connection config has no git group", async () => {
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      { database: { tls_mode: "require" } },
    );
    const calls = spawnMock.mock.calls as SpawnCall[];
    expect(calls.length).toBeGreaterThan(1);
    expect(calls.every(([, a]) => !a.join(" ").includes("sslCAInfo"))).toBe(true);
    for (const [, args] of calls.slice(0, 2)) {
      expect(args[GIT_DIR_ARG_INDEX]).toMatch(/^--git-dir=/);
      expect(args.indexOf(gitSubcommand(args) as string)).toBe(GIT_DIR_ARG_INDEX + 1);
    }
  });

  it("leaves the TLS backend to the host's git when no CA is pinned", async () => {
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
    );
    const [, args] = spawnMock.mock.calls[0] as SpawnCall;
    expect(args.join(" ")).not.toContain("http.sslBackend=");
    expect(args.join(" ")).not.toContain("http.schannelCheckRevoke=");
  });

  it("forces core.hooksPath to an empty vault-authored directory that exists only for the run", async () => {
    let hooksDir: string | undefined;
    let entriesAtSpawn: string[] | undefined;
    const seenDirs = new Set<string>();
    // Every step of the clone — ls-remote, fetch, the local clone — carries it.
    spawnMock.mockImplementation(async (_cmd: string, args: string[]) => {
      const at = args.findIndex((a) => a.startsWith("core.hooksPath="));
      hooksDir = args[at]?.slice("core.hooksPath=".length);
      expect(args[at - 1]).toBe("-c");
      expect(at).toBeLessThan(args.indexOf(gitSubcommand(args) as string));
      if (hooksDir) {
        seenDirs.add(hooksDir);
        entriesAtSpawn = readdirSync(hooksDir);
      }
      return OK_STEP;
    });

    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
    );

    expect(spawnMock).toHaveBeenCalledTimes(3);
    expect(seenDirs.size).toBe(1);
    expect(hooksDir).toBeDefined();
    expect(entriesAtSpawn).toEqual([]);
    expect(existsSync(hooksDir as string)).toBe(false);
  });

  it("every step of a pull into a caller-supplied working tree carries the forced hooksPath", async () => {
    const wd = initRepo();
    relayWithRealProbes();
    try {
      await injector.executeWithSecret(
        {
          type: "git",
          operation: "pull",
          repository: REPO,
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        httpsPolicy(),
        undefined,
      );
      const calls = spawnMock.mock.calls as SpawnCall[];
      expect(calls).toHaveLength(8);
      for (const [, args] of calls) {
        const at = args.findIndex((a) => a.startsWith("core.hooksPath="));
        expect(at).toBeGreaterThan(0);
        expect(args[at - 1]).toBe("-c");
        expect(at).toBeLessThan(args.indexOf(gitSubcommand(args) as string));
      }
      expect((calls[7] as SpawnCall)[2].cwd).toBe(realpathSync.native(wd));
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("marks the audited result row ca_pinned when a stored CA is pinned", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      { git: { ca_pem: CA_PEM } },
      "secret-1",
    );
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ transport: "https", ca_pinned: true }),
      }),
    );
  });

  it("marks the audited spawn-refusal row ca_pinned too", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.networkIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        { type: "git", operation: "clone", repository: REPO },
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        httpsPolicy(),
        { git: { ca_pem: CA_PEM } },
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
          ca_pinned: true,
        }),
      }),
    );
  });

  it("marks the audited result row sanitized when the spawn seam redacted output", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, redacted: true });
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ transport: "https", sanitized: true });
  });

  it("leaves sanitized out of the row entirely when nothing was redacted", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("sanitized" in row.detail).toBe(false);
    expect("descendant_sweep" in row.detail).toBe(false);
  });

  it("carries the descendant sweep's outcome onto the https row of a timed-out spawn", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_STEP,
      exit_code: null,
      timed_out: true,
      signal: "SIGKILL",
      descendant_sweep: { killed: 0, failed: true },
    });
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      transport: "https",
      exit_code: null,
      descendant_sweep: { killed: 0, failed: true },
    });
  });

  it("carries the spawn tier onto the https row as tree_kill", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, tree_kill: "job" });
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ transport: "https", tree_kill: "job" });
  });

  it("writes no tree_kill key on the https row when the result carries none (POSIX)", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("tree_kill" in row.detail).toBe(false);
  });

  it("threads the policy's strict_tree_exit into the https spawn seam and onto the row", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, tree_kill: "job", strict_tree_exit: true });
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      { ...httpsPolicy(), strict_tree_exit: true },
      undefined,
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).toMatchObject({ strictTreeExit: true });
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      transport: "https",
      tree_kill: "job",
      strict_tree_exit: true,
    });
  });

  it("writes no strict_tree_exit key on the https row when the result carries none", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).not.toHaveProperty("strictTreeExit", true);
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("strict_tree_exit" in row.detail).toBe(false);
  });

  it("binds the credential to the validated origin", async () => {
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
    );
    const [, , opts] = spawnMock.mock.calls[0] as SpawnCall;
    expect(opts.env.HARPOC_GIT_ORIGIN).toBe("https://8.8.8.8");
  });

  it("the askpass helper answers for the validated host and refuses any other", async () => {
    let captured: Record<string, string> | undefined;
    let answered: { out: string; status: number } | undefined;
    let refused: { out: string; status: number } | undefined;
    let refusedNoUrl: { out: string; status: number } | undefined;

    // The launcher only exists for the duration of the spawn, so exercise it here —
    // in the credential-bearing steps; the clone's local step carries no askpass.
    spawnMock.mockImplementation((_cmd, _args, opts) => {
      if (!(opts as { env: Record<string, string> }).env.GIT_ASKPASS) {
        return Promise.resolve(OK_STEP);
      }
      captured = (opts as { env: Record<string, string> }).env;
      answered = askpass(captured, `Password for 'https://${GIT_USERNAME}@8.8.8.8': `);
      refused = askpass(captured, "Password for 'https://8.8.8.8.attacker.tld/leak': ");
      refusedNoUrl = askpass(captured, "Password: ");
      return Promise.resolve(OK_STEP);
    });

    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
    );

    expect(answered?.out.trim()).toBe(GIT_TOKEN);
    expect(answered?.status).toBe(0);
    // A redirect or submodule target must get nothing, and the helper must fail.
    expectAbsent(refused?.out, GIT_TOKEN);
    expect(refused?.out.trim()).toBe("");
    expect(refused?.status).toBe(1);
    // Fail closed when the prompt names no recognizable URL.
    expect(refusedNoUrl?.out.trim()).toBe("");
    expect(refusedNoUrl?.status).toBe(1);
  });

  it("answers the username prompt for the validated host too", async () => {
    let answered: { out: string; status: number } | undefined;
    spawnMock.mockImplementation((_cmd, _args, opts) => {
      if (!(opts as { env: Record<string, string> }).env.GIT_ASKPASS) {
        return Promise.resolve(OK_STEP);
      }
      answered = askpass(
        (opts as { env: Record<string, string> }).env,
        "Username for 'https://8.8.8.8': ",
      );
      return Promise.resolve(OK_STEP);
    });
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository: REPO },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      httpsPolicy(),
      undefined,
    );
    expect(answered?.out.trim()).toBe(GIT_USERNAME);
  });

  it.each(["--recurse-submodules", "--recursive", "--recurse-sub"])(
    "refuses %s — submodule URLs come from the repository, not the vault",
    async (arg) => {
      await expect(
        injector.executeWithSecret(
          { type: "git", operation: "clone", repository: REPO, args: [arg] },
          new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
          httpsPolicy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
      expect(spawnMock).toHaveBeenCalledTimes(0);
    },
  );

  const CALLER_SPELLING = "HTTPS://8.8.8.8:443/org/./repo.git";
  const JUDGED_URL = "https://8.8.8.8/org/repo.git";

  it.each([
    { operation: "clone", tree: false, steps: ["ls-remote", "fetch", "clone"] },
    { operation: "ls-remote", tree: false, steps: ["ls-remote"] },
    {
      operation: "pull",
      tree: true,
      steps: [
        "rev-parse",
        "config",
        "rev-parse",
        "for-each-ref",
        "fetch",
        "config",
        "config",
        "pull",
      ],
    },
    {
      operation: "push",
      tree: true,
      steps: ["rev-parse", "config", "symbolic-ref", "for-each-ref", "push"],
    },
    {
      operation: "fetch",
      tree: true,
      steps: [
        "rev-parse",
        "config",
        "config",
        "for-each-ref",
        "fetch",
        "config",
        "config",
        "fetch",
      ],
    },
  ] as const)(
    "$operation: the credential-bearing step is handed the URL the vault judged; every other step keeps the caller's spelling",
    async ({ operation, tree, steps }) => {
      const wd = tree ? initRepo() : undefined;
      try {
        if (wd !== undefined) {
          if (operation === "fetch") {
            execFileSync(GIT as string, ["-C", wd, "remote", "add", "origin", CALLER_SPELLING], {
              env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: NULL_GIT_CONFIG },
              stdio: ["ignore", "pipe", "pipe"],
              timeout: 20_000,
            });
          }
          relayWithRealProbes();
        }
        const result = await injector.executeWithSecret(
          {
            type: "git",
            operation,
            repository: CALLER_SPELLING,
            ...(wd !== undefined ? { working_directory: wd } : {}),
          },
          new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
          httpsPolicy(),
          undefined,
        );
        expect(result.exit_code).toBe(0);
        const calls = spawnMock.mock.calls as SpawnCall[];
        expect(calls.map(([, a]) => gitSubcommand(a))).toEqual(steps);
        const network = calls.filter(([, , o]) => Boolean(o.env.GIT_ASKPASS));
        expect(network).toHaveLength(operation === "clone" ? 2 : 1);
        for (const [, args] of network) {
          expect(args[args.indexOf("--") + 1] === JUDGED_URL).toBe(true);
        }
        const hops = calls.filter(([, a, o]) => !o.env.GIT_ASKPASS && a.includes("--"));
        expect(hops).toHaveLength(operation === "push" || operation === "ls-remote" ? 0 : 1);
        for (const [, args] of hops) {
          const rewrite = args.find((a) => /^url\..+\.insteadOf=/.test(a)) as string;
          expect(
            rewrite.slice(rewrite.indexOf(".insteadOf=") + ".insteadOf=".length) ===
              CALLER_SPELLING,
          ).toBe(true);
          expect(args[args.indexOf("--") + 1] === CALLER_SPELLING).toBe(true);
        }
        if (operation === "fetch") {
          const [, lookup] = calls.find(
            ([, a]) => gitSubcommand(a) === "config" && !a.includes("extensions.refStorage"),
          ) as SpawnCall;
          expect(lookup.at(-1) === CALLER_SPELLING).toBe(true);
        }
      } finally {
        if (wd !== undefined) {
          rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        }
      }
    },
  );
});

describeGitSsh("GitInjector SSH transport hardening (git + ssh resolvable)", () => {
  const injector = new GitInjector(null);
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_STEP);
  });

  it("wires GIT_SSH_COMMAND with the hardening args and the agent socket", async () => {
    const { privateKey: keyPem } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const config: ConnectionConfig = {
      ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
    };
    const action: GitAction = {
      type: "git",
      operation: "clone",
      repository: "git@github.com:org/repo.git",
    };

    const result = await injector.executeWithSecret(
      action,
      new Uint8Array(Buffer.from(keyPem)),
      policy({
        command_allowlist: [GIT as string],
        host_allowlist: ["github.com"],
      }),
      config,
    );

    expect(result.exit_code).toBe(0);
    const calls = spawnMock.mock.calls as SpawnCall[];
    // ls-remote and fetch run over the agent in the relay; the clone is made from it.
    expect(calls.map(([, a]) => gitSubcommand(a))).toEqual(["ls-remote", "fetch", "clone"]);
    const [, lsArgs] = calls[0] as SpawnCall;
    expect(lsArgs).toEqual([
      ...FORCED,
      expect.stringMatching(/^--git-dir=.+harpoc-git-relay-/),
      "ls-remote",
      "--symref",
      "--",
      "git@github.com:org/repo.git",
      "HEAD",
    ]);

    for (const [command, , opts] of calls.slice(0, 2)) {
      expect(command).toBe(GIT);
      const sshCommand = opts.env.GIT_SSH_COMMAND ?? "";
      expect(sshCommand).toContain("StrictHostKeyChecking=yes");
      expect(sshCommand).toMatch(/ -o '?GlobalKnownHostsFile="[^"]*global_known_hosts"'? /);
      expect(sshCommand).toContain("BatchMode=yes");
      expect(sshCommand).toContain("UserKnownHostsFile=");
      expect(sshCommand).toContain("IdentitiesOnly=yes");
      // IdentitiesOnly restricts ssh to file-backed identities — the vault-written
      // .pub must ride along in GIT_SSH_COMMAND or the agent key is never offered.
      expect(sshCommand).toMatch(/ -i "?[^"]*identity\.pub"?/);
      expect(opts.env.SSH_AUTH_SOCK).toBeTruthy();
      expect(opts.env.GIT_TERMINAL_PROMPT).toBe("0");
      expect(opts.redact).toContain(keyPem);
    }
    const [, cloneArgs, cloneOpts] = calls[2] as SpawnCall;
    expect(cloneArgs.slice(cloneArgs.indexOf("clone"))).toEqual([
      "clone",
      "--",
      "git@github.com:org/repo.git",
      `${realpathSync.native(process.cwd())}${sep}repo`,
    ]);
    expect(cloneOpts.env.SSH_AUTH_SOCK).toBeUndefined();
    expect(cloneOpts.env.GIT_SSH_COMMAND).toBeUndefined();

    // The private key reaches ssh only through the ephemeral agent socket.
    for (const [, args, opts] of calls) {
      expect(args.every((a) => !a.includes(PEM_ARMOR))).toBe(true);
      expect(Object.values(opts.env).length).toBeGreaterThan(0);
      expect(Object.values(opts.env).every((v) => !v.includes(PEM_ARMOR))).toBe(true);
    }
  });

  it("push: the network step is the forced config, --git-dir of the relay, the operation, the caller's options, `--`, then the repository, over the agent; the working-tree steps have no agent", async () => {
    const { privateKey: keyPem } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const wd = initRepo();
    relayWithRealProbes();
    try {
      const result = await injector.executeWithSecret(
        {
          type: "git",
          operation: "push",
          repository: "git@github.com:org/repo.git",
          args: ["--force-with-lease", "--follow-tags"],
          working_directory: wd,
        },
        new Uint8Array(Buffer.from(keyPem)),
        policy({
          command_allowlist: [GIT as string],
          host_allowlist: ["github.com"],
        }),
        { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
      );

      expect(result.exit_code).toBe(0);
      const calls = spawnMock.mock.calls as SpawnCall[];
      expect(calls.map(([, a]) => gitSubcommand(a))).toEqual([
        "rev-parse",
        "config",
        "symbolic-ref",
        "for-each-ref",
        "push",
      ]);
      const [command, args, opts] = calls[4] as SpawnCall;
      expect(command).toBe(GIT);
      expect(args).toEqual([
        ...FORCED,
        expect.stringMatching(/^--git-dir=.+harpoc-git-relay-/),
        "push",
        "--force-with-lease",
        "--follow-tags",
        "--",
        "git@github.com:org/repo.git",
      ]);
      expect(opts.env.GIT_SSH_COMMAND).toContain("IdentitiesOnly=yes");
      expect(opts.env.SSH_AUTH_SOCK).toBeTruthy();
      expect(opts.env.GIT_CONFIG_NOSYSTEM).toBe("1");
      expect(opts.env.GIT_CONFIG_GLOBAL).toBe(NULL_GIT_CONFIG);
      expect(Object.values(opts.env).every((v) => !v.includes(PEM_ARMOR))).toBe(true);
      for (const [, , localOpts] of calls.slice(0, 4)) {
        expect(localOpts.cwd).toBe(realpathSync.native(wd));
        expect(localOpts.env.SSH_AUTH_SOCK).toBeUndefined();
        expect(localOpts.env.GIT_SSH_COMMAND).toBeUndefined();
        expect(localOpts.env.GIT_CONFIG_NOSYSTEM).toBe("1");
        expect(localOpts.env.GIT_CONFIG_GLOBAL).toBe(NULL_GIT_CONFIG);
      }
    } finally {
      rmSync(wd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("hands git a built environment over SSH, not the vault's own", async () => {
    process.env.HARPOC_TEST_GIT_SSH_AMBIENT = "ambient-value";
    process.env.HARPOC_TEST_GIT_SSH_ALLOWED = "allowed-value";
    try {
      const { privateKey: keyPem } = generateKeyPairSync("rsa", {
        modulusLength: 2048,
        privateKeyEncoding: { type: "pkcs1", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      await injector.executeWithSecret(
        { type: "git", operation: "clone", repository: "git@github.com:org/repo.git" },
        new Uint8Array(Buffer.from(keyPem)),
        policy({
          command_allowlist: [GIT as string],
          host_allowlist: ["github.com"],
          env_allowlist: ["HARPOC_TEST_GIT_SSH_ALLOWED"],
        }),
        { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
      );

      const [, , opts] = spawnMock.mock.calls[0] as SpawnCall;
      expect(opts.env.HARPOC_TEST_GIT_SSH_AMBIENT).toBeUndefined();
      expect(opts.env.HARPOC_TEST_GIT_SSH_ALLOWED).toBe("allowed-value");

      const expected = new Set([
        "PATH",
        ...(process.platform === "win32" ? ["SystemRoot", "ProgramData"] : []),
        "SSH_AUTH_SOCK",
        "GIT_SSH_COMMAND",
        "GIT_TERMINAL_PROMPT",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_GLOBAL",
        "HARPOC_TEST_GIT_SSH_ALLOWED",
      ]);
      expect(Object.keys(opts.env).filter((k) => !expected.has(k))).toEqual([]);
    } finally {
      delete process.env.HARPOC_TEST_GIT_SSH_AMBIENT;
      delete process.env.HARPOC_TEST_GIT_SSH_ALLOWED;
    }
  });

  it("the SSH transport forces core.hooksPath as well, and removes the directory after the run", async () => {
    const { privateKey: keyPem } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    let hooksDir: string | undefined;
    let entriesAtSpawn: string[] | undefined;
    spawnMock.mockImplementationOnce(async (_cmd: string, args: string[]) => {
      hooksDir = args.find((a) => a.startsWith("core.hooksPath="))?.slice("core.hooksPath=".length);
      if (hooksDir) entriesAtSpawn = readdirSync(hooksDir);
      return OK_STEP;
    });

    await injector.executeWithSecret(
      {
        type: "git",
        operation: "clone",
        repository: "git@github.com:org/repo.git",
      },
      new Uint8Array(Buffer.from(keyPem)),
      policy({
        command_allowlist: [GIT as string],
        host_allowlist: ["github.com"],
      }),
      {
        ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
      },
    );

    expect(hooksDir).toBeDefined();
    expect(entriesAtSpawn).toEqual([]);
    expect(existsSync(hooksDir as string)).toBe(false);
  });

  it("normalizes GIT_SSH_COMMAND to forward-slash paths git's bundled sh can exec", async () => {
    const { privateKey: keyPem } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const config: ConnectionConfig = {
      ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
    };
    const action: GitAction = {
      type: "git",
      operation: "clone",
      repository: "git@github.com:org/repo.git",
    };

    await injector.executeWithSecret(
      action,
      new Uint8Array(Buffer.from(keyPem)),
      policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
      config,
    );

    const [, , opts] = spawnMock.mock.calls[0] as SpawnCall;
    const sshCommand = opts.env.GIT_SSH_COMMAND ?? "";
    // Git-for-Windows runs GIT_SSH_COMMAND through sh, which treats a backslash
    // as an escape: on win32 the real ssh binary and the temp identity /
    // known_hosts paths are backslashed and must be normalized or the command
    // fails to exec (harness-discovered). POSIX paths have none, so the
    // assertion holds on every platform and guards the win32 fix from regressing.
    expect(sshCommand).not.toContain("\\");
    expect(sshCommand).toContain("UserKnownHostsFile=");
    expect(sshCommand).toMatch(/ -i "?'?[^"']*identity\.pub'?"?/);
  });

  // The win32 forward-slash fix still broke for paths sh or
  // ssh re-split — sh word-splits unquoted whitespace and expands `$`/backtick
  // even inside double quotes, and ssh's readconf re-tokenizes the
  // UserKnownHostsFile VALUE on whitespace after sh has built the argv. Parts
  // are now single-quoted for sh, the known_hosts value additionally
  // double-quoted for readconf.
  it("single-quotes GIT_SSH_COMMAND parts sh would split or expand; known_hosts value stays readconf-quoted", async () => {
    const spaced = mkdtempSync(join(tmpdir(), "h $probe-"));
    const saved = overrideTempEnv(spaced);
    try {
      const { privateKey: keyPem } = generateKeyPairSync("rsa", {
        modulusLength: 2048,
        privateKeyEncoding: { type: "pkcs1", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      await injector.executeWithSecret(
        { type: "git", operation: "clone", repository: "git@github.com:org/repo.git" },
        new Uint8Array(Buffer.from(keyPem)),
        policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
        { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
      );

      const [, , opts] = spawnMock.mock.calls[0] as SpawnCall;
      const sshCommand = opts.env.GIT_SSH_COMMAND ?? "";
      const spacedFwd = spaced.replace(/\\/g, "/");

      // known_hosts part: single quotes for sh around a readconf-quoted value.
      const kh = /'UserKnownHostsFile="([^"]+)"'/.exec(sshCommand);
      expect(kh, sshCommand).toBeTruthy();
      expect((kh as RegExpExecArray)[1]).toContain(spacedFwd);
      // identity part: one single-quoted sh word after -i.
      const id = / -i '([^']+identity\.pub)'/.exec(sshCommand);
      expect(id, sshCommand).toBeTruthy();
      expect((id as RegExpExecArray)[1]).toContain(spacedFwd);
      // Nothing space-bearing or expandable survives outside single quotes.
      const outsideQuotes = sshCommand.replace(/'[^']*'/g, "");
      expect(outsideQuotes).not.toContain(spacedFwd);
      expect(outsideQuotes).not.toContain("$");
    } finally {
      restoreTempEnv(saved);
      rmSync(spaced, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  // Real-sh round trip: the composed string must split back into exactly the
  // intended argv under the same shell git uses. POSIX always has /bin/sh; on
  // Windows the Git-for-Windows sh is probed (attempt-and-skip when absent).
  it.skipIf(findRoundtripSh() === null)(
    "composes a GIT_SSH_COMMAND real sh splits back into the intended argv",
    async () => {
      const sh = findRoundtripSh() as string;
      const spaced = mkdtempSync(join(tmpdir(), "h $probe-"));
      const saved = overrideTempEnv(spaced);
      try {
        const { privateKey: keyPem } = generateKeyPairSync("rsa", {
          modulusLength: 2048,
          privateKeyEncoding: { type: "pkcs1", format: "pem" },
          publicKeyEncoding: { type: "spki", format: "pem" },
        });
        await injector.executeWithSecret(
          { type: "git", operation: "clone", repository: "git@github.com:org/repo.git" },
          new Uint8Array(Buffer.from(keyPem)),
          policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
          { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
        );

        const [, , opts] = spawnMock.mock.calls[0] as SpawnCall;
        const sshCommand = opts.env.GIT_SSH_COMMAND ?? "";
        const out = execFileSync(sh, ["-c", `printf '%s\n' ${sshCommand}`], {
          encoding: "utf8",
          timeout: 30_000,
          killSignal: "SIGKILL",
        });
        const words = out.split("\n").filter((l) => l.length > 0);
        const spacedFwd = spaced.replace(/\\/g, "/");

        // First word execs the ssh binary (forward-slashed on win32).
        expect(words[0]).toBe((SSH as string).replace(/\\/g, "/"));
        // The known_hosts option value survives as ONE argv element with its
        // readconf quotes intact, spaces and all.
        const khWord = words.find((w) => w.startsWith("UserKnownHostsFile="));
        expect(khWord, out).toMatch(/^UserKnownHostsFile="[^"]*known_hosts"$/);
        expect(khWord).toContain(spacedFwd);
        const globalWord = words.find((w) => w.startsWith("GlobalKnownHostsFile="));
        expect(globalWord, out).toMatch(/^GlobalKnownHostsFile="[^"]*global_known_hosts"$/);
        expect(globalWord).toContain(spacedFwd);
        // The identity path survives as ONE argv element right after -i.
        const iIdx = words.indexOf("-i");
        expect(iIdx).toBeGreaterThan(-1);
        expect(words[iIdx + 1]).toMatch(/identity\.pub$/);
        expect(words[iIdx + 1]).toContain(spacedFwd);
        // sh performed no $-expansion: the literal $probe survives.
        expect(words[iIdx + 1]).toContain("$probe");
        const khPath = /^UserKnownHostsFile="([^"]+)"$/.exec(khWord as string)?.[1] as string;
        const globalFile = /^GlobalKnownHostsFile="([^"]+)"$/.exec(
          globalWord as string,
        )?.[1] as string;
        const hardening = sshHardeningArgs(
          { file: khPath, globalFile },
          words[iIdx + 1] as string,
          120,
          false,
        );
        expect(words.slice(1, 5)).toEqual(["-o", "HostName=github.com", "-o", "User=git"]);
        expect(words.slice(5, 5 + hardening.length)).toEqual(hardening);
        expect(words).toHaveLength(5 + hardening.length);
      } finally {
        restoreTempEnv(saved);
        rmSync(spaced, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  it("backs the agent identity with a vault-written .pub, removed after the invocation", async () => {
    const { privateKey: keyPem } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    let identityPath = "";
    let identityContentAtSpawn = "";
    spawnMock.mockImplementation((_cmd, _args, opts) => {
      const sshCommand = (opts as { env?: Record<string, string> }).env?.GIT_SSH_COMMAND ?? "";
      // The clone's local step runs without ssh; the network steps carry it.
      if (sshCommand === "") return Promise.resolve(OK_STEP);
      // The identity path may be single-quoted for sh, double-quoted, or bare —
      // `toGitSshCommand` quotes only the parts that are not shell-neutral. A
      // CI runner's temp path contains `~` (C:\Users\RUNNER~1\...), so it IS
      // quoted there while a plain developer path is not: matching double
      // quotes alone captured the surrounding quotes as part of the filename
      // and read a path that does not exist.
      const m = / -i (?:"([^"]+)"|'((?:[^']|'\\'')+)'|(\S+))/.exec(sshCommand);
      const raw = (m?.[1] ?? m?.[2] ?? m?.[3]) as string;
      identityPath = raw.replaceAll("'\\''", "'");
      identityContentAtSpawn = readFileSync(identityPath, "utf8");
      return Promise.resolve(OK_STEP);
    });

    await injector.executeWithSecret(
      {
        type: "git",
        operation: "clone",
        repository: "git@github.com:org/repo.git",
      },
      new Uint8Array(Buffer.from(keyPem)),
      policy({
        command_allowlist: [GIT as string],
        host_allowlist: ["github.com"],
      }),
      { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
    );

    expectAbsent(identityContentAtSpawn, PEM_ARMOR);
    expect(identityContentAtSpawn).toMatch(/^ssh-rsa [A-Za-z0-9+/=]+ harpoc-ephemeral\n$/);
    expect(existsSync(identityPath)).toBe(false);
  });
});

/** A macOS runner's temporary root as `realpathSync` spells it, the longer of its two spellings. */
const DARWIN_TEMP_ROOT = `/private/var/folders/xx/${"x".repeat(30)}/T`;

describeGitSsh(
  "GitInjector SSH transport: a temporary directory the ssh client would not read as written",
  () => {
    const spawnMock = vi.mocked(spawnCaptured);
    let root: string;

    beforeEach(() => {
      spawnMock.mockReset();
      spawnMock.mockResolvedValue(OK_STEP);
      root = mkdtempSync(join(tmpdir(), "harpoc-"));
    });

    afterEach(() => {
      vi.mocked(writeIdentityFile).mockReset();
      rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    it("keeps the agent's socket within darwin's bound under a macOS runner's temporary root", () => {
      const socket = posix.join(
        DARWIN_TEMP_ROOT,
        basename(root),
        "harpoc-agent-XXXXXX",
        "agent.sock",
      );
      const bytes = Buffer.byteLength(socket);
      expect(
        bytes,
        `on a macOS runner the agent's socket would be ${socket}, ${String(bytes)} bytes`,
      ).toBeLessThanOrEqual(maxUnixSocketPathBytes("darwin"));
    });

    it("a % in its name: refused GIT_OPERATION_FAILED with the temporary-file text before any spawn, one failed row, the path in neither, nothing left", async () => {
      const percent = join(root, "a%b");
      mkdirSync(percent);
      const saved = overrideTempEnv(percent);
      try {
        const log = vi.fn();
        const audited = new GitInjector({ log } as unknown as AuditLogger);
        const { privateKey: keyPem } = generateKeyPairSync("rsa", {
          modulusLength: 2048,
          privateKeyEncoding: { type: "pkcs1", format: "pem" },
          publicKeyEncoding: { type: "spki", format: "pem" },
        });

        const err = await expectVaultError(
          () =>
            audited.executeWithSecret(
              { type: "git", operation: "clone", repository: "git@github.com:org/repo.git" },
              new Uint8Array(Buffer.from(keyPem)),
              policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
              { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
              "secret-1",
            ),
          ErrorCode.GIT_OPERATION_FAILED,
        );

        expect(err.message).toBe(
          "Git operation failed: a temporary file of the git context could not be prepared",
        );
        expect(err.details).toBeUndefined();
        expect(spawnMock).toHaveBeenCalledTimes(0);
        expect(log.mock.calls).toEqual([
          [
            {
              eventType: "secret.use",
              secretId: "secret-1",
              detail: {
                context: "git",
                operation: "clone",
                host: "github.com",
                error: ErrorCode.GIT_OPERATION_FAILED,
              },
              success: false,
            },
          ],
        ]);
        expect(JSON.stringify(log.mock.calls).includes("a%b")).toBe(false);
        expect(readdirSync(percent)).toEqual([]);
      } finally {
        restoreTempEnv(saved);
      }
    });

    it("an identity file under it: refused GIT_OPERATION_FAILED with the temporary-file text before any spawn, one failed row, nothing left", async () => {
      const percent = join(root, "a%b");
      mkdirSync(percent);
      const saved = overrideTempEnv(root);
      vi.mocked(writeIdentityFile).mockImplementationOnce((line) => {
        const outer = overrideTempEnv(percent);
        try {
          return realWriteIdentityFile(line);
        } finally {
          restoreTempEnv(outer);
        }
      });
      try {
        const log = vi.fn();
        const audited = new GitInjector({ log } as unknown as AuditLogger);
        const { privateKey: keyPem } = generateKeyPairSync("rsa", {
          modulusLength: 2048,
          privateKeyEncoding: { type: "pkcs1", format: "pem" },
          publicKeyEncoding: { type: "spki", format: "pem" },
        });

        const err = await expectVaultError(
          () =>
            audited.executeWithSecret(
              { type: "git", operation: "clone", repository: "git@github.com:org/repo.git" },
              new Uint8Array(Buffer.from(keyPem)),
              policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
              { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
              "secret-1",
            ),
          ErrorCode.GIT_OPERATION_FAILED,
        );

        expect(err.message).toBe(
          "Git operation failed: a temporary file of the git context could not be prepared",
        );
        expect(err.details).toBeUndefined();
        expect(spawnMock).toHaveBeenCalledTimes(0);
        expect(log.mock.calls).toEqual([
          [
            {
              eventType: "secret.use",
              secretId: "secret-1",
              detail: {
                context: "git",
                operation: "clone",
                host: "github.com",
                error: ErrorCode.GIT_OPERATION_FAILED,
              },
              success: false,
            },
          ],
        ]);
        expect(JSON.stringify(log.mock.calls).includes("a%b")).toBe(false);
        expect(readdirSync(root)).toEqual(["a%b"]);
        expect(readdirSync(percent)).toEqual([]);
      } finally {
        restoreTempEnv(saved);
      }
    });
  },
);

describeGit("GitInjector network isolation (§4.5.3 layer 4)", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const cloneAction: GitAction = {
    type: "git",
    operation: "clone",
    repository: "https://8.8.8.8/org/repo.git",
  };

  const isolatedPolicy = () =>
    policy({
      command_allowlist: [GIT as string],
      url_allowlist: ["https://8.8.8.8/*"],
      network_isolation: true,
    });

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, isolation_mechanism: "unshare" });
    await audited.executeWithSecret(
      cloneAction,
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      isolatedPolicy(),
      undefined,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [
      string,
      string[],
      { networkIsolation?: boolean },
    ];
    expect(opts.networkIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          transport: "https",
          network_isolation: true,
          isolation_mechanism: "unshare",
        }),
      }),
    );
  });

  it("audits and rethrows the fail-closed refusal from the seam", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.networkIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        cloneAction,
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        isolatedPolicy(),
        undefined,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
          network_isolation: true,
        }),
      }),
    );
  });

  it("defaults to an un-isolated spawn and audits network_isolation: false", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      cloneAction,
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [
      string,
      string[],
      { networkIsolation?: boolean },
    ];
    expect(opts.networkIsolation).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ network_isolation: false }),
      }),
    );
  });
});

describeGit("GitInjector filesystem isolation (§4.5.3 layer 4)", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const cloneAction: GitAction = {
    type: "git",
    operation: "clone",
    repository: "https://8.8.8.8/org/repo.git",
  };

  const fsIsolatedPolicy = () =>
    policy({
      command_allowlist: [GIT as string],
      url_allowlist: ["https://8.8.8.8/*"],
      fs_isolation: true,
    });

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, fs_isolation_mechanism: "landlock" });
    await audited.executeWithSecret(
      cloneAction,
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      fsIsolatedPolicy(),
      undefined,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], { fsIsolation?: boolean }];
    expect(opts.fsIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          transport: "https",
          fs_isolation: true,
          fs_isolation_mechanism: "landlock",
        }),
      }),
    );
  });

  it("audits and rethrows the fail-closed refusal from the seam", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.fsIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        cloneAction,
        new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
        fsIsolatedPolicy(),
        undefined,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.FS_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          transport: "https",
          error: ErrorCode.FS_ISOLATION_UNAVAILABLE,
          fs_isolation: true,
        }),
      }),
    );
  });

  it("defaults to an un-isolated spawn and audits fs_isolation: false", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      cloneAction,
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy({ command_allowlist: [GIT as string], url_allowlist: ["https://8.8.8.8/*"] }),
      undefined,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], { fsIsolation?: boolean }];
    expect(opts.fsIsolation).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ fs_isolation: false }),
      }),
    );
  });
});

// The SSH transport has its own isolation wiring (flag hand-off, refusal
// catch, success/denial audit rows) — per-callsite, so it needs its own pin:
// pre-fix only 3 of the 4 spawnCaptured callsites were covered.
describeGitSsh("GitInjector SSH-transport network isolation", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const { privateKey: sshKeyPem } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const sshConfig: ConnectionConfig = {
    ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
  };
  const sshAction: GitAction = {
    type: "git",
    operation: "clone",
    repository: "git@github.com:org/repo.git",
  };
  const isolatedSshPolicy = () =>
    policy({
      command_allowlist: [GIT as string],
      host_allowlist: ["github.com"],
      network_isolation: true,
    });
  const plainSshPolicy = () =>
    policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] });

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, isolation_mechanism: "unshare" });
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      isolatedSshPolicy(),
      sshConfig,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [
      string,
      string[],
      { networkIsolation?: boolean },
    ];
    expect(opts.networkIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          transport: "ssh",
          network_isolation: true,
          isolation_mechanism: "unshare",
        }),
      }),
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("descendant_sweep" in row.detail).toBe(false);
  });

  it("carries the descendant sweep's outcome onto the ssh-transport row of a timed-out spawn", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_STEP,
      exit_code: null,
      timed_out: true,
      signal: "SIGKILL",
      descendant_sweep: { killed: 2, failed: false },
    });
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      isolatedSshPolicy(),
      sshConfig,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      transport: "ssh",
      exit_code: null,
      descendant_sweep: { killed: 2, failed: false },
    });
  });

  it("carries the spawn tier onto the ssh-transport row as tree_kill", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, tree_kill: "job" });
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      plainSshPolicy(),
      sshConfig,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ transport: "ssh", tree_kill: "job" });
  });

  it("writes no tree_kill key on the ssh-transport row when the result carries none (POSIX)", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      plainSshPolicy(),
      sshConfig,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("tree_kill" in row.detail).toBe(false);
  });

  it("threads the policy's strict_tree_exit into the ssh-transport spawn seam and onto the row", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, tree_kill: "job", strict_tree_exit: true });
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      { ...plainSshPolicy(), strict_tree_exit: true },
      sshConfig,
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).toMatchObject({ strictTreeExit: true });
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      transport: "ssh",
      tree_kill: "job",
      strict_tree_exit: true,
    });
  });

  it("writes no strict_tree_exit key on the ssh-transport row when the result carries none", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      plainSshPolicy(),
      sshConfig,
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).not.toHaveProperty("strictTreeExit", true);
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("strict_tree_exit" in row.detail).toBe(false);
  });

  it("audits and rethrows the fail-closed refusal from the seam (transport ssh)", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.networkIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        sshAction,
        new Uint8Array(Buffer.from(sshKeyPem)),
        isolatedSshPolicy(),
        sshConfig,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          transport: "ssh",
          error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
          network_isolation: true,
        }),
      }),
    );
  });

  it("defaults to an un-isolated spawn and audits network_isolation: false", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      sshAction,
      new Uint8Array(Buffer.from(sshKeyPem)),
      policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
      sshConfig,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [
      string,
      string[],
      { networkIsolation?: boolean },
    ];
    expect(opts.networkIsolation).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ transport: "ssh", network_isolation: false }),
      }),
    );
  });

  it("the host-key-mismatch denial carries the isolation posture", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_STEP,
      exit_code: 128,
      stderr: "Host key verification failed.",
    });
    await expect(
      audited.executeWithSecret(
        sshAction,
        new Uint8Array(Buffer.from(sshKeyPem)),
        isolatedSshPolicy(),
        sshConfig,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_HOST_KEY_MISMATCH });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          transport: "ssh",
          error: "SSH_HOST_KEY_MISMATCH",
          network_isolation: true,
        }),
      }),
    );
  });
});

// The Git-over-SSH callsite threads filesystem isolation independently of the
// HTTPS one — same per-callsite reasoning as the network isolation above.
describeGitSsh("GitInjector SSH-transport filesystem isolation (§4.5.3 layer 4)", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const { privateKey: fsSshKeyPem } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const fsSshConfig: ConnectionConfig = {
    ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
  };
  const fsSshAction: GitAction = {
    type: "git",
    operation: "clone",
    repository: "git@github.com:org/repo.git",
  };
  const fsIsolatedSshPolicy = () =>
    policy({
      command_allowlist: [GIT as string],
      host_allowlist: ["github.com"],
      fs_isolation: true,
    });

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, fs_isolation_mechanism: "landlock" });
    await audited.executeWithSecret(
      fsSshAction,
      new Uint8Array(Buffer.from(fsSshKeyPem)),
      fsIsolatedSshPolicy(),
      fsSshConfig,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], { fsIsolation?: boolean }];
    expect(opts.fsIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          transport: "ssh",
          fs_isolation: true,
          fs_isolation_mechanism: "landlock",
        }),
      }),
    );
  });

  it("audits and rethrows the fail-closed refusal from the seam (transport ssh)", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.fsIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        fsSshAction,
        new Uint8Array(Buffer.from(fsSshKeyPem)),
        fsIsolatedSshPolicy(),
        fsSshConfig,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.FS_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          transport: "ssh",
          error: ErrorCode.FS_ISOLATION_UNAVAILABLE,
          fs_isolation: true,
        }),
      }),
    );
  });

  it("the host-key-mismatch denial carries the filesystem-isolation posture", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_STEP,
      exit_code: 128,
      stderr: "Host key verification failed.",
    });
    await expect(
      audited.executeWithSecret(
        fsSshAction,
        new Uint8Array(Buffer.from(fsSshKeyPem)),
        fsIsolatedSshPolicy(),
        fsSshConfig,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_HOST_KEY_MISMATCH });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          transport: "ssh",
          error: "SSH_HOST_KEY_MISMATCH",
          fs_isolation: true,
        }),
      }),
    );
  });

  it("defaults to an un-isolated spawn and audits fs_isolation: false", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      fsSshAction,
      new Uint8Array(Buffer.from(fsSshKeyPem)),
      policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
      fsSshConfig,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], { fsIsolation?: boolean }];
    expect(opts.fsIsolation).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ transport: "ssh", fs_isolation: false }),
      }),
    );
  });
});

// win32 only: the MSYS/Cygwin client refusal is a win32 product path (a no-op elsewhere).
const describeGitSshWin32 = describe.skipIf(
  GIT === null || SSH === null || process.platform !== "win32",
);

describeGitSshWin32("GitInjector refuses an MSYS/Cygwin ssh client", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const { privateKey: msysKeyPem } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const msysConfig: ConnectionConfig = {
    ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
  };
  const msysAction: GitAction = {
    type: "git",
    operation: "clone",
    repository: "git@github.com:org/repo.git",
  };
  const msysPolicy = () =>
    policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] });

  let fixtureDir: string;
  let stub: string;
  const savedPath = process.env.PATH;

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_STEP);
    fixtureDir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-msys-git-ssh-")));
    stub = join(fixtureDir, "ssh.exe");
    writeFileSync(stub, "");
    writeFileSync(join(fixtureDir, "msys-2.0.dll"), "");
    // The stub shadows the real ssh; git must still resolve for the transport dispatch.
    process.env.PATH = `${fixtureDir}${delimiter}${dirname(GIT as string)}`;
  });

  afterEach(() => {
    process.env.PATH = savedPath;
    rmSync(fixtureDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("refuses before any spawn, with a failed secret.use row naming the code", async () => {
    const log = vi.fn();
    const audited = new GitInjector({ log } as unknown as AuditLogger);
    await expect(
      audited.executeWithSecret(
        msysAction,
        new Uint8Array(Buffer.from(msysKeyPem)),
        msysPolicy(),
        msysConfig,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_CLIENT_UNSUPPORTED });
    expect(spawnMock).toHaveBeenCalledTimes(0);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "secret.use",
        success: false,
        detail: expect.objectContaining({
          context: "git",
          host: "github.com",
          error: "SSH_CLIENT_UNSUPPORTED",
        }),
      }),
    );
  });

  it("guard-flip: without the DLL the same stub drives GIT_SSH_COMMAND", async () => {
    rmSync(join(fixtureDir, "msys-2.0.dll"));
    const injector = new GitInjector(null);
    await injector.executeWithSecret(
      msysAction,
      new Uint8Array(Buffer.from(msysKeyPem)),
      msysPolicy(),
      msysConfig,
    );
    // The clone's two network steps run over the stub; the local clone has no ssh.
    expect(spawnMock).toHaveBeenCalledTimes(3);
    for (const [command, , opts] of (spawnMock.mock.calls as SpawnCall[]).slice(0, 2)) {
      expect(command).toBe(GIT);
      expect((opts.env.GIT_SSH_COMMAND ?? "").toLowerCase()).toContain(
        stub.replaceAll("\\", "/").toLowerCase(),
      );
    }
  });
});

describeGitSsh("GitInjector SSH transport under pq_key_exchange", () => {
  const spawnMock = vi.mocked(spawnCaptured);
  const listMock = vi.mocked(execFile);
  const ACTION: GitAction = {
    type: "git",
    operation: "ls-remote",
    repository: "git@github.com:org/repo.git",
  };
  const ROW = { context: "git", operation: "ls-remote", host: "github.com" };
  const { privateKey: keyPem } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  // The end of a network step whose ssh was refused, git's own words behind ssh's line.
  const REFUSED: SpawnCapturedResult = {
    ...OK_STEP,
    exit_code: 128,
    stderr: `${KEX_NOT_AGREED}fatal: Could not read from remote repository.\n`,
  };

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_STEP);
    listMock.mockReset();
    listMock.mockImplementation(answerSshList(PQ_LIST));
    vi.stubEnv("HARPOC_TEST_KEX_ALLOWED", "allowed");
    vi.stubEnv("HARPOC_TEST_KEX_AMBIENT", "ambient");
  });

  afterEach(() => {
    listMock.mockReset();
    vi.unstubAllEnvs();
  });

  function use(overrides: Partial<InjectionPolicy> = {}, fields: Partial<GitAction> = {}) {
    const log = vi.fn();
    const pqPolicy = policy({
      command_allowlist: [GIT as string],
      host_allowlist: ["github.com"],
      pq_key_exchange: true,
      ...overrides,
    });
    const run = () =>
      new GitInjector({ log } as unknown as AuditLogger).executeWithSecret(
        { ...ACTION, ...fields },
        new Uint8Array(Buffer.from(keyPem)),
        pqPolicy,
        { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] } },
        "secret-1",
        pqPolicy.pq_key_exchange ? { pq_key_exchange: true } : undefined,
      );
    const rows = () =>
      log.mock.calls.map((call) => {
        const { detail, success } = call[0] as { detail: unknown; success: boolean };
        return { detail, success };
      });
    return { run, rows };
  }

  /** `GIT_SSH_COMMAND` of each step that carries one. */
  function sshCommands(): string[] {
    return (spawnMock.mock.calls as SpawnCall[]).flatMap(
      ([, , opts]) => opts.env.GIT_SSH_COMMAND ?? [],
    );
  }

  it("GIT_SSH_COMMAND of every network step asks for the exchange alone, of a client whose own list holds it", async () => {
    await use({ env_allowlist: ["HARPOC_TEST_KEX_ALLOWED"] }, { operation: "clone" }).run();

    const commands = sshCommands();
    expect(commands).toHaveLength(2);
    for (const command of commands) {
      expect(command).toContain(` -F none ${KEX_OPTION.join(" ")} -o StrictHostKeyChecking=yes `);
    }
    expect(sshListCalls(listMock)).toEqual([
      {
        file: SSH,
        args: ["-Q", "kex"],
        env: [...Object.keys(baseSshEnv([])), "HARPOC_TEST_KEX_ALLOWED"].sort(),
        shell: false,
        timeout: 10_000,
      },
    ]);
  });

  it("without the field no option names an exchange and the client is not asked", async () => {
    await use({ pq_key_exchange: false }).run();

    const commands = sshCommands();
    expect(commands).toHaveLength(1);
    expect(commands.filter((command) => /kex/i.test(command))).toEqual([]);
    expect(listMock).toHaveBeenCalledTimes(0);
  });

  it("a client without the name: no git runs, its version not read, one failed row with the flag", async () => {
    listMock.mockImplementation(answerSshList(CLASSICAL_LIST));
    const { run, rows } = use();

    const err = await expectVaultError(run, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

    expect(err.message).toBe(VaultError.pqKeyExchangeRequired("ssh-client").message);
    expect(spawnMock).toHaveBeenCalledTimes(0);
    expect(readVersion).toHaveBeenCalledTimes(0);
    expect(rows()).toStrictEqual([
      {
        detail: { ...ROW, error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, pq_key_exchange: true },
        success: false,
      },
    ]);
  });

  it.each([
    ["refused", REFUSED],
    ["ssh-client", { ...REFUSED, stderr: KEX_NAME_UNKNOWN }],
  ] as const)(
    "a failed step with ssh's own line throws reason %s, one failed row, nothing of the line in either",
    async (reason, step) => {
      spawnMock.mockResolvedValue(step);
      const { run, rows } = use();

      const err = await expectVaultError(run, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      expect(err.message).toBe(VaultError.pqKeyExchangeRequired(reason).message);
      expect(err.details).toBeUndefined();
      expect(rows()).toStrictEqual([
        {
          detail: {
            ...ROW,
            transport: "ssh",
            error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
            network_isolation: false,
            fs_isolation: false,
            pq_key_exchange: true,
          },
          success: false,
        },
      ]);
    },
  );

  it("the same words at exit 0 stay a result", async () => {
    spawnMock.mockResolvedValue({ ...REFUSED, exit_code: 0 });
    const { run, rows } = use();

    expect(await run()).toMatchObject({ exit_code: 0, stderr: REFUSED.stderr });
    expect(rows().map((row) => row.success)).toEqual([true]);
  });

  it("the same words of the far side's own ssh stay a result: the agent was asked", async () => {
    spawnMock.mockImplementation(async (_command, _args, opts) => {
      await askAgent(opts.env.SSH_AUTH_SOCK as string);
      return REFUSED;
    });

    expect(await use().run()).toMatchObject({ exit_code: 128, stderr: REFUSED.stderr });
  });

  it.each<[string, Partial<InjectionPolicy>, Partial<SpawnCapturedResult>, ErrorCode | undefined]>([
    ["without the field", { pq_key_exchange: false }, {}, undefined],
    [
      "in a run the time limit ended",
      {},
      { exit_code: null, timed_out: true },
      ErrorCode.PROCESS_TIMEOUT,
    ],
    [
      "beside a git that did not start",
      {},
      { exit_code: null, spawn_failed: true },
      ErrorCode.GIT_OPERATION_FAILED,
    ],
  ])("the same words %s keep the use's own answer", async (_when, overrides, spawned, error) => {
    spawnMock.mockResolvedValue({ ...REFUSED, ...spawned });

    expect((await use(overrides).run()).error).toBe(error);
  });
});
