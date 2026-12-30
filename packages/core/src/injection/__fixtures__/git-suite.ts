import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, vi } from "vitest";
import type { Mock } from "vitest";
import type { GitInjector } from "../git-injector.js";
import type { DaemonPaths } from "../local-path.js";
import type { SpawnCapturedResult, spawnCaptured } from "../spawn-captured.js";

type Floor = Parameters<GitInjector["executeWithSecret"]>[6];
type SpawnCall = Parameters<typeof spawnCaptured>;
type Model = "outside a daemon" | "in a daemon";

const WIN32 = process.platform === "win32";
export const NO_PATHS: DaemonPaths = { protectedDirs: [], protectedFiles: [] };

export const HEAD_REF = "ref: refs/heads/main\n";

export const GIT_DIR_ARG_INDEX = 10;

export const OK_STEP: SpawnCapturedResult = Object.freeze({
  exit_code: 0,
  stdout: "",
  stderr: "",
  timed_out: false,
  truncated: false,
  signal: null,
  spawn_failed: false,
  redacted: false,
});

export const FAILED_STEP: SpawnCapturedResult = { ...OK_STEP, exit_code: 1 };

export const FORCED = [
  "-c",
  expect.stringMatching(/^core\.hooksPath=.+harpoc-git-hooks-/),
  "-c",
  "credential.helper=",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "safe.bareRepository=explicit",
];

/** The git subcommand of an argv: the first word that is neither a `-c` pair nor an option. */
export function gitSubcommand(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "-c") i++;
    else if (!a.startsWith("-")) return a;
  }
  return undefined;
}

export function isNetwork(args: string[]): boolean {
  return args.some((a) => a.startsWith("--git-dir="));
}

export function isListing(args: string[]): boolean {
  return (
    gitSubcommand(args) === "config" &&
    args.includes("--name-only") &&
    !args.includes("--fixed-value")
  );
}

export function isRefStorageRead(args: string[]): boolean {
  return args.includes("extensions.refStorage");
}

export function gitDirArg(args: readonly string[]): string {
  return args.find((a) => a.startsWith("--git-dir=")) as string;
}

/** A path as git prints it, with forward slashes. */
export function printed(path: string): string {
  return path.replace(/\\/g, "/");
}

export function floorAt(dir: string, daemon?: DaemonPaths): Floor {
  return {
    vaultFiles: [join(dir, "vault.db"), join(dir, "session.json")],
    ...(daemon !== undefined ? { daemon } : {}),
  };
}

export function floorOf(vaultDir: string, model: Model): Floor {
  return floorAt(vaultDir, model === "in a daemon" ? NO_PATHS : undefined);
}

export function calls(spawnMock: Mock): SpawnCall[] {
  return spawnMock.mock.calls as SpawnCall[];
}

/** The failed `secret.use` row of the git context on `secret-1`, `detail` after its `context`. */
export const failedGitRow = (detail: Record<string, unknown>) => ({
  eventType: "secret.use",
  secretId: "secret-1",
  detail: { context: "git", ...detail },
  success: false,
});

/** `run` with `values` set in the process's environment, the earlier values put back after it. */
export async function withProcessEnv<T>(
  values: Record<string, string>,
  run: () => Promise<T>,
): Promise<T> {
  const before = Object.keys(values).map((name) => [name, process.env[name]] as const);
  Object.assign(process.env, values);
  try {
    return await run();
  } finally {
    for (const [name, value] of before) {
      if (value === undefined) Reflect.deleteProperty(process.env, name);
      else process.env[name] = value;
    }
  }
}

/** `dir` holding a `.git` with a git directory's shape: `HEAD`, `objects`, `refs`. */
export function repository(dir: string): string {
  mkdirSync(join(dir, ".git", "objects"), { recursive: true });
  mkdirSync(join(dir, ".git", "refs"));
  writeFileSync(join(dir, ".git", "HEAD"), "ref: refs/heads/main\n");
  return dir;
}

/** `dir` with a git directory's shape: `HEAD`, `objects`, `refs`. */
export function gitDirectoryAt(dir: string): string {
  mkdirSync(join(dir, "objects"), { recursive: true });
  mkdirSync(join(dir, "refs"));
  writeFileSync(join(dir, "HEAD"), HEAD_REF);
  return dir;
}

export function gitDirectory(dir: string): void {
  gitDirectoryAt(dir);
  writeFileSync(join(dir, "config"), "[core]\n");
}

/** Whether the temporary directory's file system takes a name that is no UTF-8, probed in a directory whose name begins with `prefix`. */
export function takesNonUtf8Name(prefix: string): boolean {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    writeFileSync(Buffer.concat([Buffer.from(join(dir, "e")), Buffer.from([0xff])]), "");
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

/** A link at `at` whose target is gone: a junction on win32, which needs no privilege. */
export function danglingLink(root: string, at: string): void {
  const gone = join(root, "gone");
  mkdirSync(gone);
  symlinkSync(gone, at, WIN32 ? "junction" : "dir");
  rmSync(gone, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}

/** Runs `fn` while `process.cwd()` answers `dir`. */
export async function inProcessDirectory(dir: string, fn: () => Promise<void>): Promise<void> {
  const cwd = vi.spyOn(process, "cwd").mockReturnValue(dir);
  try {
    await fn();
  } finally {
    cwd.mockRestore();
  }
}

export async function inDirectory<T>(dir: string, run: () => Promise<T>): Promise<T> {
  const saved = process.cwd();
  process.chdir(dir);
  try {
    return await run();
  } finally {
    process.chdir(saved);
  }
}

/**
 * A private copy of `from` at `to`, which must not exist: win32 refuses a copy over git's read-only
 * objects. `from` holds no link: a junction is none after the copy.
 */
export function copyOf(from: string, to: string): string {
  if (existsSync(to)) throw new Error(`the copy's path exists: ${to}`);
  cpSync(from, to, { recursive: true });
  return to;
}

/**
 * The deadline of a synchronous git: the longest limit of a row that starts one, since no limit of
 * vitest's ends a child that blocks the worker.
 */
export const GIT_DEADLINE_MS = 120_000;

export function runGit(
  git: string,
  env: NodeJS.ProcessEnv,
  cwd: string,
  ...args: string[]
): string {
  return execFileSync(git, args, {
    cwd,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: GIT_DEADLINE_MS,
    killSignal: "SIGKILL",
  });
}

export const oid = (run: (cwd: string, ...args: string[]) => string, dir: string, rev: string) =>
  run(dir, "rev-parse", rev).trim();

/** The remote's next commit, pushed straight into its bare repository; its id. */
export function advance(
  run: (cwd: string, ...args: string[]) => string,
  commit: (dir: string, n: string) => string,
  seed: string,
  bare: string,
  n: string,
): string {
  const head = commit(seed, n);
  run(seed, "push", "-q", bare, "HEAD:refs/heads/main");
  return head;
}

/**
 * A describe's remotes: `commit` writes `n` to `top.txt` and `sub/s.txt` in `dir` and answers the
 * commit's id; `remote` makes the next bare repository the listener serves under `srv()`, its
 * `main` the first commit of a seed under `root()`.
 */
export function servedRemotes(
  run: (cwd: string, ...args: string[]) => string,
  root: () => string,
  srv: () => string,
): {
  commit: (dir: string, n: string) => string;
  remote: () => { name: string; bare: string; seed: string };
} {
  let remotes = 0;
  function commit(dir: string, n: string): string {
    mkdirSync(join(dir, "sub"), { recursive: true });
    writeFileSync(join(dir, "top.txt"), `${n}\n`);
    writeFileSync(join(dir, "sub", "s.txt"), `${n}\n`);
    run(dir, "add", "top.txt", "sub/s.txt");
    run(dir, "commit", "-q", "-m", `c${n}`);
    return oid(run, dir, "HEAD");
  }
  function remote(): { name: string; bare: string; seed: string } {
    remotes += 1;
    const name = `repo-${String(remotes)}.git`;
    const seed = join(root(), "seed");
    run(root(), "init", "-q", "-b", "main", seed);
    commit(seed, "1");
    const bare = join(srv(), name);
    run(root(), "clone", "-q", "--bare", seed, bare);
    return { name, bare, seed };
  }
  return { commit, remote };
}

/** A describe's `commit`: a commit in `dir` that writes `n` to `file`, `top.txt` unless given; its id. */
export function fileCommits(
  run: (cwd: string, ...args: string[]) => string,
): (dir: string, n: string, file?: string) => string {
  return (dir, n, file = "top.txt") => {
    writeFileSync(join(dir, file), `${n}\n`);
    run(dir, "add", file);
    run(dir, "commit", "-q", "-m", `c${n}`);
    return run(dir, "rev-parse", "HEAD").trim();
  };
}

export const url = (port: number, name: string) => `http://127.0.0.1:${String(port)}/${name}`;

export function quiet<T>(run: () => T): T {
  try {
    return run();
  } catch {
    throw new Error("a step on a credential-bearing argument failed");
  }
}
