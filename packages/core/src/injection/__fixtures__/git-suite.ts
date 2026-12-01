import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
const NO_PATHS: DaemonPaths = { protectedDirs: [], protectedFiles: [] };

export const HEAD_REF = "ref: refs/heads/main\n";

export const GIT_DIR_ARG_INDEX = 10;

export const OK_STEP: SpawnCapturedResult = {
  exit_code: 0,
  stdout: "",
  stderr: "",
  timed_out: false,
  truncated: false,
  signal: null,
  spawn_failed: false,
  redacted: false,
};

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

export const url = (port: number, name: string) => `http://127.0.0.1:${String(port)}/${name}`;

export function quiet<T>(run: () => T): T {
  try {
    return run();
  } catch {
    throw new Error("a step on a credential-bearing argument failed");
  }
}
