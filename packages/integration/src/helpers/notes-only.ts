import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, expect } from "vitest";
import { getPkgRoot, gitEnv, listTree, treeChanges } from "@harpoc/test-utils";
import type { TreeListing } from "@harpoc/test-utils";
import { runGit } from "./git-run.js";
import { startPlainServer } from "./plain-server.js";
import type { PlainRequest } from "./plain-server.js";
import { runCommand } from "./spawn-cli.js";

const SCRIPT = resolve(
  getPkgRoot(import.meta.url),
  "..",
  "..",
  "..",
  ".github",
  "scripts",
  "notes-only.mjs",
);
export const NOTES_ONLY_TOKEN = "kT7vQ2mX9pL4wZ8nB3cR6yH1";
export const REPOSITORY = "example/vault";
export const PARENT_RUN = 4242;
const NOTES_PUSH_TIMEOUT_MS = 120_000;

export type Answer = (url: string, res: ServerResponse) => void;
export type Pushed = { tree: string; before: string; after: string };
type Decision = { code: number | null; stdout: string; stderr: string; output: string };

/**
 * What one row has of its own, but for `checkout`, where the script starts: after `notesPush()` it
 * is the shared tree.
 */
interface Row {
  dir: string;
  env: NodeJS.ProcessEnv;
  checkout: string;
  summary: string;
  requests: PlainRequest[];
}

interface NotesOnlySuite {
  row: Row;
  write(tree: string, path: string, content: string): Promise<void>;
  stage(tree: string, mode: string, id: string, path: string): Promise<void>;
  commit(tree: string, message: string): Promise<string>;
  pushOf(change: (tree: string) => void | Promise<void>): Promise<Pushed>;
  notes(tree: string): Promise<void>;
  /** The file's one push of `notes`, for a row that only reads it: any other takes `pushOf`. */
  notesPush(): Pushed;
  /** What `decide` takes for node to run `source` in the script's process, ahead of the script. */
  preload(source: string): NodeJS.ProcessEnv;
  decide(
    event: { name?: string; before: string; after: string },
    api: Answer,
    overrides?: NodeJS.ProcessEnv,
  ): Promise<Decision>;
}

export const json =
  (status: number, body: unknown): Answer =>
  (_url, res) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
export const greenRun = (sha: string): Record<string, unknown> => ({
  id: PARENT_RUN,
  head_sha: sha,
  event: "push",
  status: "completed",
  conclusion: "success",
});
const job = (name: string, conclusion: string): Record<string, unknown> => ({
  name,
  status: "completed",
  conclusion,
});
const JOBS_OF_ANY_PUSH = [
  job("scope (a push of release notes alone runs no suite)", "success"),
  job("static (24)", "success"),
  job("static (26)", "success"),
];
export const SUITE_LEG = job("build-and-test (ubuntu-latest, 24)", "success");
export const JOBS_BUT_THE_SUITES = [...JOBS_OF_ANY_PUSH, job("below-floor (22.14.0)", "success")];
const JOBS_WITH_THE_SUITES = [
  ...JOBS_BUT_THE_SUITES,
  SUITE_LEG,
  job("build-and-test (windows-latest, 26)", "success"),
];
/** GitHub lists a skipped matrix job once, under its name as the workflow writes it (read at run 52503378301). */
export const JOBS_WITH_THE_SUITES_SKIPPED = [
  ...JOBS_OF_ANY_PUSH,
  job("below-floor", "skipped"),
  job("build-and-test (${{ matrix.os }}, ${{ matrix.node-version }})", "skipped"),
];
export const answers =
  (runs: Answer, jobs: Answer): Answer =>
  (url, res) =>
    (/\/actions\/runs\/\d+\/jobs\?/.test(url) ? jobs : runs)(url, res);
export const jobsOf = (...jobs: unknown[]): Answer => json(200, { total_count: jobs.length, jobs });
export const runsOf = (...runs: unknown[]): Answer =>
  answers(json(200, { workflow_runs: runs }), jobsOf(...JOBS_WITH_THE_SUITES));
export const green = (sha: string): Answer => runsOf(greenRun(sha));

/**
 * Registers the four hooks of the `describe` it is called in, the shared push's and the rows'.
 *
 * Every row that answers `run` pushes notes alone onto a green parent but for the one thing it
 * names, so that nothing else stands between it and `skip`.
 */
export function notesOnlySuite(): NotesOnlySuite {
  const row = {} as Row;
  let sharedDir: string;
  let shared: Pushed;
  /**
   * What stands under `.git` counts too: a config key, a replace ref or a moved `HEAD` that one row
   * left behind would be part of what the following rows start from, although each of those rows says
   * it starts from the push as built.
   */
  let built: TreeListing | undefined;

  function start(gitConfig: string): void {
    row.dir = mkdtempSync(join(tmpdir(), "harpoc-notes-"));
    const config = join(row.dir, "gitconfig");
    writeFileSync(config, gitConfig);
    row.env = gitEnv(config);
    row.summary = join(row.dir, "summary.md");
  }

  beforeAll(async () => {
    // Where git detaches its maintenance (seen on Linux), a commit leaves it running, and its lock
    // could be read as part of the push.
    start("[maintenance]\n\tauto = false\n");
    sharedDir = row.dir;
    shared = await pushOf(notes);
    // Under protocol version 0 an origin hands out a commit asked for by its id only with this setting.
    await runGit(
      "git",
      row.env,
      shared.tree,
      "config",
      "uploadpack.allowReachableSHA1InWant",
      "true",
    );
    built = listTree(shared.tree);
  }, NOTES_PUSH_TIMEOUT_MS);

  afterAll(() => {
    try {
      if (built === undefined) return;
      expect(
        treeChanges(shared.tree, built),
        "a row wrote to the shared push: it takes its own, by pushOf",
      ).toEqual([]);
    } finally {
      rmSync(sharedDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, NOTES_PUSH_TIMEOUT_MS);

  beforeEach(() => {
    start("");
  });

  afterEach(() => {
    rmSync(row.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  async function write(tree: string, path: string, content: string): Promise<void> {
    mkdirSync(dirname(join(tree, path)), { recursive: true });
    writeFileSync(join(tree, path), content);
    await runGit("git", row.env, tree, "add", "--", path);
  }

  /** No Windows file system holds a path with a line break, and git on Windows takes one into its index only with `core.protectNTFS` off. */
  async function stage(tree: string, mode: string, id: string, path: string): Promise<void> {
    const entry = `${mode},${id},${path}`;
    await runGit(
      "git",
      row.env,
      tree,
      "-c",
      "core.protectNTFS=false",
      "update-index",
      "--add",
      "--cacheinfo",
      entry,
    );
  }

  async function commit(tree: string, message: string): Promise<string> {
    await runGit("git", row.env, tree, "commit", "-q", "--allow-empty", "-m", message);
    return (await runGit("git", row.env, tree, "rev-parse", "HEAD")).trim();
  }

  async function pushOf(change: (tree: string) => void | Promise<void>): Promise<Pushed> {
    const tree = join(row.dir, "tree");
    mkdirSync(tree);
    await runGit("git", row.env, tree, "init", "-q");
    await write(tree, ".github/releases/v1.md", "a\n");
    await write(tree, "packages/a.ts", "export const a = 1;\n");
    const before = await commit(tree, "one");
    await change(tree);
    const after = await commit(tree, "two");
    row.checkout = tree;
    return { tree, before, after };
  }

  const notes = (tree: string): Promise<void> => write(tree, ".github/releases/v9.md", "b\n");

  function notesPush(): Pushed {
    row.checkout = shared.tree;
    return { ...shared };
  }

  function preload(source: string): NodeJS.ProcessEnv {
    const path = join(row.dir, "preload.cjs");
    writeFileSync(path, source);
    return { NODE_OPTIONS: `--require="${path.replaceAll("\\", "/")}"` };
  }

  async function decide(
    event: { name?: string; before: string; after: string },
    api: Answer,
    overrides: NodeJS.ProcessEnv = {},
  ): Promise<Decision> {
    const eventPath = join(row.dir, "event.json");
    const outputPath = join(row.dir, "output");
    writeFileSync(eventPath, JSON.stringify({ before: event.before, after: event.after }));
    writeFileSync(outputPath, "");
    writeFileSync(row.summary, "");
    const server = await startPlainServer(api);
    row.requests = server.requests;
    try {
      const run = await runCommand(process.execPath, [SCRIPT], {
        cwd: row.checkout,
        env: {
          ...row.env,
          GITHUB_EVENT_NAME: event.name ?? "push",
          GITHUB_EVENT_PATH: eventPath,
          GITHUB_RUN_ATTEMPT: "1",
          GITHUB_REPOSITORY: REPOSITORY,
          GITHUB_API_URL: `http://127.0.0.1:${String(server.port)}`,
          GITHUB_TOKEN: NOTES_ONLY_TOKEN,
          GITHUB_OUTPUT: outputPath,
          GITHUB_STEP_SUMMARY: row.summary,
          ...overrides,
        },
      });
      return { ...run, output: readFileSync(outputPath, "utf8") };
    } finally {
      await server.close();
    }
  }

  return { row, write, stage, commit, pushOf, notes, notesPush, preload, decide };
}
