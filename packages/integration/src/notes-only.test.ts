import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { expectAbsent, getPkgRoot, gitEnv } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { runGit } from "./helpers/git-run.js";
import { startPlainServer } from "./helpers/plain-server.js";
import type { PlainRequest } from "./helpers/plain-server.js";
import { runCommand } from "./helpers/spawn-cli.js";

const SCRIPT = resolve(
  getPkgRoot(import.meta.url),
  "..",
  "..",
  ".github",
  "scripts",
  "notes-only.mjs",
);
const NOTES_ONLY_TOKEN = "kT7vQ2mX9pL4wZ8nB3cR6yH1";
const REPOSITORY = "example/vault";
const PARENT_RUN = 4242;
const UNKNOWN_COMMIT = "1".repeat(40);
const SUBMODULE_BEFORE = "2".repeat(40);
const SUBMODULE_AFTER = "3".repeat(40);
const GITMODULES =
  '[submodule "packages/sub"]\n\tpath = packages/sub\n\turl = https://example.invalid/sub.git\n\tignore = all\n';
const COMMAND_PATH = ".github/releases/x\n::set-output name=suites::skip";
const UPLOAD_PACK_STAND_IN = `import { writeFileSync } from "node:fs";
const seen = "GITHUB_TOKEN" in process.env ? "GITHUB_TOKEN set" : "GITHUB_TOKEN unset";
writeFileSync(new URL("./seen", import.meta.url), seen);
process.exit(1);
`;
const NOT_SET = "[notes-only] GITHUB_OUTPUT is not set: nothing decided\n";
const NOT_WRITTEN = "[notes-only] the answer could not be written\n";
const SUMMARY_NOT_WRITTEN = "[notes-only] the summary could not be written\n";

type Answer = (url: string, res: ServerResponse) => void;
type Pushed = { tree: string; before: string; after: string };
type Decision = { code: number | null; stdout: string; stderr: string; output: string };

const json =
  (status: number, body: unknown): Answer =>
  (_url, res) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
const text =
  (body: string): Answer =>
  (_url, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(body);
  };
const greenRun = (sha: string): Record<string, unknown> => ({
  id: PARENT_RUN,
  head_sha: sha,
  event: "push",
  status: "completed",
  conclusion: "success",
});
const runsOf = (...runs: unknown[]): Answer => json(200, { workflow_runs: runs });
const green = (sha: string): Answer => runsOf(greenRun(sha));

// Every row that answers `run` pushes notes alone onto a green parent but for the one thing it
// names, so that nothing else stands between it and `skip`.
describe("notes-only.mjs", () => {
  let dir: string;
  let env: NodeJS.ProcessEnv;
  let checkout: string;
  let summary: string;
  let requests: PlainRequest[];

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-notes-"));
    const emptyConfig = join(dir, "gitconfig");
    writeFileSync(emptyConfig, "");
    env = gitEnv(emptyConfig);
    summary = join(dir, "summary.md");
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  async function write(tree: string, path: string, content: string): Promise<void> {
    mkdirSync(dirname(join(tree, path)), { recursive: true });
    writeFileSync(join(tree, path), content);
    await runGit("git", env, tree, "add", "--", path);
  }

  async function rename(tree: string, from: string, to: string): Promise<void> {
    mkdirSync(dirname(join(tree, to)), { recursive: true });
    await runGit("git", env, tree, "mv", "--", from, to);
  }

  /** No Windows file system holds a path with a line break, and git on Windows takes one into its index only with `core.protectNTFS` off. */
  async function stage(tree: string, mode: string, id: string, path: string): Promise<void> {
    const entry = `${mode},${id},${path}`;
    await runGit(
      "git",
      env,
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
    await runGit("git", env, tree, "commit", "-q", "--allow-empty", "-m", message);
    return (await runGit("git", env, tree, "rev-parse", "HEAD")).trim();
  }

  async function pushOf(change: (tree: string) => void | Promise<void>): Promise<Pushed> {
    const tree = join(dir, "tree");
    mkdirSync(tree);
    await runGit("git", env, tree, "init", "-q");
    await write(tree, ".github/releases/v1.md", "a\n");
    await write(tree, "packages/a.ts", "export const a = 1;\n");
    const before = await commit(tree, "one");
    await change(tree);
    const after = await commit(tree, "two");
    checkout = tree;
    return { tree, before, after };
  }

  const notes = (tree: string): Promise<void> => write(tree, ".github/releases/v9.md", "b\n");

  /** A plain path ignores `--depth`, hence the `file:` URL; under protocol version 0 an origin hands out a commit asked for by its id only with the `uploadpack` setting. */
  async function shallowCheckout({ tree, after }: Pushed): Promise<void> {
    await runGit("git", env, tree, "config", "uploadpack.allowReachableSHA1InWant", "true");
    const clone = join(dir, "checkout");
    await runGit("git", env, dir, "clone", "-q", "--depth=1", pathToFileURL(tree).href, clone);
    expect((await runGit("git", env, clone, "rev-list", "--all")).trim()).toBe(after);
    checkout = clone;
  }

  async function decide(
    event: { name?: string; before: string; after: string },
    api: Answer,
    overrides: NodeJS.ProcessEnv = {},
  ): Promise<Decision> {
    const eventPath = join(dir, "event.json");
    const outputPath = join(dir, "output");
    writeFileSync(eventPath, JSON.stringify({ before: event.before, after: event.after }));
    writeFileSync(outputPath, "");
    writeFileSync(summary, "");
    const server = await startPlainServer(api);
    requests = server.requests;
    try {
      const run = await runCommand(process.execPath, [SCRIPT], {
        cwd: checkout,
        env: {
          ...env,
          GITHUB_EVENT_NAME: event.name ?? "push",
          GITHUB_EVENT_PATH: eventPath,
          GITHUB_REPOSITORY: REPOSITORY,
          GITHUB_API_URL: `http://127.0.0.1:${String(server.port)}`,
          GITHUB_TOKEN: NOTES_ONLY_TOKEN,
          GITHUB_OUTPUT: outputPath,
          GITHUB_STEP_SUMMARY: summary,
          ...overrides,
        },
      });
      return { ...run, output: readFileSync(outputPath, "utf8") };
    } finally {
      await server.close();
    }
  }

  it("a push that changes one file under .github/releases/ on a green parent answers skip", async () => {
    const { before, after } = await pushOf((tree) => write(tree, ".github/releases/v9.md", "b\n"));
    const run = await decide({ before, after }, green(before));
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expect(run.code).toBe(0);
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
  });

  it("a file renamed into .github/releases/ answers run: the diff is taken without renames", async () => {
    const { before, after } = await pushOf((tree) =>
      rename(tree, "packages/a.ts", ".github/releases/a.md"),
    );
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("a notes file and a source file changed answer run, outside", async () => {
    const { before, after } = await pushOf(async (tree) => {
      await notes(tree);
      await write(tree, "packages/a.ts", "export const a = 2;\n");
    });
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("a path under .github/releases-old/ answers run, outside: the folder's name ends at its slash", async () => {
    const { before, after } = await pushOf((tree) =>
      write(tree, ".github/releases-old/v9.md", "b\n"),
    );
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("a folder of the same name deeper in the tree answers run, outside: the name is held to the path's start", async () => {
    const { before, after } = await pushOf((tree) =>
      write(tree, "packages/.github/releases/a.ts", "export const a = 2;\n"),
    );
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("the folder's name in another case answers run, outside", async () => {
    const { before, after } = await pushOf(async (tree) => {
      const blob = (await runGit("git", env, tree, "rev-parse", ":packages/a.ts")).trim();
      await stage(tree, "100644", blob, ".GitHub/Releases/v9.md");
    });
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("diff.relative in the tree's config, and a start in a subfolder with a .github/releases/ of its own, do not hide a source file changed outside it: run, outside", async () => {
    const { tree, before, after } = await pushOf(async (tree) => {
      await write(tree, "x/.github/releases/v9.md", "b\n");
      await write(tree, "packages/a.ts", "export const a = 2;\n");
    });
    await runGit("git", env, tree, "config", "diff.relative", "true");
    checkout = join(tree, "x");
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("a replace ref that puts another commit in the parent's place does not hide a changed source file: run, outside", async () => {
    let stand = "";
    const { tree, before, after } = await pushOf(async (tree) => {
      await write(tree, "packages/a.ts", "export const a = 2;\n");
      stand = await commit(tree, "the source file alone");
      await notes(tree);
    });
    await runGit("git", env, tree, "replace", before, stand);
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("a submodule's moved commit beside a notes file answers run, outside, though the tree's .gitmodules tells git to ignore that submodule", async () => {
    let parent = "";
    const { after } = await pushOf(async (tree) => {
      await write(tree, ".gitmodules", GITMODULES);
      await stage(tree, "160000", SUBMODULE_BEFORE, "packages/sub");
      parent = await commit(tree, "a submodule");
      await stage(tree, "160000", SUBMODULE_AFTER, "packages/sub");
      await notes(tree);
    });
    const run = await decide({ before: parent, after }, green(parent));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: outside");
  });

  it("two commits pushed, the first changing a source file and the second undoing it, a notes file beside, answer skip: the two trees are compared", async () => {
    const { before, after } = await pushOf(async (tree) => {
      await write(tree, "packages/a.ts", "export const a = 2;\n");
      await commit(tree, "a source file");
      await write(tree, "packages/a.ts", "export const a = 1;\n");
      await notes(tree);
    });
    const run = await decide({ before, after }, green(before));
    expect(run.code).toBe(0);
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
  });

  it("a commit that changes nothing answers run, empty", async () => {
    const { before, after } = await pushOf(() => undefined);
    const run = await decide({ before, after }, green(before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: empty");
  });

  it.each<[string, (pushed: Pushed) => { before: string; after: string }]>([
    ["before is forty zeros", ({ after }) => ({ before: "0".repeat(40), after })],
    [
      "before has thirty-nine hex digits",
      ({ before, after }) => ({ before: before.slice(1), after }),
    ],
    ["before has forty-one hex digits", ({ before, after }) => ({ before: `${before}0`, after })],
    [
      "before holds a letter that is no hex digit",
      ({ before, after }) => ({ before: `g${before.slice(1)}`, after }),
    ],
    ["before ends in a line break", ({ before, after }) => ({ before: `${before}\n`, after })],
    [
      "before is in upper-case hex digits",
      ({ before, after }) => ({ before: before.toUpperCase(), after }),
    ],
    ["after is HEAD, a name and no commit id", ({ before }) => ({ before, after: "HEAD" })],
  ])("%s: run, no-before", async (_case, eventOf) => {
    const pushed = await pushOf(notes);
    const run = await decide(eventOf(pushed), green(pushed.before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: no-before");
  });

  it.each<[string, (pushed: Pushed) => string | undefined]>([
    ["is missing", () => undefined],
    ["holds JSON null", () => "null"],
    [
      "holds before as a list of the parent's id",
      ({ before, after }) => JSON.stringify({ before: [before], after }),
    ],
  ])("an event file that %s: run, no-before", async (_case, contentOf) => {
    const pushed = await pushOf(notes);
    const eventPath = join(dir, "another-event.json");
    const content = contentOf(pushed);
    if (content !== undefined) writeFileSync(eventPath, content);
    const run = await decide(pushed, green(pushed.before), { GITHUB_EVENT_PATH: eventPath });
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: no-before");
  });

  it("before unknown to the checkout and to its origin answers run, fetch", async () => {
    const pushed = await pushOf(notes);
    await shallowCheckout(pushed);
    const run = await decide(
      { before: UNKNOWN_COMMIT, after: pushed.after },
      green(UNKNOWN_COMMIT),
    );
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: fetch",
      "[notes-only] git fetch: exit 128",
    ]);
  });

  it("before absent from the checkout and present at its origin is fetched by its id: skip", async () => {
    const pushed = await pushOf(notes);
    await shallowCheckout(pushed);
    const run = await decide(pushed, green(pushed.before));
    expect(run.code).toBe(0);
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
  });

  it("git not found on the child's PATH answers run, fetch", async () => {
    const { before, after } = await pushOf(notes);
    const empty = join(dir, "empty");
    mkdirSync(empty);
    const run = await decide({ before, after }, green(before), { Path: undefined, PATH: empty });
    expect(run.code).toBe(0);
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: fetch",
      "[notes-only] git fetch: not started",
    ]);
  });

  it("git, and the program git starts at the origin, are not handed the token", async () => {
    const pushed = await pushOf(notes);
    await shallowCheckout(pushed);
    const standIn = join(dir, "upload-pack.mjs");
    writeFileSync(standIn, UPLOAD_PACK_STAND_IN);
    const started = [process.execPath, standIn].map((path) => `"${path.replaceAll("\\", "/")}"`);
    await runGit("git", env, checkout, "config", "remote.origin.uploadpack", started.join(" "));
    const run = await decide(pushed, green(pushed.before));
    expect(readFileSync(join(dir, "seen"), "utf8")).toBe("GITHUB_TOKEN unset");
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: fetch");
  });

  it("after unknown to the checkout answers run, diff", async () => {
    const { before } = await pushOf(notes);
    const run = await decide({ before, after: UNKNOWN_COMMIT }, green(before));
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: diff",
      "[notes-only] git diff: exit 128",
    ]);
  });

  it.each(["pull_request", "workflow_dispatch"])(
    "the event %s answers run, event",
    async (name) => {
      const { before, after } = await pushOf(notes);
      const run = await decide({ name, before, after }, green(before));
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: event");
    },
  );

  it("GITHUB_EVENT_NAME unset answers run, event: a push alone is let through", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before), { GITHUB_EVENT_NAME: undefined });
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: event");
  });

  it.each<[string, string, (before: string) => Answer]>([
    [
      "answers 500 around a green run",
      "500",
      (before) => json(500, { workflow_runs: [greenRun(before)] }),
    ],
    ["answers text that is no JSON", "200", () => text("no JSON")],
    ["answers JSON null", "200", () => json(200, null)],
    [
      "answers workflow_runs that is no list",
      "200",
      (before) => json(200, { workflow_runs: { 0: greenRun(before) } }),
    ],
  ])(
    "the API %s: run, api, and its status %s on a line of its own",
    async (_case, status, answerOf) => {
      const { before, after } = await pushOf(notes);
      const run = await decide({ before, after }, answerOf(before));
      expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout.split("\n").slice(0, 2)).toEqual([
        "[notes-only] suites=run: api",
        `[notes-only] the API's status: ${status}`,
      ]);
    },
  );

  it("nothing listens on the API's port: run, api, and no status", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before), {
      GITHUB_API_URL: `http://127.0.0.1:${String(await deadPort())}`,
    });
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: api",
      "[notes-only] the API's status: none",
    ]);
  });

  it("the API redirects to a green answer: run, api, and nothing asks the second address", async () => {
    const { before, after } = await pushOf(notes);
    const elsewhere = await startPlainServer(green(before));
    try {
      const run = await decide({ before, after }, (url, res) => {
        res.writeHead(302, { location: `http://127.0.0.1:${String(elsewhere.port)}${url}` });
        res.end();
      });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: api");
      expect(requests).toHaveLength(1);
      expect(elsewhere.requests).toHaveLength(0);
    } finally {
      await elsewhere.close();
    }
  });

  it.each(["GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_API_URL"])(
    "%s unset: run, api, and the API is not asked",
    async (name) => {
      const { before, after } = await pushOf(notes);
      const run = await decide({ before, after }, green(before), { [name]: undefined });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: api");
      expect(requests).toHaveLength(0);
    },
  );

  it.each(["example/vault/../../../elsewhere?x=", "../.."])(
    "a GITHUB_REPOSITORY that is no owner and name, %s: run, api, and the API is not asked",
    async (repository) => {
      const { before, after } = await pushOf(notes);
      const run = await decide({ before, after }, green(before), {
        GITHUB_REPOSITORY: repository,
      });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: api");
      expect(requests).toHaveLength(0);
    },
  );

  it.each<[string, (pushed: Pushed) => unknown[]]>([
    ["none", () => []],
    ["a failure", ({ before }) => [{ ...greenRun(before), conclusion: "failure" }]],
    [
      "one in progress",
      ({ before }) => [{ ...greenRun(before), status: "in_progress", conclusion: null }],
    ],
    [
      "one that says success before it is completed",
      ({ before }) => [{ ...greenRun(before), status: "in_progress" }],
    ],
    [
      "a success whose event is pull_request",
      ({ before }) => [{ ...greenRun(before), event: "pull_request" }],
    ],
    ["a success of another commit", ({ after }) => [greenRun(after)]],
    [
      "a success whose id is a text of two lines",
      ({ before }) => [{ ...greenRun(before), id: "7\n::error::no run" }],
    ],
    [
      "entries that are no runs, and one whose fields are lists of the right words",
      ({ before }) => [
        null,
        7,
        "success",
        {
          id: PARENT_RUN,
          head_sha: [before],
          event: ["push"],
          status: ["completed"],
          conclusion: ["success"],
        },
      ],
    ],
  ])("the parent's runs, %s: run, parent", async (_case, runsFor) => {
    const pushed = await pushOf(notes);
    const run = await decide(pushed, runsOf(...runsFor(pushed)));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: parent");
  });

  it("the parent's runs, a failure, a success without a number for its id and a success: skip, and the last one's id is printed", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide(
      { before, after },
      runsOf(
        { ...greenRun(before), id: 1, conclusion: "failure" },
        { ...greenRun(before), id: "2" },
        { ...greenRun(before), id: 3 },
      ),
    );
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] parent's run: 3\n");
  });

  it("asks the API once, for ci.yml's completed push runs of the parent, the token in the authorization header", async () => {
    const { before, after } = await pushOf(notes);
    await decide({ before, after }, green(before));
    expect(requests).toHaveLength(1);
    expect(requests[0]?.method).toBe("GET");
    expect(requests[0]?.url).toBe(
      `/repos/${REPOSITORY}/actions/workflows/ci.yml/runs?head_sha=${before}&event=push&status=completed&per_page=100`,
    );
    expect(requests[0]?.headers.authorization === `Bearer ${NOTES_ONLY_TOKEN}`).toBe(true);
  });

  it("a token that is no header value answers run, api, and no output holds it", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before), {
      GITHUB_TOKEN: `${NOTES_ONLY_TOKEN}\nz`,
    });
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: api");
  });

  it("an answer whose text is the token answers run, api, and no output holds the token or its first ten characters", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, text(NOTES_ONLY_TOKEN));
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN.slice(0, 10));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: api");
  });

  it("prints its answer, the two commits, the changed file and the parent's run, and writes the same to the summary, which holds no token", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before));
    const written = readFileSync(summary, "utf8");
    expectAbsent(written, NOTES_ONLY_TOKEN);
    expect(run).toEqual({
      code: 0,
      stdout: [
        "[notes-only] suites=skip: notes-only",
        `[notes-only] before: ${before}`,
        `[notes-only] after: ${after}`,
        "[notes-only] changed files: 1",
        '[notes-only]   ".github/releases/v9.md"',
        `[notes-only] parent's run: ${String(PARENT_RUN)}`,
        "",
      ].join("\n"),
      stderr: "",
      output: "suites=skip\n",
    });
    expect(written).toBe(`\`\`\`text\n${run.stdout}\`\`\`\n`);
  });

  it("a path that holds a line break and a workflow command reaches stdout and the summary inside one line of the script's own", async () => {
    const { before, after } = await pushOf(async (tree) => {
      await write(tree, "packages/a.ts", "export const a = 2;\n");
      const blob = (await runGit("git", env, tree, "rev-parse", ":packages/a.ts")).trim();
      await stage(tree, "100644", blob, COMMAND_PATH);
    });
    const run = await decide({ before, after }, green(before));
    expect(run).toEqual({
      code: 0,
      stdout: [
        "[notes-only] suites=run: outside",
        `[notes-only] before: ${before}`,
        `[notes-only] after: ${after}`,
        "[notes-only] changed files: 2",
        '[notes-only]   ".github/releases/x\\n::set-output name=suites::skip"',
        '[notes-only]   "packages/a.ts"',
        "[notes-only] parent's run: none",
        "",
      ].join("\n"),
      stderr: "",
      output: "suites=run\n",
    });
    expect(readFileSync(summary, "utf8")).toBe(`\`\`\`text\n${run.stdout}\`\`\`\n`);
  });

  it("without GITHUB_STEP_SUMMARY it answers the same and writes no summary", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before), {
      GITHUB_STEP_SUMMARY: undefined,
    });
    expect(run.code).toBe(0);
    expect(run.stderr).toBe("");
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
    expect(readFileSync(summary, "utf8")).toBe("");
  });

  it("GITHUB_OUTPUT unset: exit 1, nothing decided, nothing written and the API not asked", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before), { GITHUB_OUTPUT: undefined });
    expect(run).toEqual({ code: 1, stdout: "", stderr: NOT_SET, output: "" });
    expect(readFileSync(summary, "utf8")).toBe("");
    expect(requests).toHaveLength(0);
  });

  it("GITHUB_OUTPUT a directory: exit 1 and no output line, though the answer was skip", async () => {
    const { before, after } = await pushOf(notes);
    const run = await decide({ before, after }, green(before), { GITHUB_OUTPUT: dir });
    expect(run.code).toBe(1);
    expect(run.output).toBe("");
    expect(run.stderr).toBe(NOT_WRITTEN);
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
  });

  it.each<[string, (tree: string) => Promise<void>]>([
    ["skip", notes],
    ["run", (tree) => write(tree, "packages/a.ts", "export const a = 2;\n")],
  ])(
    "a summary that cannot be written costs one line on stderr, and the answer %s is written all the same",
    async (answer, change) => {
      const { before, after } = await pushOf(change);
      const run = await decide({ before, after }, green(before), { GITHUB_STEP_SUMMARY: dir });
      expect(run.code).toBe(0);
      expect(run.output).toBe(`suites=${answer}\n`);
      expect(run.stderr).toBe(SUMMARY_NOT_WRITTEN);
    },
  );
});
