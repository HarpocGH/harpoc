import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { gitEnv } from "@harpoc/test-utils";
import { runGit } from "./helpers/git-run.js";
import { runCommand } from "./helpers/spawn-cli.js";

const require_ = createRequire(import.meta.url);
const STAMP_SCRIPT = join(
  dirname(require_.resolve("@harpoc/cli/package.json")),
  "scripts",
  "stamp-build.mjs",
);
const USAGE = "[harpoc-stamp] usage: stamp-build.mjs [--clear] [--tree <dir>] [--out <file>]\n";
const EARLIER = JSON.stringify({ commit: "0".repeat(40), modified: false });

// The script as the root build runs it, a child without a shell, against trees of the test's own:
// each a temporary directory, the stamp written outside it so it never counts as untracked.
describe("stamp-build.mjs", () => {
  let dir: string;
  let tree: string;
  let out: string;
  let env: NodeJS.ProcessEnv;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-stamp-"));
    tree = join(dir, "tree");
    mkdirSync(tree);
    out = join(dir, "build-stamp.json");
    const emptyConfig = join(dir, "gitconfig");
    writeFileSync(emptyConfig, "");
    env = gitEnv(emptyConfig);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  const stamp = (...args: string[]) =>
    runCommand(process.execPath, [STAMP_SCRIPT, ...args, "--out", out], { env });

  async function commitOne(): Promise<string> {
    await runGit("git", env, tree, "init", "-q");
    writeFileSync(join(tree, "a.txt"), "a\n");
    await runGit("git", env, tree, "add", "a.txt");
    await runGit("git", env, tree, "commit", "-q", "-m", "one");
    return (await runGit("git", env, tree, "rev-parse", "HEAD")).trim();
  }

  it("a tree with one commit: writes that commit and modified false", async () => {
    const head = await commitOne();
    const run = await stamp("--tree", tree);
    expect(run).toEqual({ code: 0, stdout: "", stderr: "" });
    expect(JSON.parse(readFileSync(out, "utf8"))).toEqual({ commit: head, modified: false });
  });

  it("an untracked file makes it modified", async () => {
    const head = await commitOne();
    writeFileSync(join(tree, "untracked.txt"), "u\n");
    const run = await stamp("--tree", tree);
    expect(run).toEqual({ code: 0, stdout: "", stderr: "" });
    expect(JSON.parse(readFileSync(out, "utf8"))).toEqual({ commit: head, modified: true });
  });

  it("a tree without .git: writes that the tree has no git", async () => {
    const run = await stamp("--tree", tree);
    expect(run).toEqual({ code: 0, stdout: "", stderr: "" });
    expect(JSON.parse(readFileSync(out, "utf8"))).toEqual({ commit: null });
  });

  it("a tree whose .git is a file of garbage: no stamp, the last one removed, one line of its own that holds no text of git's, exit 0", async () => {
    writeFileSync(join(tree, ".git"), "zz not a gitfile\n");
    writeFileSync(out, JSON.stringify({ commit: "0".repeat(40), modified: false }));
    const run = await stamp("--tree", tree);
    expect(run).toEqual({
      code: 0,
      stdout: "",
      stderr: `[harpoc-stamp] git could not be asked in ${tree}: no build stamp written\n`,
    });
    expect(existsSync(out)).toBe(false);
  });

  it("a committed tree whose owner git refuses: no stamp, one line of its own, exit 0", async () => {
    await commitOne();
    env = { ...env, GIT_TEST_ASSUME_DIFFERENT_OWNER: "1" };
    const run = await stamp("--tree", tree);
    expect(run).toEqual({
      code: 0,
      stdout: "",
      stderr: `[harpoc-stamp] git could not be asked in ${tree}: no build stamp written\n`,
    });
    expect(existsSync(out)).toBe(false);
  });

  it("a --tree that does not exist: refused, exit 1, one line of its own, an earlier stamp removed", async () => {
    const missing = join(dir, "missing");
    writeFileSync(out, EARLIER);
    const run = await stamp("--tree", missing);
    expect(run).toEqual({
      code: 1,
      stdout: "",
      stderr: `[harpoc-stamp] the tree is no directory: ${missing}\n`,
    });
    expect(existsSync(out)).toBe(false);
  });

  it("a --tree that is a file: refused as one that does not exist", async () => {
    const file = join(dir, "a-file");
    writeFileSync(file, "x\n");
    writeFileSync(out, EARLIER);
    const run = await stamp("--tree", file);
    expect(run).toEqual({
      code: 1,
      stdout: "",
      stderr: `[harpoc-stamp] the tree is no directory: ${file}\n`,
    });
    expect(existsSync(out)).toBe(false);
  });

  it.each<[string, (tree: string, out: string) => string[]]>([
    ["--tree", (_tree, out) => ["--tree", "", "--out", out]],
    ["--out", (tree) => ["--tree", tree, "--out", ""]],
  ])(
    "an empty %s is refused with the usage line, and nothing is written or removed",
    async (_flag, argsOf) => {
      writeFileSync(out, EARLIER);
      const run = await runCommand(process.execPath, [STAMP_SCRIPT, ...argsOf(tree, out)], {
        cwd: dir,
        env,
      });
      expect(run).toEqual({ code: 1, stdout: "", stderr: USAGE });
      expect(readFileSync(out, "utf8")).toBe(EARLIER);
    },
  );

  it("--clear removes a stamp, and succeeds where there is none", async () => {
    writeFileSync(out, JSON.stringify({ commit: null }));
    expect(await stamp("--clear")).toEqual({ code: 0, stdout: "", stderr: "" });
    expect(existsSync(out)).toBe(false);
    expect(await stamp("--clear")).toEqual({ code: 0, stdout: "", stderr: "" });
    expect(existsSync(out)).toBe(false);
  });
});
