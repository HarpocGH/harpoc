import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { expectAbsent } from "@harpoc/test-utils";
import { runGit } from "./helpers/git-run.js";
import { green, NOTES_ONLY_TOKEN, notesOnlySuite } from "./helpers/notes-only.js";
import type { Pushed } from "./helpers/notes-only.js";

const UNKNOWN_COMMIT = "1".repeat(40);
const SUBMODULE_BEFORE = "2".repeat(40);
const SUBMODULE_AFTER = "3".repeat(40);
const GITMODULES =
  '[submodule "packages/sub"]\n\tpath = packages/sub\n\turl = https://example.invalid/sub.git\n\tignore = all\n';
const UPLOAD_PACK_STAND_IN = `import { writeFileSync } from "node:fs";
const seen = "GITHUB_TOKEN" in process.env ? "GITHUB_TOKEN set" : "GITHUB_TOKEN unset";
writeFileSync(new URL("./seen", import.meta.url), seen);
process.exit(1);
`;

describe("notes-only.mjs", () => {
  const { row, write, stage, commit, pushOf, notes, notesPush, decide } = notesOnlySuite();

  async function rename(tree: string, from: string, to: string): Promise<void> {
    mkdirSync(dirname(join(tree, to)), { recursive: true });
    await runGit("git", row.env, tree, "mv", "--", from, to);
  }

  /** A plain path ignores `--depth`, hence the `file:` URL. */
  async function shallowCheckout({ tree, after }: Pushed): Promise<void> {
    const clone = join(row.dir, "checkout");
    await runGit(
      "git",
      row.env,
      row.dir,
      "clone",
      "-q",
      "--depth=1",
      pathToFileURL(tree).href,
      clone,
    );
    expect((await runGit("git", row.env, clone, "rev-list", "--all")).trim()).toBe(after);
    row.checkout = clone;
  }

  it("a push that changes one file under .github/releases/ on a green parent answers skip", async () => {
    const { before, after } = notesPush();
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
      const blob = (await runGit("git", row.env, tree, "rev-parse", ":packages/a.ts")).trim();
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
    await runGit("git", row.env, tree, "config", "diff.relative", "true");
    row.checkout = join(tree, "x");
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
    await runGit("git", row.env, tree, "replace", before, stand);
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

  it("before unknown to the checkout and to its origin answers run, fetch", async () => {
    const pushed = notesPush();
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
    const pushed = notesPush();
    await shallowCheckout(pushed);
    const run = await decide(pushed, green(pushed.before));
    expect(run.code).toBe(0);
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
  });

  it("git not found on the child's PATH answers run, fetch", async () => {
    const { before, after } = notesPush();
    const empty = join(row.dir, "empty");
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
    const pushed = notesPush();
    await shallowCheckout(pushed);
    const standIn = join(row.dir, "upload-pack.mjs");
    writeFileSync(standIn, UPLOAD_PACK_STAND_IN);
    const started = [process.execPath, standIn].map((path) => `"${path.replaceAll("\\", "/")}"`);
    await runGit(
      "git",
      row.env,
      row.checkout,
      "config",
      "remote.origin.uploadpack",
      started.join(" "),
    );
    const run = await decide(pushed, green(pushed.before));
    expect(readFileSync(join(row.dir, "seen"), "utf8")).toBe("GITHUB_TOKEN unset");
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: fetch");
  });

  it("after unknown to the checkout answers run, diff", async () => {
    const { before } = notesPush();
    const run = await decide({ before, after: UNKNOWN_COMMIT }, green(before));
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: diff",
      "[notes-only] git diff: exit 128",
    ]);
  });
});
