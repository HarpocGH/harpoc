// stamp-build.mjs [--clear] [--tree <dir>] [--out <file>]
//
// The build's stamp that src/utils/build-stamp.ts reads. The root build clears
// it before Turborepo and writes it after Turborepo ended with success; it sits
// outside dist/ and is ignored by git, so Turborepo's cache never replays one.
// Exit 1 for an argument it does not take (with a usage line), for a tree that
// is no directory and for a file it cannot write or remove, 0 in every other case.
import { execFileSync } from "node:child_process";
import { lstatSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const GIT_TIMEOUT_MS = 30_000;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;
const COMMIT = /^([0-9a-f]{40})\r?\n?$/;
const USAGE = "[harpoc-stamp] usage: stamp-build.mjs [--clear] [--tree <dir>] [--out <file>]";

let values;
try {
  ({ values } = parseArgs({
    options: { clear: { type: "boolean" }, tree: { type: "string" }, out: { type: "string" } },
  }));
} catch {
  console.error(USAGE);
  process.exit(1);
}
// An empty --tree or --out would resolve to the working directory, a path the caller never named.
if (values.tree === "" || values.out === "") {
  console.error(USAGE);
  process.exit(1);
}

const tree = resolve(values.tree ?? fileURLToPath(new URL("../../..", import.meta.url)));
const out = resolve(values.out ?? fileURLToPath(new URL("../build-stamp.json", import.meta.url)));

function errnoCode(err) {
  const code = err !== null && typeof err === "object" ? err.code : undefined;
  return typeof code === "string" ? code : "unknown error";
}

function remove() {
  try {
    rmSync(out, { force: true });
    return true;
  } catch (err) {
    console.error(
      `[harpoc-stamp] the build stamp could not be removed: ${out} (${errnoCode(err)})`,
    );
    process.exitCode = 1;
    return false;
  }
}

function write(stamp) {
  try {
    writeFileSync(out, `${JSON.stringify(stamp, null, 2)}\n`);
  } catch (err) {
    console.error(
      `[harpoc-stamp] the build stamp could not be written: ${out} (${errnoCode(err)})`,
    );
    process.exitCode = 1;
  }
}

/** The variables that would name a repository other than the one git finds in the tree. */
const REPOSITORY_VARIABLES = [
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY",
  "GIT_COMMON_DIR",
];

/**
 * The tree's own repository alone, found as git finds it, its ownership check included: the
 * search stops at the tree, and no repository the environment names is asked.
 */
function git(...args) {
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: dirname(tree) };
  for (const name of REPOSITORY_VARIABLES) delete env[name];
  return execFileSync("git", ["-C", tree, "--no-optional-locks", ...args], {
    cwd: tree,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    timeout: GIT_TIMEOUT_MS,
    maxBuffer: GIT_MAX_BUFFER,
    windowsHide: true,
  });
}

/** `HEAD`'s commit and whether the tree is clean, or undefined where git cannot be asked. */
function head() {
  try {
    const commit = COMMIT.exec(git("rev-parse", "--verify", "HEAD"))?.[1];
    if (commit === undefined) return undefined;
    return { commit, modified: git("status", "--porcelain").length > 0 };
  } catch {
    return undefined;
  }
}

/** Whether the tree holds a `.git` entry of any kind; where that cannot be told, it does. */
function hasGitEntry() {
  try {
    return lstatSync(join(tree, ".git"), { throwIfNoEntry: false }) !== undefined;
  } catch {
    return true;
  }
}

/** Whether the tree is a directory; where that cannot be told, it is not. */
function isDirectory() {
  try {
    return statSync(tree).isDirectory();
  } catch {
    return false;
  }
}

if (values.clear) {
  remove();
} else if (!isDirectory()) {
  if (remove()) {
    console.error(`[harpoc-stamp] the tree is no directory: ${tree}`);
  }
  process.exitCode = 1;
} else {
  const asked = head();
  if (asked !== undefined) {
    write(asked);
  } else if (hasGitEntry()) {
    if (remove()) {
      console.error(`[harpoc-stamp] git could not be asked in ${tree}: no build stamp written`);
    }
  } else {
    write({ commit: null });
  }
}
