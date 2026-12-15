import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { copyBuiltTree } from "./built-tree.js";

/** A checkout under test: what a deployment runs, and what tests, tools and git keep beside it. */
const CHECKOUT = [
  "README.md",
  "package.json",
  ".git/HEAD",
  ".turbo/cache/x.tar.zst",
  "deploy/linux/enroll-unlock-key.sh",
  "deploy/systemd/harpoc.service",
  "node_modules/.bin/vitest",
  "node_modules/.modules.yaml",
  "node_modules/.vite/vitest/results.json",
  "node_modules/.pnpm/lock.yaml",
  "node_modules/.pnpm/node_modules/dep/index.js",
  "node_modules/.pnpm/dep@1.0.0/node_modules/dep/.npmignore",
  "node_modules/.pnpm/dep@1.0.0/node_modules/dep/index.js",
  "packages/cli/package.json",
  "packages/cli/build-stamp.json",
  "packages/cli/dist/index.js",
  "packages/cli/src/index.ts",
  "packages/cli/coverage/coverage-final.json",
  "packages/cli/.turbo/turbo-test.log",
  "packages/cli/node_modules/.vite-temp/vitest.config.ts.timestamp-1-a.mjs",
  "packages/cli/node_modules/.vite/vitest/results.json",
  "packages/cli/node_modules/commander/index.js",
  "packages/integration/package.json",
  "packages/integration/src/a.test.ts",
  "packages/integration/node_modules/hono/index.js",
];
/** How pnpm links a package into node_modules: relative, into .pnpm. */
const LINK_TARGET = ".pnpm/dep@1.0.0/node_modules/dep";

describe("the built tree copied out of a checkout", () => {
  let root = "";
  let dest = "";

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "harpoc-bt-"));
    for (const file of CHECKOUT) {
      mkdirSync(dirname(join(root, "src", file)), { recursive: true });
      writeFileSync(join(root, "src", file), file);
    }
    dest = join(root, "dest");
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("holds deploy/, the root node_modules and each built package's package.json, dist, node_modules and build stamp, without a node_modules dot-entry but .pnpm, and nothing else of the checkout", async () => {
    await copyBuiltTree(join(root, "src"), dest);
    const copied = readdirSync(dest, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) =>
        join(entry.parentPath, entry.name)
          .slice(dest.length + 1)
          .split(sep)
          .join("/"),
      )
      .sort();
    expect(copied).toEqual([
      "deploy/linux/enroll-unlock-key.sh",
      "deploy/systemd/harpoc.service",
      "node_modules/.pnpm/dep@1.0.0/node_modules/dep/.npmignore",
      "node_modules/.pnpm/dep@1.0.0/node_modules/dep/index.js",
      "node_modules/.pnpm/lock.yaml",
      "node_modules/.pnpm/node_modules/dep/index.js",
      "packages/cli/build-stamp.json",
      "packages/cli/dist/index.js",
      "packages/cli/node_modules/commander/index.js",
      "packages/cli/package.json",
    ]);
  });

  // Off win32 alone: a link there needs a privilege the account may lack.
  it.skipIf(process.platform === "win32")(
    "copies a relative link as it stands, so the copy's link names its target relative to itself, never the checkout",
    async () => {
      symlinkSync(LINK_TARGET, join(root, "src", "node_modules", "dep"));
      await copyBuiltTree(join(root, "src"), dest);
      const link = join(dest, "node_modules", "dep");
      expect(lstatSync(link).isSymbolicLink()).toBe(true);
      expect(readlinkSync(link)).toBe(LINK_TARGET);
    },
  );
});
