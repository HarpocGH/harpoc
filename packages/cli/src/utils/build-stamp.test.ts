import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { HARPOC_VERSION } from "@harpoc/shared";
import { buildName } from "./build-stamp.js";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";

describe("buildName", () => {
  let dir: string;
  let stampPath: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-stamp-"));
    stampPath = join(dir, "build-stamp.json");
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("names the version and the first 12 digits of a clean tree's commit", () => {
    writeFileSync(stampPath, JSON.stringify({ commit: COMMIT, modified: false }, null, 2));
    expect(buildName(stampPath)).toBe(`${HARPOC_VERSION}+0123456789ab`);
  });

  it("adds .modified for a tree that was not clean", () => {
    writeFileSync(stampPath, JSON.stringify({ commit: COMMIT, modified: true }, null, 2));
    expect(buildName(stampPath)).toBe(`${HARPOC_VERSION}+0123456789ab.modified`);
  });

  it("is nogit for a tree without git", () => {
    writeFileSync(stampPath, JSON.stringify({ commit: null }, null, 2));
    expect(buildName(stampPath)).toBe(`${HARPOC_VERSION}+nogit`);
  });

  it.each<[string, (path: string) => void]>([
    ["no file", () => {}],
    ["a directory at the path", (path) => mkdirSync(path)],
    ["text that is no JSON", (path) => writeFileSync(path, `commit: ${COMMIT}\n`)],
    [
      "a commit of 41 digits",
      (path) => writeFileSync(path, JSON.stringify({ commit: `${COMMIT}8`, modified: false })),
    ],
    [
      "a commit in upper-case hex",
      (path) =>
        writeFileSync(path, JSON.stringify({ commit: COMMIT.toUpperCase(), modified: false })),
    ],
    [
      "a commit with a line feed inside the string, at its end",
      (path) => writeFileSync(path, JSON.stringify({ commit: `${COMMIT}\n`, modified: false })),
    ],
    [
      'modified as the string "false"',
      (path) => writeFileSync(path, JSON.stringify({ commit: COMMIT, modified: "false" })),
    ],
    [
      "a key beside commit and modified",
      (path) => writeFileSync(path, JSON.stringify({ commit: COMMIT, modified: false, extra: 1 })),
    ],
    ["an array", (path) => writeFileSync(path, JSON.stringify([COMMIT, false]))],
    [
      "a stamp padded to a file of 4 MiB",
      (path) =>
        writeFileSync(
          path,
          JSON.stringify({ commit: COMMIT, modified: false }).padEnd(4 * 1024 * 1024, " "),
        ),
    ],
  ])("is unstamped for %s", (_label, make) => {
    make(stampPath);
    expect(buildName(stampPath)).toBe(`${HARPOC_VERSION}+unstamped`);
  });
});
