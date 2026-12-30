import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { listTree, treeChanges } from "./tree-listing.js";
import type { TreeListing } from "./tree-listing.js";

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

describe("listTree and treeChanges", () => {
  let dir: string;
  let tree: string;
  let was: TreeListing;

  const at = (path: string): string => join(tree, path);

  /** A link to a directory: on win32 a junction, the one link an account plants there without a privilege. */
  const link = (target: string, path: string): void =>
    symlinkSync(join(dir, target), at(path), "junction");

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-tree-"));
    for (const path of ["outside", "other", "tree", "tree/refs", "tree/refs/heads"])
      mkdirSync(join(dir, path));
    writeFileSync(join(dir, "outside", "secret.txt"), "outside");
    tree = join(dir, "tree");
    writeFileSync(at("HEAD"), "main");
    writeFileSync(at("refs/heads/main"), "one");
    link("outside", "link");
    was = listTree(tree);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("lists the root and every entry below it with its kind and mode, a file's hash and a link's target, and follows no link", () => {
    expect([...was.keys()].sort()).toEqual([
      ".",
      "HEAD",
      "link",
      "refs",
      "refs/heads",
      "refs/heads/main",
    ]);
    for (const path of [".", "refs", "refs/heads"])
      expect(was.get(path)).toMatch(/^directory 0[0-7]{3}$/);
    expect(was.get("refs/heads/main")).toMatch(
      new RegExp(`^file 0[0-7]{3} sha256 ${sha256("one")}$`),
    );
    expect(was.get("link")).toMatch(/^link 0[0-7]{3} -> /);
    expect(was.get("link")?.endsWith(` -> ${readlinkSync(at("link"))}`)).toBe(true);
  });

  it("finds no change in a tree that was only read", () => {
    readFileSync(at("refs/heads/main"));
    expect(treeChanges(tree, was)).toEqual([]);
  });

  it("finds a file's changed bytes at the same length", () => {
    writeFileSync(at("refs/heads/main"), "two");
    expect(treeChanges(tree, was)).toEqual([
      expect.stringMatching(
        new RegExp(`^refs/heads/main: file .* ${sha256("one")} => file .* ${sha256("two")}$`),
      ),
    ]);
  });

  it("finds a mode changed at the same bytes", () => {
    chmodSync(at("refs/heads/main"), 0o400);
    const mode = process.platform === "win32" ? "0444" : "0400";
    expect(treeChanges(tree, was)).toEqual([
      expect.stringMatching(new RegExp(`^refs/heads/main: file 0[0-7]{3} .* => file ${mode} `)),
    ]);
  });

  it("finds a planted link, one that leads nowhere too, and a link's changed target", () => {
    link("nowhere", "refs/heads/planted");
    rmSync(at("link"));
    link("other", "link");
    expect(treeChanges(tree, was)).toEqual([
      expect.stringMatching(/^link: link .*outside => link .*other$/),
      expect.stringMatching(/^refs\/heads\/planted: absent => link .*nowhere$/),
    ]);
  });

  it("finds an empty directory planted below the root", () => {
    mkdirSync(at("refs/tags"));
    expect(treeChanges(tree, was)).toEqual([
      expect.stringMatching(/^refs\/tags: absent => directory 0[0-7]{3}$/),
    ]);
  });

  it("finds an entry that is gone, and every entry of a tree that is", () => {
    rmSync(at("HEAD"));
    expect(treeChanges(tree, was)).toEqual([expect.stringMatching(/^HEAD: file .* => absent$/)]);
    rmSync(tree, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    expect(treeChanges(tree, was)).toHaveLength(was.size);
  });

  it("lists no tree that is not there: a fixture listed under a wrong path would pass every check", () => {
    expect(() => listTree(join(dir, "nowhere"))).toThrow("ENOENT");
  });
});
