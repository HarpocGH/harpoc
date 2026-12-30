import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync, readlinkSync } from "node:fs";
import { join } from "node:path";

/**
 * The entries of a tree, each by its path below the root with forward slashes, the root itself as
 * `.`: its kind and its mode, with a file's sha256 or a link's target.
 */
export type TreeListing = ReadonlyMap<string, string>;

function entryAt(path: string): { text: string; children: string[] } {
  const stat = lstatSync(path);
  const mode = (stat.mode & 0o7777).toString(8).padStart(4, "0");
  if (stat.isSymbolicLink()) return { text: `link ${mode} -> ${readlinkSync(path)}`, children: [] };
  if (stat.isDirectory()) return { text: `directory ${mode}`, children: readdirSync(path) };
  if (!stat.isFile()) return { text: `other ${mode}`, children: [] };
  const sha256 = createHash("sha256").update(readFileSync(path)).digest("hex");
  return { text: `file ${mode} sha256 ${sha256}`, children: [] };
}

/**
 * For a fixture that is built once and copied, or read by many rows: what stands in it, taken once
 * it is built and at rest. A link is an entry and is never followed. A read, and a write that was
 * undone, leave no trace here, as they leave none for the next row.
 */
export function listTree(root: string): TreeListing {
  const listing = new Map<string, string>();
  const list = (path: string, name: string): void => {
    const { text, children } = entryAt(path);
    listing.set(name, text);
    for (const child of children)
      list(join(path, child), name === "." ? child : `${name}/${child}`);
  };
  list(root, ".");
  return listing;
}

export function treeChanges(root: string, was: TreeListing): string[] {
  const gone = lstatSync(root, { throwIfNoEntry: false }) === undefined;
  const is: TreeListing = gone ? new Map() : listTree(root);
  return [...new Set([...was.keys(), ...is.keys()])]
    .filter((path) => was.get(path) !== is.get(path))
    .sort()
    .map((path) => `${path}: ${was.get(path) ?? "absent"} => ${is.get(path) ?? "absent"}`);
}
