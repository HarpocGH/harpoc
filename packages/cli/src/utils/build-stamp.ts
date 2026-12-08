import { closeSync, openSync, readSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { HARPOC_VERSION } from "@harpoc/shared";

/** Where the root build writes the stamp (`scripts/stamp-build.mjs`): the package directory, beside `dist/`. */
const DEFAULT_STAMP_PATH = fileURLToPath(new URL("../../build-stamp.json", import.meta.url));

/** A stamp is under a hundred bytes; a larger file is no stamp and is not read whole. */
const MAX_STAMP_BYTES = 1_024;

const COMMIT = /^[0-9a-f]{40}$/;

/** `<HARPOC_VERSION>+<12 digits>[.modified]`, `+nogit` or `+unstamped`; never throws, never prints the file's content. */
export function buildName(stampPath: string = DEFAULT_STAMP_PATH): string {
  return `${HARPOC_VERSION}+${buildOf(stampText(stampPath))}`;
}

function stampText(path: string): string | undefined {
  try {
    if (!statSync(path).isFile()) return undefined;
    const fd = openSync(path, "r");
    try {
      const buffer = Buffer.alloc(MAX_STAMP_BYTES + 1);
      const length = readSync(fd, buffer, 0, buffer.length, 0);
      return length > MAX_STAMP_BYTES ? undefined : buffer.toString("utf8", 0, length);
    } finally {
      closeSync(fd);
    }
  } catch {
    return undefined;
  }
}

/** `{ "commit": "<40 lower-case hex>", "modified": <boolean> }` or `{ "commit": null }`, nothing else. */
function buildOf(text: string | undefined): string {
  if (text === undefined) return "unstamped";
  let stamp: unknown;
  try {
    stamp = JSON.parse(text);
  } catch {
    return "unstamped";
  }
  if (typeof stamp !== "object" || stamp === null || Array.isArray(stamp)) return "unstamped";
  const keys = Object.keys(stamp).sort().join(",");
  const { commit, modified } = stamp as { commit?: unknown; modified?: unknown };
  if (keys === "commit" && commit === null) return "nogit";
  if (
    keys === "commit,modified" &&
    typeof commit === "string" &&
    COMMIT.test(commit) &&
    typeof modified === "boolean"
  ) {
    return modified ? `${commit.slice(0, 12)}.modified` : commit.slice(0, 12);
  }
  return "unstamped";
}
