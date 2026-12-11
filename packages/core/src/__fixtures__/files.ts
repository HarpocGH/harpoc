import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";

/** A node errno error with `code`, and `path` where one is given, as a failing file-system call throws it. */
export function ioError(code: string, path?: string): NodeJS.ErrnoException {
  const err = new Error(
    path === undefined ? `${code}: injected` : `${code}: injected, '${path}'`,
  ) as NodeJS.ErrnoException;
  err.code = code;
  if (path !== undefined) err.path = path;
  return err;
}

/** What stands at `path`: a digest of a file's bytes, `<directory>`, or null. */
export function storedForm(path: string): string | null {
  if (!existsSync(path)) return null;
  return statSync(path).isDirectory()
    ? "<directory>"
    : createHash("sha256").update(readFileSync(path)).digest("hex");
}
