/** What a binary names of an error its program does not load by, each as node's documentation of errors lists it. */
export const LOAD_CODES: readonly string[] = Object.freeze([
  "ERR_MODULE_NOT_FOUND",
  "MODULE_NOT_FOUND",
  "ERR_DLOPEN_FAILED",
  "ERR_PACKAGE_PATH_NOT_EXPORTED",
  "EACCES",
  "ENOENT",
  "EMFILE",
]);

export function loadCodeOf(err: unknown): string | undefined {
  try {
    const code: unknown =
      typeof err === "object" && err !== null ? (err as { code?: unknown }).code : undefined;
    return typeof code === "string" && LOAD_CODES.includes(code) ? code : undefined;
  } catch {
    return undefined;
  }
}
