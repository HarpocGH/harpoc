/** The response headers no kept-header entry keeps, beside every `proxy-*` name and `__proto__`. */
export const NEVER_KEPT_RESPONSE_HEADERS: readonly string[] = Object.freeze([
  "set-cookie",
  "set-cookie2",
  "authorization",
  "www-authenticate",
  "authentication-info",
  "location",
  "content-location",
]);

const NEVER_KEPT: ReadonlySet<string> = new Set(NEVER_KEPT_RESPONSE_HEADERS);
const NEVER_KEPT_PREFIX = "proxy-";

/** Whether a response header is never kept, whatever a policy names, without regard to case. */
export function isNeverKeptResponseHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return NEVER_KEPT.has(lower) || lower.startsWith(NEVER_KEPT_PREFIX) || lower === "__proto__";
}

/** Whether a kept-header entry can name only headers that are never kept. */
export function keptEntryNamesOnlyNeverKept(entry: string): boolean {
  const lower = entry.toLowerCase();
  if (!lower.endsWith("*")) return isNeverKeptResponseHeader(lower);
  return lower.slice(0, -1).startsWith(NEVER_KEPT_PREFIX);
}

function entryMatches(entry: string, name: string): boolean {
  const lower = entry.toLowerCase();
  return lower.endsWith("*") ? name.startsWith(lower.slice(0, -1)) : name === lower;
}

/** Whether a policy's kept-header entries keep a response header: an exact entry or a `*` entry's beginning, without regard to case. */
export function keepsResponseHeader(entries: readonly string[], name: string): boolean {
  if (isNeverKeptResponseHeader(name)) return false;
  const lower = name.toLowerCase();
  return entries.some((entry) => entryMatches(entry, lower));
}

/** The response headers the entries keep, each name in lower case, the lines of one name joined with `, `. */
export function pickKeptResponseHeaders(
  entries: readonly string[],
  headers: Readonly<Record<string, string | string[] | undefined>>,
): Record<string, string> {
  const kept: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || !keepsResponseHeader(entries, name)) continue;
    const lower = name.toLowerCase();
    const lines = typeof value === "string" ? value : value.join(", ");
    kept[lower] = Object.hasOwn(kept, lower) ? `${kept[lower] as string}, ${lines}` : lines;
  }
  return kept;
}
