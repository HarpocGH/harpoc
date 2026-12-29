import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import {
  errnoOf,
  errnoToken,
  isDecimalInteger,
  normalizeAllowedHost,
  parseRestBaseUrl,
  renderVaultText,
  vaultText,
} from "@harpoc/shared";
import type { RestBaseUrlRefusal } from "@harpoc/shared";

/** Declared here, not in `http.ts`, so the bridge path loads no engine module. */
export const DEFAULT_MCP_HTTP_PORT = 3001;

export type PortParse = { ok: true; port: number } | { ok: false; message: string };

/**
 * `--port` for the Streamable HTTP transport. Returns a result rather than
 * exiting so the refusal is testable without spawning the binary; `main()`
 * writes the message and exits. Same predicate as every numeric flag of the
 * `harpoc` CLI — `0x10`, `1e2`, `5.0`, `+5` and `""` are typos, not ports.
 */
export function parseHttpPortOption(raw: string | undefined): PortParse {
  if (raw === undefined) return { ok: true, port: DEFAULT_MCP_HTTP_PORT };
  const port = Number(raw);
  if (!isDecimalInteger(raw) || port < 1 || port > 65535) {
    return {
      ok: false,
      message: `Error: Invalid port "${raw}". Must be 1-65535.\n`,
    };
  }
  return { ok: true, port };
}

export const MAX_LAUNCH_TOKEN_FILE_BYTES = 16 * 1024;

export type TokenFileRead = { ok: true; token: string } | { ok: false; message: string };

function unreadable(path: string, err: unknown): string {
  return `Error: Cannot read --token-file ${path} (${renderVaultText(vaultText`${errnoToken(errnoOf(err))}`)})\n`;
}

/**
 * `--token-file <path>` — the on-disk channel for the stdio launch token:
 * argv is readable by every local process for the server's whole
 * lifetime, so the token travels in a file or in `HARPOC_TOKEN`, never as an
 * argument. Read once at start, before any vault is opened; the content is
 * trimmed and never echoed — a refusal names the path only. The same result
 * shape as `parseHttpPortOption`, so `harpoc server start` and `harpoc-mcp`
 * refuse identically.
 * Read through one descriptor — opened once, fstat'ed and read bounded — so
 * the size cap and the bytes read are the same file.
 */
export function readLaunchTokenFile(path: string): TokenFileRead {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    return { ok: false, message: unreadable(path, err) };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      return { ok: false, message: `Error: --token-file ${path} is not a regular file.\n` };
    }
    if (stat.size > MAX_LAUNCH_TOKEN_FILE_BYTES) {
      return {
        ok: false,
        message: `Error: --token-file ${path} exceeds the 16 KiB launch-token limit.\n`,
      };
    }
    const buffer = Buffer.alloc(MAX_LAUNCH_TOKEN_FILE_BYTES + 1);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buffer, total, buffer.length - total, null);
      if (n === 0) break;
      total += n;
      if (total > MAX_LAUNCH_TOKEN_FILE_BYTES) {
        return {
          ok: false,
          message: `Error: --token-file ${path} exceeds the 16 KiB launch-token limit.\n`,
        };
      }
    }
    const token = buffer.subarray(0, total).toString("utf8").trim();
    if (token === "") {
      return { ok: false, message: `Error: --token-file ${path} is empty.\n` };
    }
    return { ok: true, token };
  } catch (err) {
    return { ok: false, message: unreadable(path, err) };
  } finally {
    closeSync(fd);
  }
}

export type OptionParse<T> = { ok: true; value: T } | { ok: false; message: string };

/** `--token-file` under `strict: false` parses to `true` when it carries no value; only a non-empty path passes. A value starting with `-` is the next flag `parseArgs` took as the path (`--token-file --allow-tokenless`); a path that starts with a dash is given as `./-name`. */
export function parseTokenFileOption(raw: unknown): OptionParse<string | undefined> {
  if (raw === undefined) return { ok: true, value: undefined };
  if (typeof raw === "string" && raw !== "" && !raw.startsWith("-")) {
    return { ok: true, value: raw };
  }
  return { ok: false, message: "Error: --token-file requires a path.\n" };
}

/** `--allow-tokenless=<anything>` parses to a string, which is truthy where the waiver is read and `!== true` where the stop row is written; only the bare flag passes. */
export function parseAllowTokenlessOption(raw: unknown): OptionParse<boolean> {
  if (raw === undefined || raw === false) return { ok: true, value: false };
  if (raw === true) return { ok: true, value: true };
  return { ok: false, message: "Error: --allow-tokenless takes no value.\n" };
}

/** A value starting with `-` is the next flag `parseArgs` took as the path (`--vault-dir --http`); a path that starts with a dash is given as `./-name`. One starting with white space is refused, since the store's driver trims the database's path alone. */
export function parseVaultDirOption(raw: unknown): OptionParse<string | undefined> {
  if (raw === undefined) return { ok: true, value: undefined };
  if (typeof raw === "string" && raw.trim() !== "" && raw !== raw.trimStart()) {
    return {
      ok: false,
      message:
        "Error: --vault-dir must not begin with white space; give such a directory by its absolute path.\n",
    };
  }
  if (typeof raw === "string" && raw.trim() !== "" && !raw.startsWith("-")) {
    return { ok: true, value: raw };
  }
  return { ok: false, message: "Error: --vault-dir requires a path.\n" };
}

const URL_REFUSALS: Readonly<Record<RestBaseUrlRefusal, string>> = {
  flag: "Error: --url requires a base URL.\n",
  not_a_url: "Error: --url is not an absolute URL.\n",
  scheme: "Error: --url must use http: or https:.\n",
  credentials: "Error: --url must not carry credentials; pass the token with --token-file.\n",
  query_or_fragment: "Error: --url must be a base URL, without a query or fragment.\n",
  plain_http_off_loopback:
    "Error: --url over plain http: is accepted for a loopback host only; use https:.\n",
};

/**
 * `harpoc-mcp --url <base>` — the REST server the bridge forwards to.
 * Only an http(s) base URL passes: no credentials (the token travels in
 * `--token-file`, never in an argument), no query or fragment (the client
 * appends `/api/v1/…` to it), and plain `http:` to a loopback host only — the
 * bearer would otherwise cross the network in cleartext. A refusal never
 * echoes the value, which may hold the very credential it refuses.
 */
export function parseUrlOption(raw: unknown): OptionParse<URL | undefined> {
  if (raw === undefined) return { ok: true, value: undefined };
  if (typeof raw !== "string" || raw.trim() === "") {
    return { ok: false, message: "Error: --url requires a base URL.\n" };
  }
  const parsed = parseRestBaseUrl(raw);
  if (parsed.ok) return { ok: true, value: parsed.url };
  return { ok: false, message: URL_REFUSALS[parsed.reason] };
}

const PQ_KEY_EXCHANGE = "pq-key-exchange";
/** Any kind of dash, since a text copied from a page can hold a typographic one. */
const BEGINS_PQ = /^\p{Dash}+pq/iu;

/** A token of `parseArgs`. */
interface ArgumentToken {
  kind: string;
  index: number;
  name?: string;
}

/**
 * A client hands on its list of arguments through no shell, which would take off the blanks and
 * the quotes that a slip leaves around one; a byte-order mark is white space to `trim`.
 */
function withoutBlanksAndQuotes(arg: string): string {
  return arg
    .trim()
    .replace(/^(["'])(.*)\1$/su, "$2")
    .trim();
}

/**
 * Judged on the arguments as they were given, not on what node read of them: `strict: false` drops
 * a misspelt option, one taken as another option's value and one behind a group such as
 * `-no-color`, whose inner dash ends the options, and a requirement dropped in silence fails open.
 * Behind such a group node counts the rest of it too, so an index there names no argument for sure:
 * the literal `--` is told by the argument, and an option has none behind it.
 */
function lostPqKeyExchange(
  args: readonly string[],
  tokens: readonly ArgumentToken[],
): string | undefined {
  const end = tokens.find(({ kind, index }) => kind !== "option" && args[index] === "--")?.index;
  for (const [at, given] of args.slice(0, end).entries()) {
    const arg = withoutBlanksAndQuotes(given);
    if (!BEGINS_PQ.test(arg)) continue;
    if (arg.split("=", 1)[0] !== `--${PQ_KEY_EXCHANGE}`) {
      return "Error: an option that begins with --pq is not known. The one harpoc-mcp takes is --pq-key-exchange.\n";
    }
    const read = tokens.some(
      ({ kind, index, name }) => kind === "option" && index === at && name === PQ_KEY_EXCHANGE,
    );
    if (!read) {
      return "Error: --pq-key-exchange is not read as an option where it stands. Give it ahead of any option typed with one dash, and not as another option's value.\n";
    }
  }
  return undefined;
}

/**
 * `--pq-key-exchange` is the bridge's requirement of its connection to `--url`. Refused with a
 * value, as `--allow-tokenless` is, and without `--url`: `strict: false` would swallow it there,
 * and a requirement nothing takes fails open. Over plain `http:` the client would refuse every call.
 */
export function parsePqKeyExchangeOption(
  raw: unknown,
  args: readonly string[],
  tokens: readonly ArgumentToken[],
  url: URL | undefined,
): OptionParse<boolean> {
  const lost = lostPqKeyExchange(args, tokens);
  if (lost !== undefined) return { ok: false, message: lost };
  if (raw === undefined || raw === false) return { ok: true, value: false };
  if (raw !== true) return { ok: false, message: "Error: --pq-key-exchange takes no value.\n" };
  if (url === undefined) {
    return {
      ok: false,
      message:
        "Error: --pq-key-exchange requires --url <base>. It governs the bridge's connection to that REST server and nothing else.\n",
    };
  }
  if (url.protocol !== "https:") {
    return {
      ok: false,
      message:
        "Error: --pq-key-exchange requires an https: --url. A connection over plain http: has no key exchange.\n",
    };
  }
  return { ok: true, value: true };
}

export type AllowedHostsParse = { ok: true; hosts: string[] } | { ok: false; message: string };

/**
 * `--allowed-host <name>` (repeatable) for the Streamable HTTP transport —
 * validated before any vault is opened, in the same result shape
 * as the port and token-file parsers. Entries are host names or IP literals
 * only; the listener adds the loopback names itself on a loopback bind. The
 * parameter admits the booleans `parseArgs` yields under `strict: false` — a
 * value-less `--allowed-host` parses as `true` — so such an entry is refused
 * by the flag's own message rather than crashing the launcher.
 */
export function parseAllowedHostsOption(
  raw: string | boolean | readonly (string | boolean)[] | undefined,
): AllowedHostsParse {
  const entries = raw === undefined ? [] : Array.isArray(raw) ? raw : [raw];
  const hosts: string[] = [];
  for (const entry of entries) {
    const normalized = typeof entry === "string" ? normalizeAllowedHost(entry) : null;
    if (normalized === null) {
      return {
        ok: false,
        message: `Error: Invalid --allowed-host "${String(entry)}": a host name or IP address, without scheme, path or port.\n`,
      };
    }
    hosts.push(normalized);
  }
  return { ok: true, hosts };
}
