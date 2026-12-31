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

/** Every option of `harpoc-mcp`. `token` is declared only to be refused, in words of its own. */
export const LAUNCH_OPTIONS = {
  token: { type: "string" },
  "token-file": { type: "string" },
  "allow-tokenless": { type: "boolean" },
  "vault-dir": { type: "string" },
  url: { type: "string" },
  "pq-key-exchange": { type: "boolean" },
  http: { type: "boolean" },
  port: { type: "string" },
  host: { type: "string" },
  "allowed-host": { type: "string", multiple: true },
} as const;

/** `--allowed-host` is refused without `--http` too, by name. */
const TAKEN_BESIDE_HTTP: ReadonlySet<string> = new Set(["host", "port"]);
/**
 * A flag taken as a value. Any kind of dash, since a text copied from a page can hold a typographic
 * one, and behind blanks and quotes too, since a client hands on its list of arguments through no
 * shell, which would take them off; a byte-order mark is white space.
 */
const BEGINS_WITH_DASH = /^[\s"']*\p{Dash}/u;

/** A token of `parseArgs`. */
interface ArgumentToken {
  kind: string;
  index: number;
  name?: string;
  value?: string | undefined;
  inlineValue?: boolean | undefined;
}

/** The index of the argument of this token that the program does not take, if there is one. */
function untakenIndex(token: ArgumentToken, http: boolean): number | undefined {
  const { kind, index, name, value, inlineValue } = token;
  if (kind !== "option" || name === undefined) return index;
  if (!Object.hasOwn(LAUNCH_OPTIONS, name)) return index;
  if (TAKEN_BESIDE_HTTP.has(name) && !http) return index;
  if (LAUNCH_OPTIONS[name as keyof typeof LAUNCH_OPTIONS].type === "boolean") {
    return value === undefined ? undefined : index;
  }
  if (value === undefined) return index;
  if (!BEGINS_WITH_DASH.test(value)) return undefined;
  return inlineValue === true ? index : index + 1;
}

/**
 * The refusal of the first argument that `harpoc-mcp` does not take, or `undefined`: one passed
 * over in silence opens the default vault for a misspelt `--vault-dir` and loses a requirement.
 * Judged on the tokens of `strict: false`, since the error of node's strict form quotes the
 * argument, which can be a token: the text names it by its place alone.
 */
export function refuseUntakenArgument(tokens: readonly ArgumentToken[]): string | undefined {
  const http = tokens.some(({ kind, name }) => kind === "option" && name === "http");
  for (const token of tokens) {
    const index = untakenIndex(token, http);
    if (index === undefined) continue;
    return (
      `Error: argument ${String(index + 1)} after the program's path is not one harpoc-mcp takes there. ` +
      "An option is given exactly as it is spelt, so a blank, a quote or an invisible character in the argument counts, and a value does not begin with a dash, nor with a blank or a quote and then a dash (give such a path as ./-name). " +
      "harpoc-mcp takes --vault-dir <path>, --token-file <path>, --allow-tokenless, --url <base>, --pq-key-exchange, --http and, beside --http only, --host <address>, --port <number> and --allowed-host <name>.\n"
    );
  }
  return undefined;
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
  white_space: "Error: --url must not contain white space or a control character.\n",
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
  if (typeof raw !== "string" || raw === "") {
    return { ok: false, message: "Error: --url requires a base URL.\n" };
  }
  const parsed = parseRestBaseUrl(raw);
  if (parsed.ok) return { ok: true, value: parsed.url };
  return { ok: false, message: URL_REFUSALS[parsed.reason] };
}

/**
 * `--pq-key-exchange` is the bridge's requirement of its connection to `--url`. Refused with a
 * value, as `--allow-tokenless` is, and without `--url`: a requirement nothing takes fails open.
 * Over plain `http:` the client would refuse every call.
 */
export function parsePqKeyExchangeOption(raw: unknown, url: URL | undefined): OptionParse<boolean> {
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
