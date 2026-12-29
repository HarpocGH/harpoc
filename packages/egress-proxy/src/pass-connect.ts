import { isIPv4 } from "node:net";
import { TokenPrincipalType, VaultError } from "@harpoc/shared";
import type { CallerContext } from "@harpoc/shared";
import { parseConnectTarget } from "./connect.js";

/** One host a blind tunnel may reach: `host` is `*`, `*.<suffix>`, or a name or address as `URL.hostname` spells it. */
export interface PassConnectEntry {
  host: string;
  port: number;
}

/** One name a spec denies: `host` is a name or `*.<suffix>` as `URL.hostname` spells it; every port where `port` is not given. */
export interface PassConnectDenyEntry {
  host: string;
  port?: number;
}

/** The hosts the agent named `agent` may reach through blind tunnels (`server start --proxy-pass-connect`), and its limits there. */
export interface PassConnectSpec {
  agent: string;
  entries: readonly PassConnectEntry[];
  /** The names never carried for the agent without a secret, whatever `entries` admits (`passConnectDenies`). */
  deny?: readonly PassConnectDenyEntry[];
  /** The most blind tunnels the agent holds open at once; `MAX_PROXY_PASS_TUNNELS` where not given. */
  tunnels?: number;
  /** The agent's whole pass bucket, blind tunnels and requests without a placeholder: it holds `rate` and refills at `rate` a minute; the handles' limiter where not given. */
  rate?: number;
  /** The upstream connection of each of the agent's requests without a placeholder must have a post-quantum key exchange, else the request is refused `PQ_KEY_EXCHANGE_REQUIRED`; its blind tunnels are not judged. */
  pq?: "require";
}

/** A spec's `tunnels` and `rate`, where given, are whole numbers of at least 1 (`INVALID_INPUT`); their upper bounds are the CLI's. */
export function assertPassConnectLimits(spec: PassConnectSpec): void {
  for (const [key, value] of [
    ["tunnels", spec.tunnels],
    ["rate", spec.rate],
  ] as const) {
    if (value === undefined || (Number.isInteger(value) && value >= 1)) continue;
    throw VaultError.invalidInput(
      `Egress proxy: the blind-tunnel spec of agent ${JSON.stringify(spec.agent)} has ${key} ${String(value)}, not a whole number of at least 1`,
    );
  }
}

/** A spec's `pq`, where given, is `require` (`INVALID_INPUT`): any other value would be a requirement nothing enforces. */
export function assertPassConnectPq(spec: PassConnectSpec): void {
  if (spec.pq === undefined || spec.pq === "require") return;
  throw VaultError.invalidInput(
    `Egress proxy: the blind-tunnel spec of agent ${JSON.stringify(spec.agent)} has a pq that is not "require"`,
  );
}

/** No two specs name one agent (`INVALID_INPUT`): a second spec's hosts and limits would go unread. */
export function assertOneSpecPerAgent(specs: readonly PassConnectSpec[]): void {
  const agents = new Set<string>();
  for (const { agent } of specs) {
    if (agents.has(agent)) {
      throw VaultError.invalidInput(
        `Egress proxy: agent ${JSON.stringify(agent)} is named by two blind-tunnel specs (one spec per agent)`,
      );
    }
    agents.add(agent);
  }
}

/** The spec that names the caller's agent — type `agent` and that id —, or undefined; one spec per agent (`assertOneSpecPerAgent`), else the first. */
export function passConnectSpec(
  specs: readonly PassConnectSpec[],
  caller: CallerContext,
): PassConnectSpec | undefined {
  if (caller.principal_type !== TokenPrincipalType.AGENT) return undefined;
  return specs.find((spec) => spec.agent === caller.principal_id);
}

const DEFAULT_PORT = 443;

/** `<host>[:<port>]`: a bracketed IPv6 literal or a host without `:` or brackets, and a port of digits without a leading zero. */
const ENTRY = /^(\[[^\]]*\]|[^:[\]]+)(?::([1-9]\d{0,4}))?$/;

/** What `URL` would read as a separator, decode, drop or keep in a host — and the wildcard, which only `*` and a leading `*.` may hold. */
const NOT_A_HOST_CHARACTER = /[\s\p{Cc}/\\?#@%*]/u;

const IPV6_LITERAL = /^\[[0-9a-f:.]+\]$/i;

/**
 * `text` as `URL.hostname` spells it, where `parseConnectTarget`'s authority
 * grammar reads that spelling at `port` — a host a CONNECT can name;
 * `undefined` otherwise.
 */
function connectable(text: string, port: number): string | undefined {
  let hostname: string;
  try {
    hostname = new URL(`https://${text}/`).hostname;
  } catch {
    return undefined;
  }
  return parseConnectTarget(`${hostname}:${port}`).ok ? hostname : undefined;
}

/** An address as `URL.hostname` spells one: a bracketed IPv6 literal or a dotted quad, the form `URL` gives every IPv4 spelling it reads. */
function isAddress(hostname: string): boolean {
  return hostname.startsWith("[") || isIPv4(hostname);
}

function entryHost(text: string, port: number): string | undefined {
  if (text === "*") return text;
  if (text.startsWith("[")) return IPV6_LITERAL.test(text) ? connectable(text, port) : undefined;
  const wildcard = text.startsWith("*.");
  const name = wildcard ? text.slice(2) : text;
  if (name === "" || NOT_A_HOST_CHARACTER.test(name)) return undefined;
  const hostname = connectable(name, port);
  if (hostname === undefined || !wildcard) return hostname;
  return isAddress(hostname) ? undefined : `*.${hostname}`;
}

/** `<host>[:<port>]` as both entries read it, the port only where written. */
function readEntry(text: string): PassConnectDenyEntry | undefined {
  const match = ENTRY.exec(text);
  if (match === null) return undefined;
  const port = match[2] === undefined ? undefined : Number(match[2]);
  if (port !== undefined && port > 65535) return undefined;
  const host = entryHost(match[1] as string, port ?? DEFAULT_PORT);
  if (host === undefined) return undefined;
  return port === undefined ? { host } : { host, port };
}

/** One `hosts=` entry, `<host>[:<port>]`, the port 443 unless written; `undefined` for a text that is no entry. */
export function parsePassConnectEntry(text: string): PassConnectEntry | undefined {
  const read = readEntry(text);
  return read === undefined ? undefined : { host: read.host, port: read.port ?? DEFAULT_PORT };
}

/** One `deny=` entry: a name or `*.<suffix>` as `URL.hostname` spells it, `port` only where written; undefined for a text that is none. */
export function parsePassConnectDenyEntry(text: string): PassConnectDenyEntry | undefined {
  const read = readEntry(text);
  if (read === undefined || read.host === "*" || isAddress(read.host)) return undefined;
  return read;
}

/** Whether the deny entry's host covers `host`: its own text, or a `*.<suffix>` that `host` ends under. */
function denyCovers(denied: string, host: string): boolean {
  return denied === host || (denied.startsWith("*.") && host.endsWith(denied.slice(1)));
}

/** `hostname` without its trailing dots, in one pass: `/\.+$/` backtracks quadratically over a long run of dots inside a host. */
export function withoutTrailingDots(hostname: string): string {
  let end = hostname.length;
  while (end > 0 && hostname[end - 1] === ".") end--;
  return hostname.slice(0, end);
}

/** Whether the spec denies `hostname` (as `URL.hostname` spells it, trailing dots dropped here) at `port`; never an address. */
export function passConnectDenies(spec: PassConnectSpec, hostname: string, port: number): boolean {
  const host = withoutTrailingDots(hostname);
  if (isAddress(host)) return false;
  return (spec.deny ?? []).some(
    (entry) => (entry.port === undefined || entry.port === port) && denyCovers(entry.host, host),
  );
}

/** Whether `deny` leaves nothing of a `hosts` entry. */
export function passConnectDeniedWhole(
  entry: PassConnectEntry,
  deny: readonly PassConnectDenyEntry[],
): boolean {
  if (entry.host === "*" || isAddress(entry.host)) return false;
  return deny.some(
    (denied) =>
      (denied.port === undefined || denied.port === entry.port) &&
      denyCovers(denied.host, entry.host),
  );
}

/** An entry as the trail writes it: `<host>:<port>`, or `<host>` for a deny entry without a port. */
export function passConnectEntryText(entry: PassConnectEntry | PassConnectDenyEntry): string {
  return entry.port === undefined ? entry.host : `${entry.host}:${String(entry.port)}`;
}

/** `INVALID_INPUT` for a deny entry the reader would not have given, and for a `hosts` entry denied whole. */
export function assertPassConnectDeny(spec: PassConnectSpec): void {
  const deny = spec.deny ?? [];
  const agent = JSON.stringify(spec.agent);
  for (const entry of deny) {
    const read = parsePassConnectDenyEntry(passConnectEntryText(entry));
    if (read !== undefined && read.host === entry.host && read.port === entry.port) continue;
    throw VaultError.invalidInput(
      `Egress proxy: the blind-tunnel spec of agent ${agent} holds a deny entry its reader would not have given (a name or *.<suffix> as the URL parser spells it, a port from 1 to 65535)`,
    );
  }
  if (spec.entries.some((entry) => passConnectDeniedWhole(entry, deny))) {
    throw VaultError.invalidInput(
      `Egress proxy: the blind-tunnel spec of agent ${agent} holds a hosts entry its deny leaves nothing of`,
    );
  }
}

function admitsHost(host: string, hostname: string, address: boolean): boolean {
  if (host === "*") return !address;
  if (host.startsWith("*.")) return !address && hostname.endsWith(host.slice(1));
  return host === hostname;
}

/** Whether an entry admits `hostname` (as `URL.hostname` spells it) at `port`: `*` and `*.<suffix>` admit names only, an address only its own entry. */
export function passConnectAdmits(
  entries: readonly PassConnectEntry[],
  hostname: string,
  port: number,
): boolean {
  const address = isAddress(hostname);
  return entries.some((entry) => entry.port === port && admitsHost(entry.host, hostname, address));
}
