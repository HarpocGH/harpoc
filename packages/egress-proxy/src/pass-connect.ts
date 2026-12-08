import { isIPv4 } from "node:net";
import { TokenPrincipalType, VaultError } from "@harpoc/shared";
import type { CallerContext } from "@harpoc/shared";
import { parseConnectTarget } from "./connect.js";

/** One host a blind tunnel may reach: `host` is `*`, `*.<suffix>`, or a name or address as `URL.hostname` spells it. */
export interface PassConnectEntry {
  host: string;
  port: number;
}

/** The hosts the agent named `agent` may reach through blind tunnels (`server start --proxy-pass-connect`), and its limits there. */
export interface PassConnectSpec {
  agent: string;
  entries: readonly PassConnectEntry[];
  /** The most blind tunnels the agent holds open at once; `MAX_PROXY_PASS_TUNNELS` where not given. */
  tunnels?: number;
  /** The agent's whole pass bucket, blind tunnels and requests without a placeholder: it holds `rate` and refills at `rate` a minute; the handles' limiter where not given. */
  rate?: number;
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

/** One `hosts=` entry, `<host>[:<port>]`, the port 443 unless written; `undefined` for a text that is no entry. */
export function parsePassConnectEntry(text: string): PassConnectEntry | undefined {
  const match = ENTRY.exec(text);
  if (match === null) return undefined;
  const port = match[2] === undefined ? DEFAULT_PORT : Number(match[2]);
  if (port > 65535) return undefined;
  const host = entryHost(match[1] as string, port);
  return host === undefined ? undefined : { host, port };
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

/**
 * The CONNECT target as `URL` spells it, where the caller's spec
 * (`passConnectSpec`) admits it there; `undefined` otherwise.
 */
export function passConnectTarget(
  spec: PassConnectSpec,
  authority: string,
  port: number,
): URL | undefined {
  let url: URL;
  try {
    url = new URL(`https://${authority}`);
  } catch {
    return undefined;
  }
  return passConnectAdmits(spec.entries, url.hostname, port) ? url : undefined;
}
