import { VaultError } from "./errors.js";

/**
 * Listener host allowlist. Both HTTP listeners — the
 * MCP Streamable HTTP transport and the REST API — validate every request's
 * `Host` (and, when present, `Origin`) against one set: the operator's
 * `--allowed-host` entries plus, on a loopback bind, the three loopback
 * names and, under the name `localhost`, the address bound for it. Matching
 * is on the parsed hostname, port-agnostic and case-insensitive, so
 * `vault.example` admits `Host: vault.example:3001` and the
 * `Host: vault.example:443` a TLS-terminating proxy preserves; the raw header
 * is never compared and never echoed. A non-loopback bind without an entry is
 * refused before anything listens. Pure string logic — this module is
 * bundled into the Web UI like the rest of shared.
 */

/** Bind addresses whose listener never leaves the host (thesis §4.1). */
export const LOOPBACK_BIND_HOSTS: ReadonlySet<string> = new Set(["127.0.0.1", "::1", "localhost"]);

/**
 * The same three names as `URL.hostname` spells them — the IPv6 literal
 * bracketed — for every "plain http(s)/ws for loopback only" URL refinement
 * (the OAuth endpoint and WebSocket schemas, core's `isLoopback`) but
 * `isPlainUpstreamHost` and the ACME directory check that reads it, which
 * leave `localhost` out: the one declaration.
 */
export const LOOPBACK_URL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

const HOST_CHARS = /^[a-z0-9.:-]+$/;
const IPV6_CHARS = /^[0-9a-f:.]+$/;
const PORT = /^\d{1,5}$/;

export function isLoopbackBindHost(host: string): boolean {
  return LOOPBACK_BIND_HOSTS.has(host.trim().toLowerCase());
}

/** Exactly the two literals `127.0.0.1` and `[::1]`, as `URL.hostname` spells them; `localhost` is left out because the system resolves it at connect. */
export function isPlainUpstreamHost(hostname: string): boolean {
  return hostname === "127.0.0.1" || hostname === "[::1]";
}

/** The name `localhost` in any ASCII case: a name the system resolves, whose answers `isLoopbackAddress` judges. A trailing dot or a name under it is another name. */
export function isLoopbackName(host: string): boolean {
  return host.toLowerCase() === "localhost";
}

const DECIMAL_OCTET = /^(?:0|[1-9]\d{0,2})$/;
const HEXTET = /^[0-9a-f]{1,4}$/i;

function ipv4Octets(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => (DECIMAL_OCTET.test(part) ? Number(part) : 256));
  return octets.every((octet) => octet <= 255) ? octets : null;
}

function ipv6Hextets(text: string): number[] | null {
  let hex = text;
  const lastColon = text.lastIndexOf(":");
  if (text.includes(".")) {
    const octets = ipv4Octets(text.slice(lastColon + 1));
    if (octets === null) return null;
    const [a, b, c, d] = octets as [number, number, number, number];
    hex = `${text.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = hex.split("::");
  if (halves.length > 2) return null;
  const groupsOf = (half: string): string[] => (half === "" ? [] : half.split(":"));
  const head = groupsOf(halves[0] as string);
  const tail = halves.length === 2 ? groupsOf(halves[1] as string) : [];
  if (![...head, ...tail].every((group) => HEXTET.test(group))) return null;
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  return [...head, ...Array<string>(missing).fill("0"), ...tail].map((group) =>
    Number.parseInt(group, 16),
  );
}

/**
 * An address the system answered, judged loopback: `127.0.0.0/8`, `::1` and
 * `::ffff:127.0.0.0/104`, in any spelling of the address alone — no brackets,
 * no zone, no name. Pure string logic, so shared stays free of `node:net`.
 */
export function isLoopbackAddress(address: string): boolean {
  const octets = ipv4Octets(address);
  if (octets !== null) return octets[0] === 127;
  const hextets = ipv6Hextets(address);
  if (hextets === null) return false;
  const leadingZeros = hextets.slice(0, 5).every((hextet) => hextet === 0);
  if (leadingZeros && hextets[5] === 0 && hextets[6] === 0) return hextets[7] === 1;
  return leadingZeros && hextets[5] === 0xffff && (hextets[6] as number) >> 8 === 127;
}

const IPV4_LOOPBACK = /^127(?:\.\d{1,3}){3}$/;

/**
 * The vault host's own loopback as an sftp render entry's host may spell it:
 * `localhost` in any case and with trailing dots, a
 * `*.localhost` name (RFC 6761), `127.0.0.0/8` and `0.0.0.0`, which Linux
 * connects to the local host. For a host that passed the ssh host charset,
 * which is ASCII.
 */
export function isLoopbackSshHost(host: string): boolean {
  let end = host.length;
  while (end > 0 && host[end - 1] === ".") end--;
  const name = host.slice(0, end).toLowerCase();
  return (
    LOOPBACK_BIND_HOSTS.has(name) ||
    name.endsWith(".localhost") ||
    IPV4_LOOPBACK.test(name) ||
    name === "0.0.0.0"
  );
}

/**
 * One `--allowed-host` entry as the set stores it: trimmed, lowercased, IPv6
 * brackets stripped. Null for anything but a host name or IP literal — a
 * scheme, a path, a port or a stray character is an operator mistake, not a
 * name clients send. A leading hyphen is refused too (RFC 952/1123: no label
 * starts with one), so a repeatable `--allowed-host` cannot swallow the next
 * flag as an entry and turn a start-time refusal into a listener that 403s
 * every request.
 */
export function normalizeAllowedHost(entry: string): string | null {
  const trimmed = entry.trim().toLowerCase();
  const unbracketed =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (unbracketed === "" || unbracketed.startsWith("-") || !HOST_CHARS.test(unbracketed))
    return null;
  // A colon is legal only inside an IPv6 literal, which carries at least two.
  if (unbracketed.includes(":")) {
    if (!IPV6_CHARS.test(unbracketed) || unbracketed.split(":").length < 3) return null;
  }
  return unbracketed;
}

/**
 * The hostname of an RFC 9110 `Host` value (`host [":" port]`), lowercased,
 * IPv6 brackets stripped, the port dropped; null when absent or unparsable.
 */
export function parseHostHeader(value: string | undefined): string | null {
  if (value === undefined) return null;
  const trimmed = value.trim().toLowerCase();
  if (trimmed === "") return null;
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end < 0) return null;
    const rest = trimmed.slice(end + 1);
    if (rest !== "" && !(rest.startsWith(":") && PORT.test(rest.slice(1)))) return null;
    const literal = trimmed.slice(1, end);
    return literal !== "" && IPV6_CHARS.test(literal) ? literal : null;
  }
  const colon = trimmed.indexOf(":");
  const host = colon < 0 ? trimmed : trimmed.slice(0, colon);
  if (colon >= 0 && !PORT.test(trimmed.slice(colon + 1))) return null;
  return host !== "" && HOST_CHARS.test(host) && !host.includes(":") ? host : null;
}

/**
 * The hostname of an `Origin` value; null when it is not a URL (an opaque
 * `null` included) or when its hostname is not one `parseHostHeader` would
 * accept. `URL` leaves a non-special scheme's authority almost unvalidated
 * (`foo://a"b` parses), so the same character class gates both headers and
 * such a value is refused as unparsable rather than reaching a refusal
 * message.
 */
export function parseOriginHeader(value: string | undefined): string | null {
  if (value === undefined) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    const literal = host.slice(1, -1);
    return literal !== "" && IPV6_CHARS.test(literal) ? literal : null;
  }
  return host !== "" && HOST_CHARS.test(host) && !host.includes(":") ? host : null;
}

/**
 * Refuse a bind the allowlist cannot cover: a non-loopback address with no
 * entry, or an entry that is not a host name. Called by both listeners
 * before anything is bound and by both binaries before any vault is opened.
 */
export function assertBindAllowed(bindHost: string, allowedHosts: readonly string[]): void {
  for (const entry of allowedHosts) {
    if (normalizeAllowedHost(entry) === null) {
      throw VaultError.invalidInput(
        `Invalid allowed host "${entry}": a host name or IP address, without scheme, path or port`,
      );
    }
  }
  if (!isLoopbackBindHost(bindHost) && allowedHosts.length === 0) {
    throw VaultError.invalidInput(
      `A non-loopback bind (${bindHost}) requires --allowed-host <name> naming every host name clients use to reach this listener (repeatable); loopback binds allow 127.0.0.1, ::1 and localhost automatically`,
    );
  }
}

/**
 * The set a listener checks against: the entries, plus the loopback names on a
 * loopback bind and, under the name `localhost`, `boundAddress`, the one
 * address the listener binds for it — it stands in the launch link, and an
 * address literal of the listener's own socket cannot be rebound. It is held
 * as a browser writes it into `Host` (`::ffff:127.0.0.1` as `::ffff:7f00:1`).
 */
export function buildAllowedHostSet(
  bindHost: string,
  allowedHosts: readonly string[],
  boundAddress?: string,
): ReadonlySet<string> {
  const allowed = new Set<string>();
  for (const entry of allowedHosts) {
    const normalized = normalizeAllowedHost(entry);
    if (normalized !== null) allowed.add(normalized);
  }
  if (isLoopbackBindHost(bindHost)) {
    for (const name of LOOPBACK_BIND_HOSTS) allowed.add(name);
  }
  if (
    boundAddress !== undefined &&
    isLoopbackName(bindHost.trim()) &&
    isLoopbackAddress(boundAddress)
  ) {
    const literal = boundAddress.includes(":") ? `[${boundAddress}]` : boundAddress;
    const spelled = parseOriginHeader(`http://${literal}`);
    if (spelled !== null) allowed.add(spelled);
  }
  return allowed;
}

export type HostCheck =
  { ok: true } | { ok: false; header: "Host" | "Origin"; hostname: string | null };

/**
 * The allow decision for one request. `Host` must parse and be listed;
 * `Origin` is checked only when present (API clients send none, a browser
 * always does) and must parse to a listed name — an unparsable value refuses.
 */
export function checkRequestHost(
  headers: { host?: string; origin?: string },
  allowed: ReadonlySet<string>,
): HostCheck {
  const host = parseHostHeader(headers.host);
  if (host === null || !allowed.has(host)) {
    return { ok: false, header: "Host", hostname: host };
  }
  if (headers.origin !== undefined) {
    const origin = parseOriginHeader(headers.origin);
    if (origin === null || !allowed.has(origin)) {
      return { ok: false, header: "Origin", hostname: origin };
    }
  }
  return { ok: true };
}
