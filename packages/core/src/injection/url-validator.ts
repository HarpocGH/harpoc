import { promises as dns } from "node:dns";
import { isIPv4, isIPv6 } from "node:net";
import type { TextPart } from "@harpoc/shared";
import {
  ErrorCode,
  LOOPBACK_BIND_HOSTS,
  LOOPBACK_URL_HOSTS,
  VaultError,
  renderVaultText,
  token,
  vaultText,
} from "@harpoc/shared";
import { errnoToken } from "./error-words.js";
import { outside } from "./output-sanitizer.js";

/** RFC 1918 and link-local IPv4 ranges. */
const PRIVATE_IPV4_RANGES: [number, number, number][] = [
  // 10.0.0.0/8
  [10, 0, 8],
  // 172.16.0.0/12
  [172, 16, 12],
  // 192.168.0.0/16
  [192, 168, 16],
  // 169.254.0.0/16 (link-local)
  [169, 254, 16],
];

/**
 * Check if an IP address is private, loopback, link-local or unspecified. An
 * IPv6 literal is classified in the canonical form `URL.hostname` gives it.
 */
export function isPrivateIp(ip: string): boolean {
  const normalized = canonicalIpv6(ip.replace(/^\[|\]$/g, ""));

  // IPv4-mapped IPv6 (::ffff:x.x.x.x or ::ffff:XXXX:XXXX hex) — extract IPv4 part and recurse
  // Dotted-decimal form: ::ffff:192.168.1.1
  const ffmpDotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i.exec(normalized);
  if (ffmpDotted?.[1]) {
    return isPrivateIp(ffmpDotted[1]);
  }

  // Hex form: ::ffff:c0a8:0101 (as produced by URL parser)
  const ffmpHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(normalized);
  if (ffmpHex?.[1] && ffmpHex[2]) {
    const high = parseInt(ffmpHex[1], 16);
    const low = parseInt(ffmpHex[2], 16);
    const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
    return isPrivateIp(ipv4);
  }

  // IPv4
  const parts = ip.split(".");
  if (parts.length === 4) {
    const octets = parts.map(Number);
    if (octets.some((o) => isNaN(o) || o < 0 || o > 255)) return false;

    for (const [prefix0, prefix1, cidr] of PRIVATE_IPV4_RANGES) {
      if (cidr === 8 && octets[0] === prefix0) return true;
      if (
        cidr === 12 &&
        octets[0] === prefix0 &&
        (octets[1] ?? 0) >= prefix1 &&
        (octets[1] ?? 0) <= prefix1 + 15
      )
        return true;
      if (cidr === 16 && octets[0] === prefix0 && octets[1] === prefix1) return true;
    }

    // Loopback 127.0.0.0/8
    if (octets[0] === 127) return true;

    // 0.0.0.0/8 — routes to localhost on many OSes
    if (octets[0] === 0) return true;

    return false;
  }

  // IPv6 loopback ::1 and unspecified :: (the twin of 0.0.0.0/8), then ULA
  // fc00::/7 and link-local fe80::/10 by the first hextet — on an IPv6 literal
  // only: a hostname whose leading hex run reads inside a block (fdcc.io) goes
  // to DNS, whose address is re-checked.
  const normalizedLower = normalized.toLowerCase();
  if (normalizedLower === "::1") return true;
  if (normalizedLower === "::") return true;
  if (!isIPv6(normalizedLower)) return false;
  if (isUniqueLocal(normalizedLower)) return true;
  if (isLinkLocal(normalizedLower)) return true;

  return false;
}

/** The hex digits, `:` and `.` of an IPv6 literal — the input `canonicalIpv6` canonicalises. */
const IPV6_LITERAL_ALPHABET = /^[0-9a-f:.]+$/i;

/** Four dot-separated digit groups — the IPv4 shape `isIpAddress` reads; `isIPv4` decides whether it is a literal. */
const IPV4_DOTTED_QUAD = /^\d{1,3}(\.\d{1,3}){3}$/;

/** An IPv6 literal compressed and lowercased as the WHATWG URL parser renders it; anything else unchanged. */
function canonicalIpv6(host: string): string {
  if (!host.includes(":")) return host;
  if (!IPV6_LITERAL_ALPHABET.test(host)) return host;
  try {
    return new URL(`http://[${host}]/`).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return host;
  }
}

/** The first hextet read numerically (`NaN` for a `::`-leading literal), so a block is a mask, not a text prefix. */
function firstHextet(ipv6: string): number {
  return Number.parseInt(ipv6.split(":")[0] ?? "", 16);
}

/** fc00::/7 — the canonical `fc::1` (`00fc::1`) is not ULA. */
function isUniqueLocal(ipv6: string): boolean {
  return (firstHextet(ipv6) & 0xfe00) === 0xfc00;
}

/** fe80::/10 — `fe81::1` through `febf::1` are link-local too, `fec0::1` is not. */
function isLinkLocal(ipv6: string): boolean {
  return (firstHextet(ipv6) & 0xffc0) === 0xfe80;
}

/**
 * Check if a hostname is a loopback address.
 */
export function isLoopback(hostname: string): boolean {
  const name = hostname.toLowerCase();
  return LOOPBACK_URL_HOSTS.has(name) || LOOPBACK_BIND_HOSTS.has(name);
}

export interface ValidatedUrl {
  url: URL;
  /**
   * Every address returned by the pre-flight A/AAAA lookup — set only when DNS
   * was performed (public hostnames). Callers must pin the connection to these
   * addresses so the socket cannot be re-resolved between validation and connect.
   */
  resolvedAddresses?: string[];
}

/**
 * The secure/insecure scheme pair `validateUrl` enforces — `insecure` is
 * permitted only for loopback targets, `secure` is permitted anywhere.
 * Defaults to HTTP(S); the WebSocket injector reuses the same SSRF/DNS-rebinding
 * logic below with {@link WS_SCHEMES} instead of duplicating it.
 */
export interface UrlSchemePolicy {
  secure: string;
  insecure: string;
}

const HTTP_SCHEMES: UrlSchemePolicy = { secure: "https:", insecure: "http:" };

/** Mirrors the loopback-only `ws:` / anywhere `wss:` policy the shared
 * `websocketActionSchema` already enforces (schemas.ts `websocketUrlSchema`). */
export const WS_SCHEMES: UrlSchemePolicy = { secure: "wss:", insecure: "ws:" };

const SCHEME_WORDS: readonly string[] = [
  HTTP_SCHEMES.secure,
  HTTP_SCHEMES.insecure,
  WS_SCHEMES.secure,
  WS_SCHEMES.insecure,
];

/**
 * What a use hands the validator: the part that names its target where a
 * refusal quotes the URL or the host, and the context's list, which the DNS
 * answer is redacted with. Without it every refusal is built from strings.
 */
export interface ValidationSubject {
  parts: TextPart;
  values: readonly string[];
}

/**
 * Validate a URL for use in secret injection.
 *
 * Rules:
 * - Must be a valid URL
 * - Must use the secure scheme (exception: the insecure scheme for loopback)
 * - Must not target private/internal IP ranges (SSRF prevention)
 * - DNS resolution is checked to prevent DNS rebinding attacks
 *
 * `schemes` defaults to HTTP(S); pass {@link WS_SCHEMES} to validate a
 * `ws:`/`wss:` target with the exact same SSRF/DNS-rebinding checks.
 *
 * Returns the validated URL and every resolved IP address (if DNS was performed;
 * all addresses are re-checked against the SSRF policy). Callers must pin the
 * connection to the resolved addresses, closing the TOCTOU window DNS rebinding
 * would otherwise open between validation and connect.
 */
export async function validateUrl(
  urlStr: string,
  schemes: UrlSchemePolicy = HTTP_SCHEMES,
  subject?: ValidationSubject,
): Promise<ValidatedUrl> {
  let url: URL;
  try {
    url = new URL(urlStr);
  } catch {
    throw new VaultError(
      ErrorCode.URL_INVALID,
      subject === undefined ? `Invalid URL: ${urlStr}` : vaultText`Invalid URL: ${subject.parts}`,
    );
  }

  const hostname = url.hostname;

  // Scheme check
  if (url.protocol === schemes.insecure) {
    if (!isLoopback(hostname)) {
      throw new VaultError(
        ErrorCode.URL_HTTPS_REQUIRED,
        subject === undefined
          ? `${schemes.insecure} is only allowed for loopback addresses (localhost, 127.0.0.1, ::1)`
          : vaultText`${token(schemes.insecure, SCHEME_WORDS)} is only allowed for loopback addresses (localhost, 127.0.0.1, ::1)`,
      );
    }
  } else if (url.protocol !== schemes.secure) {
    throw new VaultError(
      ErrorCode.URL_HTTPS_REQUIRED,
      subject === undefined
        ? `Only ${schemes.secure} URLs are allowed, got ${url.protocol}`
        : vaultText`Only ${token(schemes.secure, SCHEME_WORDS)} URLs are allowed`,
    );
  }

  // SSRF check — skip for loopback
  if (!isLoopback(hostname) && isPrivateIp(hostname)) {
    throw new VaultError(
      ErrorCode.SSRF_BLOCKED,
      subject === undefined
        ? `SSRF blocked: ${hostname} resolves to a private/internal IP address`
        : vaultText`SSRF blocked: ${subject.parts} resolves to a private/internal IP address`,
    );
  }

  // DNS rebinding protection: resolve every A/AAAA address up front and check
  // each one — the full set is returned so the connection can be pinned to it.
  let resolvedAddresses: string[] | undefined;
  if (!isLoopback(hostname) && !isPrivateIp(hostname) && !isIpAddress(hostname)) {
    try {
      const results = await dns.lookup(hostname, { all: true });
      if (results.length === 0) {
        throw new VaultError(
          ErrorCode.DNS_RESOLUTION_FAILED,
          subject === undefined
            ? `DNS resolution failed for ${hostname}: no addresses returned`
            : vaultText`DNS resolution failed for ${subject.parts}: no addresses returned`,
        );
      }
      for (const { address } of results) {
        if (isPrivateIp(address)) throw privateAnswer(hostname, address, subject);
      }
      resolvedAddresses = results.map((result) => result.address);
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw failedLookup(hostname, err, subject);
    }
  }

  return { url, resolvedAddresses };
}

function errnoCode(err: unknown): unknown {
  return err instanceof Error ? (err as NodeJS.ErrnoException).code : undefined;
}

function privateAnswer(
  hostname: string,
  address: string,
  subject: ValidationSubject | undefined,
): VaultError {
  return new VaultError(
    ErrorCode.SSRF_BLOCKED,
    subject === undefined
      ? `SSRF blocked: ${hostname} resolves to private IP ${address}`
      : vaultText`SSRF blocked: ${subject.parts} resolves to private IP ${outside(address, subject.values)}`,
  );
}

function failedLookup(
  hostname: string,
  err: unknown,
  subject: ValidationSubject | undefined,
): VaultError {
  const code = errnoToken(errnoCode(err));
  return new VaultError(
    ErrorCode.DNS_RESOLUTION_FAILED,
    subject === undefined
      ? `DNS resolution failed for ${hostname}: ${renderVaultText(vaultText`${code}`)}`
      : vaultText`DNS resolution failed for ${subject.parts}: ${code}`,
  );
}

/** Check if a string looks like an IP address (v4 or v6). */
function isIpAddress(host: string): boolean {
  const normalized = host.replace(/^\[|\]$/g, "");
  // IPv4: four dot-separated octets
  if (IPV4_DOTTED_QUAD.test(normalized)) return true;
  // IPv6: contains a colon
  if (normalized.includes(":")) return true;
  return false;
}

/**
 * A bare host the floor can classify as what the dialer will dial: not empty,
 * no whitespace, control or non-ASCII character, brackets only as one `[<IPv6 literal>]`
 * pair, no `@`, a bracketed or `:`-bearing host that is an IPv6 literal
 * spelled in the IPv6-literal alphabet alone — `isIPv6` as the dialer judges
 * it (so `1:2:3` and `:::` are not literals), the alphabet keeping a zone id
 * out — and a four-part dotted-digit host that is an IPv4 literal by `isIPv4`
 * (so `012.0.0.1`, which a dotted-octal `inet_aton` reads as `10.0.0.1`, and
 * `999.1.1.1` are not). Anything else (`::1]@[2001:db8::1`, a tab inside
 * `::1`, `8.8.8.8]`, the empty string) would otherwise pass as "an IP literal"
 * or be handed to the resolver.
 */
function isWellFormedHost(host: string): boolean {
  if (host.length === 0) return false;
  if (/[\s\p{Cc}]/u.test(host)) return false;
  if (/\P{ASCII}/u.test(host)) return false;
  const bracketed = /^\[(.*)\]$/.exec(host);
  const inner = bracketed?.[1] ?? host;
  if (/[[\]@]/.test(inner)) return false;
  if (bracketed || inner.includes(":")) {
    return IPV6_LITERAL_ALPHABET.test(inner) && isIPv6(inner);
  }
  if (IPV4_DOTTED_QUAD.test(inner)) {
    return isIPv4(inner);
  }
  return true;
}

export interface ValidatedHostPort {
  host: string;
  port: number;
  resolvedAddress: string;
}

/**
 * Validate a bare host and port for a non-HTTP network context (database, SSH,
 * Git-over-SSH). Applies the same SSRF / DNS-rebinding protection as validateUrl
 * without the HTTPS-scheme requirement: private/internal targets are rejected,
 * hostnames are resolved and the resolved IP re-checked, and the resolved
 * address is returned so callers can pin the connection. Loopback is permitted
 * (trusted local sockets — e.g. a database over 127.0.0.1). A host the floor
 * cannot classify (see {@link isWellFormedHost}) is refused `SSRF_BLOCKED`
 * before any lookup, named escaped so no control character reaches a log.
 */
export async function validateHostPort(
  host: string,
  port: number,
  subject?: ValidationSubject,
): Promise<ValidatedHostPort> {
  if (!isWellFormedHost(host)) {
    throw new VaultError(
      ErrorCode.SSRF_BLOCKED,
      subject === undefined
        ? `SSRF blocked: ${JSON.stringify(host)} is not a well-formed host`
        : vaultText`SSRF blocked: the host is not a well-formed host`,
    );
  }
  const hostname = host.replace(/^\[|\]$/g, "");

  if (isLoopback(hostname)) {
    return { host: hostname, port, resolvedAddress: hostname };
  }
  if (isPrivateIp(hostname)) {
    throw new VaultError(
      ErrorCode.SSRF_BLOCKED,
      subject === undefined
        ? `SSRF blocked: ${hostname} is a private/internal IP address`
        : vaultText`SSRF blocked: ${subject.parts} is a private/internal IP address`,
    );
  }
  if (isIpAddress(hostname)) {
    return { host: hostname, port, resolvedAddress: hostname };
  }

  try {
    const { address } = await dns.lookup(hostname);
    if (isPrivateIp(address)) throw privateAnswer(hostname, address, subject);
    return { host: hostname, port, resolvedAddress: address };
  } catch (err) {
    if (err instanceof VaultError) throw err;
    throw failedLookup(hostname, err, subject);
  }
}
