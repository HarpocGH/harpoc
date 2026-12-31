import { isIPv4, isIPv6, SocketAddress } from "node:net";
import { asciiLowerCase } from "../allowlist.js";
import { COMPOSITE_KEY_TYPE } from "./composite-key.js";
import { readSshPublicKey } from "./ssh-public-key.js";
import { SshReader } from "./ssh-wire.js";

/**
 * Map a bound host key back to the host names a secret's pinned `known_hosts` lines give
 * it (the SSH context's own no-TOFU pin, `connection_configs.ssh.known_hosts`). The line
 * grammar is `sshd(8)` § SSH_KNOWN_HOSTS FILE FORMAT: `[marker] hostnames keytype
 * base64-key [comment]`. Only a concrete name is bindable — a bare `host` or
 * `[host]:port`; a pattern holding `*` or `?` names no single host, a line holding a `!`
 * negation is skipped whole, a pattern carrying a `|` anywhere in the hosts field (the
 * `HashKnownHosts` form `|1|salt|hash`, which OpenSSH itself recognises only when it leads
 * the field, and then for the whole field) names nothing, fail-closed, and an
 * `@cert-authority` line names no host key. An `@revoked` line holding the key makes the
 * key unbindable.
 */
export interface KnownHost {
  /** The name as the pin spells it (`host_allowlist` matching lowercases it). */
  host: string;
  /** The port of a `[host]:port` name; absent for a bare name. */
  port?: number;
}

interface ParsedLine {
  marker: "cert-authority" | "revoked" | null;
  names: string;
  keyType: string;
  keyBlob: Buffer;
}

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const BRACKETED = /^\[([^\][]+)\]:([0-9]{1,5})$/;

/** The concrete names one unmarked line gives `hostKeyBlob`; empty when it gives none. */
export function matchKnownHostsLine(line: string, hostKeyBlob: Buffer): KnownHost[] {
  const parsed = parseLine(line);
  if (parsed === null || parsed.marker !== null || !holdsKey(parsed, hostKeyBlob)) return [];
  return concreteNames(parsed.names);
}

/** Every concrete name the pin list gives `hostKeyBlob`, in pin order, each once. */
export function hostsForHostKey(lines: readonly string[], hostKeyBlob: Buffer): KnownHost[] {
  const parsed = lines.map(parseLine);
  if (parsed.some((p) => p !== null && p.marker === "revoked" && holdsKey(p, hostKeyBlob))) {
    return [];
  }
  const seen = new Set<string>();
  const hosts: KnownHost[] = [];
  for (const line of lines) {
    for (const known of matchKnownHostsLine(line, hostKeyBlob)) {
      const id = `${asciiLowerCase(known.host)} ${known.port ?? ""}`;
      if (seen.has(id)) continue;
      seen.add(id);
      hosts.push(known);
    }
  }
  return hosts;
}

const DEFAULT_SSH_PORT = 22;
/** A comment or an empty line, by the client's own reading: blanks and tabs alone may stand ahead. */
const NAMES_NO_KEY = /^[ \t]*(?:#|\r?$)/;
/** A names field that can match a host it does not spell: hashed, wildcard or negated. */
const NAMES_UNSPELT = /[|*?!]/;
/** ssh gives up a line that holds a longer name, though it names the host too. */
const MAX_PIN_NAME_BYTES = 1022;
const ENDS_IN_NUMBER = /(?:^|\.)(?:[0-9]+|0x[0-9a-f]*)\.?$/;

/**
 * Whether every pin that ssh could meet for `host` at `port`, its own 22 for none, is a hybrid key,
 * so that a client without the type passes over them all: a line spells the name ssh looks up, the
 * bare host at port 22 and `[host]:port` at any other, for a hybrid key, and no line for another
 * key could match the host. A hashed, a wildcard, a negated and an unreadable line could, whatever
 * its key, and so could a marked line of the host; the bare host could at every port, since ssh
 * turns to it where `[host]:port` gives no key. A hybrid line counts only as ssh itself finds and
 * reads it. False too for an address that ssh looks up in another spelling than `host`'s, whose
 * pins are not told here.
 */
export function pinnedByHybridAlone(
  lines: readonly string[],
  host: string,
  port: number | undefined,
): boolean {
  const name = lookupName(host);
  if (name === null) return false;
  const at = port ?? DEFAULT_SSH_PORT;
  const lookedUp = at === DEFAULT_SSH_PORT ? name : `[${name}]:${at}`;
  let pinned = false;
  // One stored text can hold several lines of the file it is written to.
  for (const line of lines.flatMap((text) => text.split("\n"))) {
    if (NAMES_NO_KEY.test(line)) continue;
    const parsed = parseLine(line);
    if (parsed === null || NAMES_UNSPELT.test(parsed.names)) return false;
    const isNamed = concreteNames(parsed.names).some(
      (known) => asciiLowerCase(known.host) === name && (known.port ?? at) === at,
    );
    if (!isNamed) continue;
    if (parsed.marker !== null || !holdsHybridKey(parsed)) return false;
    pinned ||= givesAsWritten(line, lookedUp, parsed.keyBlob);
  }
  return pinned;
}

/** The name ssh looks `host` up by, or null for an address in a spelling other than ssh's own. */
function lookupName(host: string): string | null {
  const name = asciiLowerCase(host);
  if (isIPv6(name)) {
    return new SocketAddress({ address: name, family: "ipv6" }).address === name ? name : null;
  }
  return isIPv4(name) || !ENDS_IN_NUMBER.test(name) ? name : null;
}

function parseLine(line: string): ParsedLine | null {
  const fields = line.trim().split(/[ \t]+/);
  if (fields[0] === undefined || fields[0] === "" || fields[0].startsWith("#")) return null;
  let marker: ParsedLine["marker"] = null;
  if (fields[0].startsWith("@")) {
    if (fields[0] === "@cert-authority") marker = "cert-authority";
    else if (fields[0] === "@revoked") marker = "revoked";
    else return null;
    fields.shift();
  }
  const [names, keyType, base64] = fields;
  if (names === undefined || keyType === undefined || base64 === undefined) return null;
  if (!BASE64.test(base64)) return null;
  const keyBlob = Buffer.from(base64, "base64");
  if (keyBlob.toString("base64").replace(/=+$/, "") !== base64.replace(/=+$/, "")) return null;
  return { marker, names, keyType, keyBlob };
}

function holdsKey(parsed: ParsedLine, hostKeyBlob: Buffer): boolean {
  if (!parsed.keyBlob.equals(hostKeyBlob)) return false;
  try {
    return new SshReader(hostKeyBlob).readCString() === parsed.keyType;
  } catch {
    return false;
  }
}

function holdsHybridKey(parsed: ParsedLine): boolean {
  return (
    parsed.keyType === COMPOSITE_KEY_TYPE &&
    readSshPublicKey(parsed.keyBlob)?.type === COMPOSITE_KEY_TYPE
  );
}

/**
 * Whether ssh finds `lookedUp` and reads `keyBlob` on an unmarked line. It is stricter than
 * `parseLine`: it compares a name as text, `[host]:02222` being no name of port 2222, takes blanks
 * and tabs alone for white space, and refuses a padding that the key's length does not ask for.
 */
function givesAsWritten(line: string, lookedUp: string, keyBlob: Buffer): boolean {
  const [field = "", , base64] = line.replace(/^[ \t]+|\r$/g, "").split(/[ \t]+/);
  const names = asciiLowerCase(field).split(",");
  return (
    base64 === keyBlob.toString("base64") &&
    names.includes(lookedUp) &&
    names.every((name) => Buffer.byteLength(name) <= MAX_PIN_NAME_BYTES)
  );
}

function concreteNames(names: string): KnownHost[] {
  if (names.startsWith("|")) return [];
  const patterns = names.split(",");
  if (patterns.some((p) => p.startsWith("!"))) return [];
  const hosts: KnownHost[] = [];
  for (const pattern of patterns) {
    if (pattern === "" || pattern.includes("*") || pattern.includes("?")) continue;
    if (pattern.includes("|")) continue;
    if (pattern.startsWith("[")) {
      const m = BRACKETED.exec(pattern);
      const port = m ? Number(m[2]) : 0;
      if (m === null || port < 1 || port > 65_535) continue;
      hosts.push({ host: m[1] as string, port });
      continue;
    }
    if (pattern.includes("[") || pattern.includes("]")) continue;
    hosts.push({ host: pattern });
  }
  return hosts;
}
