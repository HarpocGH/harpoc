import { statSync, realpathSync } from "node:fs";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import type { TextPart, VaultText } from "@harpoc/shared";
import { VaultError } from "@harpoc/shared";
import { isPortNumber } from "./host-port.js";

/**
 * Per-secret allowlist enforcement for the two injection mechanisms.
 *
 * URL allowlisting (request-mediated) constrains the endpoints a credential may
 * be injected into. Command allowlisting (process-mediated) constrains which
 * binaries may be spawned with a credential; enforcement pins the request to a
 * resolved absolute path so bypass requires replacing the binary on disk.
 * Every allowlist here denies by default: an empty list
 * permits nothing, so a credential reaches a target only once an
 * administrator has named it.
 */

// ---------------------------------------------------------------------------
// URL allowlist
// ---------------------------------------------------------------------------

/**
 * Returns true if `url` is permitted by `patterns`. Deny-by-default: an empty
 * allowlist permits no URL (Saltzer fail-safe defaults) — the mandatory SSRF
 * validation still runs underneath for every URL that passes.
 *
 * A pattern matches when scheme, host and port match and the pattern path (with
 * `*` wildcards) matches the URL path. A leading `*.` in the pattern host is a
 * subdomain wildcard; an IPv6 literal host is written in brackets, as in a URL
 * (`https://[::1]:8443/*`), and compared in its canonical form. Query and
 * fragment are not considered.
 */
export function matchesUrlAllowlist(url: string, patterns: string[]): boolean {
  if (patterns.length === 0) return false;
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  return patterns.some((pattern) => matchesUrlPattern(target, pattern));
}

// scheme://host[:port][/path] — host and path may contain `*` wildcards; an
// IPv6 literal host is bracketed. The pattern is parsed directly (not via URL)
// so wildcards survive intact.
const PATTERN_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(\[[^\]/]+\]|[^/:]+)(?::(\d+))?(\/.*)?$/;

interface UrlPattern {
  protocol: string;
  host: string;
  port: string;
  path: string;
}

function parseUrlPattern(pattern: string): UrlPattern | null {
  const match = PATTERN_RE.exec(pattern.trim());
  if (!match) return null;
  const scheme = match[1];
  const host = match[2];
  if (scheme === undefined || host === undefined) return null;
  return {
    protocol: `${scheme.toLowerCase()}:`,
    host,
    port: match[3] ?? "",
    path: match[4] ?? "/",
  };
}

function matchesUrlPattern(target: URL, pattern: string): boolean {
  const parsed = parseUrlPattern(pattern);
  if (parsed === null) return false;
  if (parsed.protocol !== target.protocol) return false;
  if (parsed.port !== target.port) return false;
  if (!matchHost(parsed.host, target.hostname)) return false;
  return globMatch(parsed.path, target.pathname);
}

/** Whether an entry of the target's scheme and port names its host, a `*.` pattern taken as `matchHost` takes it; the path is not read. */
export function allowlistNamesAuthority(target: URL, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => {
    const parsed = parseUrlPattern(pattern);
    return (
      parsed !== null &&
      parsed.protocol === target.protocol &&
      parsed.port === target.port &&
      matchHost(parsed.host, target.hostname)
    );
  });
}

/** Whether an `http` entry matches an `http:` target: the host by equality after canonicalisation (never a wildcard), the port and the path. */
export function matchesPlainUpstream(target: URL, patterns: readonly string[]): boolean {
  if (target.protocol !== "http:") return false;
  return patterns.some((pattern) => {
    const parsed = parseUrlPattern(pattern);
    return (
      parsed !== null &&
      parsed.protocol === "http:" &&
      parsed.port === target.port &&
      canonicalPatternHost(parsed.host) === target.hostname &&
      globMatch(parsed.path, target.pathname)
    );
  });
}

function matchHost(patternHost: string, host: string): boolean {
  if (/\P{ASCII}/u.test(host)) return false;
  const p = canonicalPatternHost(patternHost);
  const h = asciiLowerCase(host);
  if (p === h) return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return false;
}

/**
 * A bracketed IPv6 pattern host in the form `URL.hostname` serializes — the
 * target side always arrives that way, so `[FC00:0::1]` and `[fc00::1]` are the
 * same host. Anything else is lowercased only.
 */
function canonicalPatternHost(patternHost: string): string {
  const lower = asciiLowerCase(patternHost);
  if (!lower.startsWith("[")) return lower;
  try {
    return new URL(`http://${lower}/`).hostname;
  } catch {
    return lower;
  }
}

/** Lower-cases the ASCII letters `A`–`Z` alone; every other character stays as written. */
export function asciiLowerCase(value: string): string {
  return value.replace(/[A-Z]+/g, (run) => run.toLowerCase());
}

// ---------------------------------------------------------------------------
// Host / host:port allowlist (SSH, Git-over-SSH, database targets)
// ---------------------------------------------------------------------------

/**
 * Returns true if `host` is permitted by `patterns` (bare-host patterns with an
 * optional `*.` subdomain wildcard). Deny-by-default: an empty allowlist permits
 * no host — the fail-safe posture the process-mediated callers (SSH, SFTP,
 * Git-over-SSH, docker registry) always carried, now the rule for every
 * consumer.
 */
export function matchesHostAllowlist(host: string, patterns: string[]): boolean {
  if (patterns.length === 0) return false;
  return patterns.some((p) => matchHost(p.trim(), host));
}

/** A database, SMTP or IMAP target as its injector split it: the port it dials and its context's default port. */
export interface HostPortTarget {
  host: string;
  port: number;
  defaultPort: number;
}

/**
 * Returns true if `target` is permitted by `patterns`. A pattern may be
 * `host:port` (that port alone) or a bare host, address or `*.` pattern (the
 * target's `defaultPort` alone, nothing where that is no port number). Host
 * matching supports the `*.` subdomain wildcard. Deny-by-default: an empty
 * allowlist permits no target — the SSRF check and TLS verification stay the
 * mandatory floor underneath for the database, SMTP and IMAP contexts.
 */
export function matchesHostPortAllowlist(target: HostPortTarget, patterns: string[]): boolean {
  if (patterns.length === 0) return false;
  const port = String(target.port);
  return patterns.some((raw) => {
    const p = raw.trim();
    const colon = p.lastIndexOf(":");
    if (colon > 0 && /^\d+$/.test(p.slice(colon + 1))) {
      const patternHost = p.slice(0, colon);
      const patternPort = p.slice(colon + 1);
      if (patternPort !== port) return false;
      return matchHost(patternHost, target.host);
    }
    return (
      isPortNumber(target.defaultPort) &&
      port === String(target.defaultPort) &&
      matchHost(p, target.host)
    );
  });
}

/** Full-anchored glob where `*` matches any run of characters. */
function globMatch(pattern: string, value: string): boolean {
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .split("*")
    .join(".*");
  return new RegExp(`^${escaped}$`).test(value);
}

// ---------------------------------------------------------------------------
// Command allowlist
// ---------------------------------------------------------------------------

/**
 * Executable extensions probed when resolving a bare command name. The bare
 * name is probed first so an absolute path that already carries its extension
 * resolves as given; on Windows the resolved file must still pass
 * `isWindowsExecutable`, so an extensionless sibling is skipped and a batch
 * file is never resolved.
 */
const EXECUTABLE_EXTENSIONS = process.platform === "win32" ? ["", ".exe", ".com"] : [""];

/**
 * On Windows only a `.exe` / `.com` file is resolvable as a command, checked
 * against the final symlink-resolved path so a symlink cannot smuggle anything
 * else in. Batch files: spawning a `.cmd`/`.bat` with `shell:false` is cmd.exe
 * interpretation in disguise — Node versions before the CVE-2024-27980 fix
 * silently wrapped such spawns in cmd.exe, an argument-injection surface that
 * collapses the no-shell property the process context is built on — and
 * patched versions refuse them with EINVAL; the vault enforces the exclusion
 * itself rather than inheriting it from the runtime's version. Extensionless
 * files: CreateProcess cannot run them (ERROR_BAD_EXE_FORMAT), and Docker
 * Desktop 4.87 ships a POSIX shell shim named `docker` beside `docker.exe`,
 * which a bare-name probe found first. POSIX has no such rule:
 * any file the probe finds is spawnable.
 */
function isWindowsExecutable(p: string): boolean {
  return process.platform !== "win32" || /\.(exe|com)$/i.test(p);
}

/**
 * The vault's own PATH, used both to resolve requested commands and as the
 * child's PATH. The agent controls only the command/args, never this value, so
 * it cannot redirect resolution to a binary it planted on a custom PATH.
 */
export function controlledPathDirs(): string[] {
  const raw = process.env.PATH ?? process.env.Path ?? "";
  return raw.split(delimiter).filter((d) => d.length > 0);
}

function normalizeForCompare(p: string): string {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

/**
 * Resolve a command (bare name or absolute path) to an existing executable's
 * absolute, symlink-resolved path. Returns null when it cannot be resolved.
 * Relative paths containing a separator are rejected (null) — callers must use
 * a bare name resolved against the controlled PATH or an absolute path. On
 * Windows only a `.exe` / `.com` file resolves: a batch file or an
 * extensionless file is never resolved, neither for a bare name nor as an
 * absolute path.
 */
export function resolveExecutable(command: string, pathDirs: string[]): string | null {
  return resolveExecutablePaths(command, pathDirs)?.resolved ?? null;
}

/**
 * The resolution of `resolveExecutable`, answering both the path the probe
 * found, before links are followed, and the resolved path; null where
 * `resolveExecutable` answers null.
 */
export function resolveExecutablePaths(
  command: string,
  pathDirs: string[],
): { found: string; resolved: string } | null {
  const candidates: string[] = [];
  if (isAbsolute(command)) {
    candidates.push(command);
  } else if (command.includes("/") || command.includes("\\")) {
    return null;
  } else {
    for (const dir of pathDirs) candidates.push(join(dir, command));
  }

  for (const base of candidates) {
    for (const ext of EXECUTABLE_EXTENSIONS) {
      const full = base + ext;
      try {
        if (statSync(full).isFile()) {
          let resolved: string;
          try {
            resolved = realpathSync(full);
          } catch {
            resolved = resolve(full);
          }
          if (!isWindowsExecutable(resolved)) continue;
          return { found: full, resolved };
        }
      } catch {
        // not here — keep probing
      }
    }
  }
  return null;
}

/**
 * Enforce the command allowlist and return the resolved absolute path to spawn.
 *
 * Deny-by-default: an empty allowlist rejects every command (Saltzer fail-safe
 * defaults). Both the requested command and each allowlist entry are resolved to
 * absolute paths against the same controlled PATH, then compared, so a bare name
 * and its absolute path are equivalent and PATH-shadowing cannot widen the set.
 *
 * @throws VaultError COMMAND_NOT_ALLOWED when the command is not permitted,
 * quoting `named` where the caller hands the command's part, else the command.
 */
export function resolveAndMatchCommand(
  command: string,
  allowlist: string[],
  pathDirs: string[],
  named?: TextPart | VaultText,
): string {
  return resolveAndMatchCommandPaths(command, allowlist, pathDirs, named).resolved;
}

/**
 * The check of `resolveAndMatchCommand`, from one resolution of the command and
 * of each entry: the command's path as found, before links are followed, its
 * resolved path, and the found path of every entry that resolves to the same
 * file, in the allowlist's order.
 *
 * @throws VaultError COMMAND_NOT_ALLOWED where `resolveAndMatchCommand` throws it.
 */
export function resolveAndMatchCommandPaths(
  command: string,
  allowlist: string[],
  pathDirs: string[],
  named?: TextPart | VaultText,
): { found: string; resolved: string; matchedEntries: string[] } {
  if (allowlist.length === 0) {
    throw VaultError.commandNotAllowed(named ?? command);
  }

  const request = resolveExecutablePaths(command, pathDirs);
  if (!request) {
    throw VaultError.commandNotAllowed(named ?? command);
  }

  const target = normalizeForCompare(request.resolved);
  const matchedEntries: string[] = [];
  for (const entry of allowlist) {
    const resolvedEntry = resolveExecutablePaths(entry, pathDirs);
    if (resolvedEntry && normalizeForCompare(resolvedEntry.resolved) === target) {
      matchedEntries.push(resolvedEntry.found);
    }
  }

  if (matchedEntries.length === 0) {
    throw VaultError.commandNotAllowed(named ?? command);
  }

  return { found: request.found, resolved: request.resolved, matchedEntries };
}
