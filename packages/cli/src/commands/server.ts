import { open, readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { basename, dirname, join, resolve } from "node:path";
import { Option } from "commander";
import type { Command } from "commander";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  ErrorCode,
  MAX_TOKEN_TTL_MS,
  Permission,
  VaultError,
  assertBindAllowed,
  errnoOf,
  failureText,
  isDecimalInteger,
  isLoopbackName,
  isProxyTrustedBy,
} from "@harpoc/shared";
import type { ServerStopTrigger, ServerTransport } from "@harpoc/shared";
import type { EgressProxyOptions, ProxyReported, ProxyServed } from "@harpoc/egress-proxy";
import { resolveVaultDir, loadUnlockedEngine, unlockEngineWithKey } from "../utils/vault-loader.js";
import { ONE_LINE, handleError } from "../utils/output.js";
import { escapeForTerminal } from "../utils/terminal-escape.js";
import { buildName } from "../utils/build-stamp.js";
import { parseIntOption } from "../utils/options.js";
import {
  DEFAULT_BACKUP_INTERVAL_MINUTES,
  DEFAULT_BACKUP_KEEP,
  DEFAULT_PROXY_PORT,
  MAX_BACKUP_INTERVAL_MINUTES,
  MAX_BACKUP_KEEP,
  MAX_PORT,
  MAX_PROXY_TIMEOUT_SECONDS,
  MIN_BACKUP_INTERVAL_MINUTES,
  MIN_BACKUP_KEEP,
  MIN_PORT,
  MIN_PROXY_TIMEOUT_SECONDS,
} from "../utils/option-bounds.js";
import {
  agentSocketPipeName,
  assertRuntimeDir,
  consumerDirs,
  consumerSocketPaths,
  resolveRuntimeDir,
  trustedProxySockets,
} from "../utils/runtime-dir.js";
import { assertIssueTokenFile, parseIssueTokenSpecs } from "../utils/issue-token-spec.js";
import { parseProxyClassicalSpecs } from "../utils/proxy-classical-spec.js";
import { parseProxyTrustSpecs } from "../utils/proxy-trust-spec.js";
import { parseProxyTrustUidSpecs, type ProxyTrustUidSpec } from "../utils/proxy-trust-uid-spec.js";
import { SPEC_DECIMAL, specRefusal } from "../utils/spec-grammar.js";
import {
  caFilesLine,
  connectSummary,
  consumerCaFiles,
  loadProxyCaWiring,
  wipeCaKeys,
  writeConsumerCaFiles,
  type ProxyCaWiring,
} from "../utils/proxy-ca.js";

const STOP_SIGNALS = ["SIGINT", "SIGTERM", "SIGBREAK"] as const;

/** Above the 15 s a Windows pipe's access-list step may take, and well under the 90 s systemd gives a stop by default. */
const PENDING_START_STOP_CAP_MS = 20_000;

/** The number the kernel shows for a uid it cannot name to the reader, by default. */
const DEFAULT_OVERFLOW_UID = 65_534;

/**
 * A journal line's last part for a caller without a token: `tokenless=<way>` where the way is one of
 * the two, else the bare word — a hook's object is no proof of its type.
 */
function tokenlessPart(trustedBy: unknown): string {
  return isProxyTrustedBy(trustedBy) ? `tokenless=${trustedBy}` : "tokenless";
}

/** A journal part a request or its caller gave, through `escapeForTerminal` (`ONE_LINE`). */
function shown(text: string): string {
  return escapeForTerminal(text, ONE_LINE);
}

/**
 * The journal's line for a refusal the egress proxy reports: its code, then each field the report
 * gives, in this order — `[harpoc] egress proxy: <CODE>[ (+<n> since the last line)][ <operation>]
 * [ principal=<id or ->][ limit=<limit>][ reason=<reason>][ uid=<n or ->][ secret=<handle>]
 * [ tokenless[=<way>]]`, the operation, the principal and the handle through `shown`. The handle
 * only under `--proxy-log` (`handles`), the one option that puts handles in the journal.
 */
export function refusalLine(
  code: string,
  reported: ProxyReported | undefined,
  handles: boolean,
): string {
  const parts = [`[harpoc] egress proxy: ${code}`];
  if (reported?.unreported !== undefined) {
    parts.push(`(+${String(reported.unreported)} since the last line)`);
  }
  if (reported?.operation !== undefined) parts.push(shown(reported.operation));
  if (reported?.principal !== undefined) {
    parts.push(`principal=${reported.principal === null ? "-" : shown(reported.principal)}`);
  }
  if (reported?.limit !== undefined) parts.push(`limit=${reported.limit}`);
  if (reported?.reason !== undefined) parts.push(`reason=${reported.reason}`);
  if (reported?.uid !== undefined) {
    parts.push(`uid=${reported.uid === null ? "-" : String(reported.uid)}`);
  }
  if (handles && reported?.handle !== undefined) parts.push(`secret=${shown(reported.handle)}`);
  if (reported?.tokenless === true) parts.push(tokenlessPart(reported.trustedBy));
  return parts.join(" ");
}

/**
 * `--proxy-log`'s line for a request the egress proxy served — `[audit] proxy <METHOD> <origin> →
 * <status> principal=<id or ->[ secret=<handle>][ tokenless[=<way>]]` —, the method, the origin,
 * the principal and the handle through `shown`.
 */
export function servedLine(served: ProxyServed): string {
  const secret = served.handle === undefined ? "" : ` secret=${shown(served.handle)}`;
  const tokenless = served.tokenless ? ` ${tokenlessPart(served.trustedBy)}` : "";
  return `[audit] proxy ${shown(served.method)} ${shown(served.target)} → ${String(served.status)} principal=${shown(served.principal ?? "-")}${secret}${tokenless}`;
}

type HandshakeFailedHook = NonNullable<EgressProxyOptions["onHandshakeFailed"]>;

/**
 * The journal's line for an agent's failed TLS handshake on the default chain, the agent through
 * `shown`: that it failed, not why, since the proxy does not see the client's reason.
 */
export function handshakeFailedLine({
  agent,
  keyAlgorithm,
}: Parameters<HandshakeFailedHook>[0]): string {
  const name = shown(agent);
  return `[harpoc] egress proxy: ${name}'s TLS handshake failed on the ${keyAlgorithm} chain — a client that cannot use that chain is named with --proxy-classical agent=${name}`;
}

/** `start`'s end, or `PENDING_START_STOP_CAP_MS` where it has not ended by then: a name lookup has no deadline of its own. */
async function endedOrCapped(start: Promise<void>): Promise<void> {
  let cap: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([
    start,
    new Promise<void>((resolveCap) => {
      cap = setTimeout(resolveCap, PENDING_START_STOP_CAP_MS);
    }),
  ]);
  clearTimeout(cap);
}

/** The kernel's overflow uid, the default where `/proc/sys/kernel/overflowuid` cannot be read. */
async function readOverflowUid(): Promise<number> {
  const text = await readFile("/proc/sys/kernel/overflowuid", "utf8").catch(() => undefined);
  const value = text?.trim();
  return value !== undefined && isDecimalInteger(value) ? Number(value) : DEFAULT_OVERFLOW_UID;
}

/**
 * A start or a count of `/etc/subuid` that shadow and the vault read alike: `0`, or decimal
 * digits without a leading zero.
 */
function isSubordinateId(field: string): boolean {
  return field === "0" || SPEC_DECIMAL.test(field);
}

/**
 * The ranges `/etc/subuid` assigns, one `<owner>:<start>:<count>` per line, a blank line skipped;
 * none where it is missing. A line whose first non-blank character is `#` is skipped where it holds
 * fewer than three colon-separated fields or an empty one among its first three, the fields as
 * split and not trimmed: no shadow version takes such a line as an entry. Any other `#` line is
 * judged as every line is, since shadow, which knows no comment, may take it as a range of an
 * owner named `#…`. A file that cannot be read, and a line that does not read as
 * `<owner>:<start>:<count>` with each number `0`, or decimal digits without a leading zero (shadow
 * reads a subordinate id in base 0, `0100000` as 32768), refuse the option — its ranges are not
 * known —, the line by its number, never its text.
 */
async function readSubuidRanges(): Promise<{ start: number; count: number }[]> {
  let text: string;
  try {
    text = await readFile("/etc/subuid", "utf8");
  } catch (err) {
    const code = errnoOf(err);
    if (code === "ENOENT") return [];
    throw specRefusal(
      "--proxy-trust-uid",
      `/etc/subuid cannot be read (${code ?? "unknown error"})`,
    );
  }
  return text.split("\n").flatMap((line, index) => {
    if (line.trim() === "") return [];
    const fields = line.split(":");
    if (
      line.trimStart().startsWith("#") &&
      (fields.length < 3 || fields.slice(0, 3).includes(""))
    ) {
      return [];
    }
    const [, start, count, ...rest] = fields.map((field) => field.trim());
    if (
      start === undefined ||
      count === undefined ||
      rest.length > 0 ||
      !isSubordinateId(start) ||
      !isSubordinateId(count)
    ) {
      throw specRefusal(
        "--proxy-trust-uid",
        `/etc/subuid holds a line that cannot be read (line ${String(index + 1)})`,
      );
    }
    return [{ start: Number(start), count: Number(count) }];
  });
}

/** One byte of a table every peer lookup reads, so a daemon that cannot read it is refused here and not at each lookup. */
async function assertSocketTable(path: "/proc/net/tcp" | "/proc/net/tcp6"): Promise<void> {
  try {
    const table = await open(path, "r");
    try {
      await table.read({ buffer: Buffer.alloc(1) });
    } finally {
      await table.close();
    }
  } catch (err) {
    const code = errnoOf(err);
    // As the lookup: a kernel booted with ipv6.disable=1 has no tcp6 table.
    if (path === "/proc/net/tcp6" && code === "ENOENT") return;
    throw specRefusal("--proxy-trust-uid", `${path} cannot be read (${code ?? "unknown error"})`);
  }
}

/**
 * `--proxy-trust-uid`'s specs, judged before the vault opens: the option requires `--proxy` and
 * Linux, each uid is judged against what this host says of it, and the daemon must be able to read
 * the kernel's socket tables.
 */
async function parseTrustUidOption(
  values: readonly string[],
  proxy: boolean,
): Promise<ProxyTrustUidSpec[]> {
  if (values.length === 0) return [];
  if (!proxy) throw VaultError.invalidInput("--proxy-trust-uid requires --proxy");
  if (process.platform !== "linux") {
    throw specRefusal(
      "--proxy-trust-uid",
      `not supported on ${process.platform} (the peer's uid is read from Linux's /proc/net/tcp)`,
    );
  }
  const specs = parseProxyTrustUidSpecs(values, {
    daemonUid: (process.geteuid as () => number)(),
    overflowUid: await readOverflowUid(),
    subuidRanges: await readSubuidRanges(),
  });
  await assertSocketTable("/proc/net/tcp");
  await assertSocketTable("/proc/net/tcp6");
  return specs;
}

function resolveUiDistDir(): string {
  const require = createRequire(import.meta.url);
  return join(dirname(require.resolve("@harpoc/web-ui/package.json")), "dist");
}

function collect(value: string, acc: string[]): string[] {
  return [...acc, value];
}

export function registerServerCommand(program: Command): void {
  program
    .command("server")
    .description("Start the harpoc server")
    .command("start")
    .description("Start MCP (stdio and/or Streamable HTTP) and/or REST server")
    .option("--mcp", "Start MCP server (stdio)")
    .option("--mcp-http", "Start MCP server (Streamable HTTP, requires per-request Bearer token)")
    .option("--mcp-http-port <port>", "MCP Streamable HTTP port", "3001")
    .option("--rest", "Start REST API server")
    .option("--port <port>", "REST API port", "3000")
    .option("--host <address>", "REST API bind address (loopback by default)", "127.0.0.1")
    .option(
      "--allowed-host <name>",
      "Host name or IP clients use to reach the REST listener (repeatable; required for a non-loopback --host, additive on loopback, where 127.0.0.1, ::1 and localhost are always allowed)",
      collect,
      [],
    )
    .option("--ui", "Serve the Web UI at /ui (requires --rest); prints a one-time admin launch URL")
    .option(
      "--ui-token-ttl <minutes>",
      "Web UI launch-token validity in minutes (requires --ui; 1-1440, default 24 h)",
    )
    .option(
      "--token-file <path>",
      "File holding the launch token for MCP scope enforcement (stdio only); the HARPOC_TOKEN environment variable is the other channel — command-line arguments are visible to other local processes",
    )
    .addOption(new Option("--token <jwt>").hideHelp())
    .option(
      "--allow-tokenless",
      "Explicitly run the stdio MCP server without a launch token — all tools and resources are unrestricted (local full-access mode)",
    )
    .option("--oauth-refresh", "Refresh expiring OAuth tokens in the background (60s interval)")
    .option(
      "--cert-renew",
      "Renew expiring auto-renew certificates in the background (hourly check)",
    )
    .option(
      "--cert-renew-port <port>",
      "HTTP port for the http-01 challenge responder during renewal",
      "80",
    )
    .option(
      "--runtime-dir <path>",
      "Runtime directory holding one subdirectory per consumer (owned by this user, mode 0750 or stricter; created by deploy/linux/install-two-identity.sh and recreated at boot by its tmpfiles.d entry — never a unit's RuntimeDirectory=, which systemd empties at every stop); checked before the vault opens",
    )
    .option(
      "--proxy",
      "Start the egress credential proxy (plain-HTTP rewrite mode) on 127.0.0.1:<--proxy-port>, and one proxy.sock per consumer directory under --runtime-dir (default $RUNTIME_DIRECTORY)",
    )
    .option("--proxy-port <port>", "Egress proxy port (loopback)", String(DEFAULT_PROXY_PORT))
    .option(
      "--proxy-head-timeout <seconds>",
      `Egress proxy: the time an upstream gets to connect and, again, to send its response headers (1-3600 seconds, default ${DEFAULT_HTTP_TIMEOUT_MS / 1_000}; requires --proxy)`,
    )
    .option(
      "--proxy-idle-timeout <seconds>",
      `Egress proxy: the longest silence between two chunks of an upstream's response body (1-3600 seconds, default ${DEFAULT_HTTP_TIMEOUT_MS / 1_000}; requires --proxy)`,
    )
    .option(
      "--proxy-log",
      "Egress proxy: print one [audit] proxy line per request served — its method, origin (a blind tunnel's host and port), status, principal, secret handle and, for a caller served without a token, the way it came in (tokenless=socket or tokenless=uid), never a path, a query, a header or a body (requires --proxy)",
    )
    .option(
      "--proxy-trust-socket <spec>",
      "Serve <consumer>/proxy-trusted.sock, on which a request without a token is brokered as that consumer for use alone (repeatable; requires --proxy and a consumer directory; not on Windows): agent=<name>,secrets=<pattern>[+<pattern>…]",
      collect,
      [],
    )
    .option(
      "--proxy-trust-uid <spec>",
      "Admit a CONNECT without a token on the TCP listener as the consumer whose uid owns the client's end of the connection, for use alone — every process of that uid that reaches the loopback port is the consumer (repeatable; requires --proxy; Linux only): agent=<name>,uid=<n>,secrets=<pattern>[+<pattern>…]",
      collect,
      [],
    )
    .option(
      "--proxy-pass-connect <spec>",
      "Serve the agent's CONNECT to a host outside the Harpoc CA's names as a blind TCP tunnel — recorded, bounded, never to a loopback or private address and never to a host one of the agent's proxied secrets is allowed for (repeatable; requires --proxy): agent=<name>,hosts=<entry>[+<entry>…][,deny=<entry>[+<entry>…]][,tunnels=<n>][,rate=<n>][,pq=require], an entry <host>[:<port>] (a name, an address, *.<suffix> or *; the port 443 unless written); deny the names never carried for the agent without a secret, as a blind tunnel or as a request without a placeholder (a name or *.<suffix>; every port unless one is written); tunnels the agent's blind tunnels open at once (1-256, default 64), rate its blind tunnels and requests without a placeholder a minute (1-1200, default 120); pq=require refuses each of its requests without a placeholder whose host does not agree to a post-quantum key exchange on TLS 1.3; its blind tunnels are not judged",
      collect,
      [],
    )
    .option(
      "--proxy-classical <spec>",
      "Serve the agent's CONNECT tunnels to the Harpoc CA's hosts on the classical CA beside it (EC P-384, made by harpoc proxy ca init --classical), for a client that cannot use the ML-DSA-65 chain, and write that CA's root as its <consumer>/ca.pem (repeatable; requires --proxy): agent=<name>",
      collect,
      [],
    )
    .option(
      "--ssh-agent",
      "Serve one ssh-agent.sock per consumer directory under --runtime-dir (default $RUNTIME_DIRECTORY): signatures with the keys each consumer is granted, host-bound by session-bind",
    )
    .option(
      "--unlock-key-file <path>",
      "Unlock the vault at start from the 32-byte unlock key in <path> (owner-only mode required; written by harpoc unlock-key enroll) — a password file by another name: prefer --unlock-credential under a systemd sealer",
    )
    .option(
      "--unlock-credential <name>",
      "Unlock the vault at start from the systemd credential <name> in $CREDENTIALS_DIRECTORY (LoadCredentialEncrypted= in deploy/systemd/harpoc.service)",
    )
    .option(
      "--unlock-key-dpapi <path>",
      "Windows: unlock the vault at start from the unlock key in <path> sealed with DPAPI for the account the daemon runs as (written by harpoc unlock-key enroll --dpapi run as that account)",
    )
    .option(
      "--session <mode>",
      "Session mode: file runs the daemon on the vault's session file (sealed after 15 min idle or 24 h); memory keeps the keys from the unlock in this process alone — it writes no session file and has no idle seal, erases an expired session file in its vault directory, and is locked by POST /api/v1/vault/lock or SIGTERM (required by --issue-token, --unlock-credential, --unlock-key-file, --unlock-key-dpapi, --proxy, --ssh-agent and --backup-dir)",
      "file",
    )
    .option(
      "--issue-token <spec>",
      "Mint a consumer's token into a file and re-mint it at half its TTL (repeatable; requires --session memory): agent=<name>,file=<absolute path>,scope=<permission>[+<permission>…],secrets=<pattern>[+<pattern>…][,ttl=<minutes, 1-1440, default 1440>]",
      collect,
      [],
    )
    .option(
      "--backup-dir <dir>",
      "Directory for scheduled copies of the vault (this user's own, mode 0700; requires --session memory); checked before the vault opens",
    )
    .option(
      "--backup-interval <minutes>",
      "Minutes between scheduled copies (requires --backup-dir; 5-10080)",
      String(DEFAULT_BACKUP_INTERVAL_MINUTES),
    )
    .option(
      "--backup-keep <n>",
      "Scheduled copies kept in --backup-dir (requires --backup-dir; 1-365)",
      String(DEFAULT_BACKUP_KEEP),
    )
    .action(
      async (
        opts: {
          mcp?: boolean;
          mcpHttp?: boolean;
          mcpHttpPort: string;
          rest?: boolean;
          port: string;
          host: string;
          allowedHost: string[];
          ui?: boolean;
          uiTokenTtl?: string;
          token?: string;
          tokenFile?: string;
          allowTokenless?: boolean;
          oauthRefresh?: boolean;
          certRenew?: boolean;
          certRenewPort: string;
          runtimeDir?: string;
          proxy?: boolean;
          proxyPort: string;
          proxyHeadTimeout?: string;
          proxyIdleTimeout?: string;
          proxyLog?: boolean;
          proxyTrustSocket: string[];
          proxyTrustUid: string[];
          proxyPassConnect: string[];
          proxyClassical: string[];
          sshAgent?: boolean;
          unlockKeyFile?: string;
          unlockCredential?: string;
          unlockKeyDpapi?: string;
          session: string;
          issueToken: string[];
          backupDir?: string;
          backupInterval: string;
          backupKeep: string;
        },
        cmd: Command,
      ) => {
        let engine: Awaited<ReturnType<typeof loadUnlockedEngine>> | undefined;
        let proxyCa: ProxyCaWiring | undefined;
        let shuttingDown = false;
        let starting = true;
        let listenerFailure: VaultError | undefined;
        let stopStarted: ((trigger: ServerStopTrigger) => Promise<void>) | undefined;
        try {
          // Commander takes the next flag as the path (`--token-file
          // --allow-tokenless`, `--token-file --mcp`); a dash-led path is given
          // as ./-name.
          if (opts.tokenFile !== undefined) {
            if (opts.tokenFile.trim() === "") {
              throw VaultError.invalidInput("--token-file: empty path");
            }
            if (opts.tokenFile.startsWith("-")) {
              throw VaultError.invalidInput(
                "--token-file: a flag, not a path (give a path that starts with a dash as ./-name)",
              );
            }
          }
          // The same slip for the unlock key's three sources and the backup directory
          // (`--unlock-key-file --rest`), refused before the transport check reads the flag it
          // swallowed as missing.
          if (opts.unlockKeyFile !== undefined) {
            if (opts.unlockKeyFile.trim() === "") {
              throw VaultError.invalidInput("--unlock-key-file: empty path");
            }
            if (opts.unlockKeyFile.startsWith("-")) {
              throw VaultError.invalidInput(
                "--unlock-key-file: a flag, not a path (give a path that starts with a dash as ./-name)",
              );
            }
          }
          if (opts.unlockCredential !== undefined) {
            if (opts.unlockCredential.trim() === "") {
              throw VaultError.invalidInput("--unlock-credential: empty name");
            }
            if (opts.unlockCredential.startsWith("-")) {
              throw VaultError.invalidInput("--unlock-credential: a flag, not a credential name");
            }
          }
          if (opts.unlockKeyDpapi !== undefined) {
            if (opts.unlockKeyDpapi.trim() === "") {
              throw VaultError.invalidInput("--unlock-key-dpapi: empty path");
            }
            if (opts.unlockKeyDpapi.startsWith("-")) {
              throw VaultError.invalidInput(
                "--unlock-key-dpapi: a flag, not a path (give a path that starts with a dash as ./-name)",
              );
            }
          }
          if (opts.backupDir !== undefined) {
            if (opts.backupDir.trim() === "") {
              throw VaultError.invalidInput("--backup-dir: empty path");
            }
            if (opts.backupDir.startsWith("-")) {
              throw VaultError.invalidInput(
                "--backup-dir: a flag, not a path (give a path that starts with a dash as ./-name)",
              );
            }
          }
          if (opts.unlockKeyFile !== undefined && opts.unlockCredential !== undefined) {
            console.error(
              "Error: --unlock-key-file and --unlock-credential exclude each other: one unlock key source per start.",
            );
            process.exit(1);
          }
          if (opts.unlockKeyDpapi !== undefined) {
            const other =
              opts.unlockKeyFile !== undefined
                ? "--unlock-key-file"
                : opts.unlockCredential !== undefined
                  ? "--unlock-credential"
                  : undefined;
            if (other !== undefined) {
              console.error(
                `Error: --unlock-key-dpapi and ${other} exclude each other: one unlock key source per start.`,
              );
              process.exit(1);
            }
          }
          if (opts.session !== "memory" && opts.session !== "file") {
            throw VaultError.invalidInput(
              `--session: ${JSON.stringify(opts.session)} is not a session mode (memory or file)`,
            );
          }
          // Deployment model B runs on the memory session only (design M3 § Administration): a
          // daemon on a session file seals at its expiry or when an administrator's unlock
          // replaces the file.
          if (opts.session === "file") {
            for (const [flag, present] of [
              ["--issue-token", opts.issueToken.length > 0],
              ["--unlock-credential", opts.unlockCredential !== undefined],
              ["--unlock-key-file", opts.unlockKeyFile !== undefined],
              ["--unlock-key-dpapi", opts.unlockKeyDpapi !== undefined],
              ["--proxy", opts.proxy === true],
              ["--ssh-agent", opts.sshAgent === true],
              ["--backup-dir", opts.backupDir !== undefined],
            ] as const) {
              if (present) throw VaultError.sessionModeConflict(flag);
            }
          }
          if (opts.unlockKeyDpapi !== undefined && process.platform !== "win32") {
            throw VaultError.invalidInput(
              `--unlock-key-dpapi: DPAPI is Windows' own and this platform is ${process.platform} (systemd's sealer is --unlock-credential)`,
            );
          }
          const rotationSpecs = parseIssueTokenSpecs(opts.issueToken);
          const trustSpecs = parseProxyTrustSpecs(opts.proxyTrustSocket);
          const passSpecs =
            opts.proxyPassConnect.length === 0
              ? []
              : (await import("../utils/proxy-pass-connect-spec.js")).parseProxyPassConnectSpecs(
                  opts.proxyPassConnect,
                );
          const classicalAgents = parseProxyClassicalSpecs(opts.proxyClassical);
          const trustUidSpecs = await parseTrustUidOption(opts.proxyTrustUid, opts.proxy === true);
          const win32 = process.platform === "win32";
          // An ambient $RUNTIME_DIRECTORY is the default only for a
          // per-consumer feature (--proxy's and --ssh-agent's sockets): a unit's
          // RuntimeDirectory= (0755 by default) must not refuse a start that
          // asked for none. On win32 %ProgramData%\harpoc\run is --ssh-agent's
          // default alone: the proxy serves no socket there, and ProgramData is
          // always set.
          const runtimeDir = resolveRuntimeDir(
            opts.runtimeDir,
            (win32 ? opts.sshAgent : opts.proxy || opts.sshAgent) ? process.env : undefined,
          );

          if (opts.ui && !opts.rest) {
            console.error("Error: --ui requires --rest.");
            process.exit(1);
          }

          if (cmd.getOptionValueSource("uiTokenTtl") === "cli" && !opts.ui) {
            console.error("Error: --ui-token-ttl requires --ui.");
            process.exit(1);
          }
          let uiTokenTtlMs: number | undefined;
          if (opts.uiTokenTtl !== undefined) {
            const minutes = Number(opts.uiTokenTtl);
            if (!isDecimalInteger(opts.uiTokenTtl) || minutes < 1) {
              console.error("Error: --ui-token-ttl must be a whole number of minutes (>= 1).");
              process.exit(1);
            }
            if (minutes * 60_000 > MAX_TOKEN_TTL_MS) {
              console.error("Error: --ui-token-ttl exceeds the 24 h token cap (1440).");
              process.exit(1);
            }
            uiTokenTtlMs = minutes * 60_000;
          }

          if (
            !opts.mcp &&
            !opts.mcpHttp &&
            !opts.rest &&
            !opts.proxy &&
            !opts.sshAgent &&
            !opts.oauthRefresh &&
            !opts.certRenew
          ) {
            console.error(
              "Error: At least one of --mcp, --mcp-http, --rest, --oauth-refresh or --cert-renew is required.",
            );
            process.exit(1);
          }

          if (cmd.getOptionValueSource("certRenewPort") === "cli" && !opts.certRenew) {
            console.error("Error: --cert-renew-port requires --cert-renew.");
            process.exit(1);
          }

          if (cmd.getOptionValueSource("proxyPort") === "cli" && !opts.proxy) {
            console.error("Error: --proxy-port requires --proxy.");
            process.exit(1);
          }

          if (
            cmd.getOptionValueSource("backupInterval") === "cli" &&
            opts.backupDir === undefined
          ) {
            throw VaultError.invalidInput("--backup-interval requires --backup-dir");
          }
          if (cmd.getOptionValueSource("backupKeep") === "cli" && opts.backupDir === undefined) {
            throw VaultError.invalidInput("--backup-keep requires --backup-dir");
          }
          if (cmd.getOptionValueSource("proxyHeadTimeout") === "cli" && !opts.proxy) {
            throw VaultError.invalidInput("--proxy-head-timeout requires --proxy");
          }
          if (cmd.getOptionValueSource("proxyIdleTimeout") === "cli" && !opts.proxy) {
            throw VaultError.invalidInput("--proxy-idle-timeout requires --proxy");
          }
          if (opts.proxyLog && !opts.proxy) {
            throw VaultError.invalidInput("--proxy-log requires --proxy");
          }
          if (passSpecs.length > 0 && !opts.proxy) {
            throw VaultError.invalidInput("--proxy-pass-connect requires --proxy");
          }
          if (classicalAgents.length > 0 && !opts.proxy) {
            throw VaultError.invalidInput("--proxy-classical requires --proxy");
          }
          if (trustSpecs.length > 0) {
            if (!opts.proxy) throw VaultError.invalidInput("--proxy-trust-socket requires --proxy");
            if (win32) {
              throw VaultError.invalidInput(
                "--proxy-trust-socket: not supported on Windows (the egress proxy serves no Unix socket there)",
              );
            }
            if (runtimeDir === undefined) {
              throw VaultError.invalidInput(
                "--proxy-trust-socket requires --runtime-dir (or systemd's $RUNTIME_DIRECTORY): the trusted socket is <consumer>/proxy-trusted.sock",
              );
            }
          }

          // The agent socket has no TCP half: it is served in the consumer directories only.
          if (opts.sshAgent && runtimeDir === undefined) {
            console.error(
              "Error: --ssh-agent requires --runtime-dir (or systemd's $RUNTIME_DIRECTORY): one ssh-agent.sock per consumer directory.",
            );
            process.exit(1);
          }

          const port = parseIntOption(opts.port, "port", MIN_PORT, MAX_PORT);
          const mcpHttpPort = parseIntOption(opts.mcpHttpPort, "MCP HTTP port", MIN_PORT, MAX_PORT);
          const certRenewPort = parseIntOption(
            opts.certRenewPort,
            "cert renewal port",
            MIN_PORT,
            MAX_PORT,
          );
          const proxyPort = parseIntOption(opts.proxyPort, "proxy port", MIN_PORT, MAX_PORT);
          const proxyLimits = {
            ...(cmd.getOptionValueSource("proxyHeadTimeout") === "cli"
              ? {
                  timeoutMs:
                    parseIntOption(
                      opts.proxyHeadTimeout as string,
                      "proxy head timeout",
                      MIN_PROXY_TIMEOUT_SECONDS,
                      MAX_PROXY_TIMEOUT_SECONDS,
                    ) * 1_000,
                }
              : {}),
            ...(cmd.getOptionValueSource("proxyIdleTimeout") === "cli"
              ? {
                  bodyIdleTimeoutMs:
                    parseIntOption(
                      opts.proxyIdleTimeout as string,
                      "proxy idle timeout",
                      MIN_PROXY_TIMEOUT_SECONDS,
                      MAX_PROXY_TIMEOUT_SECONDS,
                    ) * 1_000,
                }
              : {}),
          };
          const backupIntervalMinutes = parseIntOption(
            opts.backupInterval,
            "backup interval",
            MIN_BACKUP_INTERVAL_MINUTES,
            MAX_BACKUP_INTERVAL_MINUTES,
          );
          const backupKeep = parseIntOption(
            opts.backupKeep,
            "backup keep count",
            MIN_BACKUP_KEEP,
            MAX_BACKUP_KEEP,
          );

          if (opts.token !== undefined) {
            console.error(
              "Error: --token was removed: pass the launch token via the HARPOC_TOKEN environment variable or --token-file <path> — command-line arguments are visible to other local processes.",
            );
            process.exit(1);
          }

          if (opts.allowedHost.length > 0 && !opts.rest) {
            console.error("Error: --allowed-host requires --rest.");
            process.exit(1);
          }
          if (opts.rest) {
            // Refused before the vault opens, like every other launch typo:
            // a misconfigured listener must not cost a session.
            try {
              assertBindAllowed(opts.host, opts.allowedHost);
            } catch (err) {
              console.error(`Error: ${failureText(err, "the bind check failed unexpectedly")}`);
              process.exit(1);
            }
          }

          if (opts.tokenFile !== undefined && !opts.mcp) {
            console.error(
              "Error: --token-file requires --mcp. The Streamable HTTP transport authenticates per request via Authorization: Bearer.",
            );
            process.exit(1);
          }

          if (opts.allowTokenless && !opts.mcp) {
            console.error(
              "Error: --allow-tokenless requires --mcp. The Streamable HTTP transport has no tokenless mode.",
            );
            process.exit(1);
          }

          if (opts.allowTokenless && (opts.tokenFile !== undefined || process.env.HARPOC_TOKEN)) {
            console.error(
              "Error: --allow-tokenless conflicts with a launch token (--token-file / HARPOC_TOKEN). Provide one or the other.",
            );
            process.exit(1);
          }

          if (opts.rest && opts.mcpHttp && port === mcpHttpPort) {
            console.error(
              `Error: --port and --mcp-http-port must differ (both are ${String(port)}).`,
            );
            process.exit(1);
          }

          if (opts.rest && opts.certRenew && port === certRenewPort) {
            console.error(
              `Error: --port and --cert-renew-port must differ (both are ${String(port)}).`,
            );
            process.exit(1);
          }
          if (opts.mcpHttp && opts.certRenew && mcpHttpPort === certRenewPort) {
            console.error(
              `Error: --mcp-http-port and --cert-renew-port must differ (both are ${String(mcpHttpPort)}).`,
            );
            process.exit(1);
          }
          for (const [flag, enabled, other] of [
            ["--port", opts.rest, port],
            ["--mcp-http-port", opts.mcpHttp, mcpHttpPort],
            ["--cert-renew-port", opts.certRenew, certRenewPort],
          ] as const) {
            if (opts.proxy && enabled && other === proxyPort) {
              console.error(
                `Error: ${flag} and --proxy-port must differ (both are ${String(proxyPort)}).`,
              );
              process.exit(1);
            }
          }

          // Read before the vault is loaded, like every other refusal above: a
          // bad file never touches the session.
          let fileToken: string | undefined;
          if (opts.tokenFile !== undefined) {
            const { readLaunchTokenFile } = await import("@harpoc/mcp-server");
            const read = readLaunchTokenFile(opts.tokenFile);
            if (!read.ok) {
              console.error(read.message.trimEnd());
              process.exit(1);
            }
            fileToken = read.token;
          }
          if (runtimeDir !== undefined) assertRuntimeDir(runtimeDir);
          // win32: no socket in a consumer directory — the proxy is TCP only and the agent a
          // named pipe per consumer; each consumer directory is still checked (an enrolment).
          const windowsConsumers =
            win32 && runtimeDir !== undefined && (opts.proxy || opts.sshAgent)
              ? consumerDirs(runtimeDir)
              : [];
          // One proxy.sock per consumer directory present: each directory is an
          // enrolment, and a misconfigured one refuses the start.
          const proxySockets =
            opts.proxy && runtimeDir !== undefined && !win32
              ? consumerSocketPaths(runtimeDir, "proxy.sock")
              : [];
          const trustedSockets =
            trustSpecs.length > 0 && runtimeDir !== undefined
              ? trustedProxySockets(runtimeDir, proxySockets, trustSpecs)
              : [];
          // One ssh-agent.sock per consumer directory (win32: one pipe, granting the consumer's
          // account); a --ssh-agent that serves no consumer refuses the start (a consumer
          // directory named as the runtime directory lists none).
          const sshAgentSockets: { consumer: string; socketPath: string; sid?: string }[] =
            !opts.sshAgent || runtimeDir === undefined
              ? []
              : win32
                ? windowsConsumers.map(({ consumer, sid }) => {
                    if (sid === undefined) {
                      throw VaultError.invalidInput(
                        `consumer ${JSON.stringify(consumer)}: no account SID resolved for the pipe's access list`,
                      );
                    }
                    return { consumer, socketPath: agentSocketPipeName(consumer), sid };
                  })
                : consumerSocketPaths(runtimeDir, "ssh-agent.sock").map((socketPath) => ({
                    consumer: basename(dirname(socketPath)),
                    socketPath,
                  }));
          if (opts.sshAgent && runtimeDir !== undefined && sshAgentSockets.length === 0) {
            const recipe = win32
              ? "deploy/windows/install-two-identity.ps1"
              : "deploy/linux/install-two-identity.sh";
            throw VaultError.invalidInput(
              `${runtimeDir.source}: --ssh-agent found no consumer directory under ${runtimeDir.path} (one per agent user: ${recipe})`,
            );
          }
          for (const { file, agent } of rotationSpecs) assertIssueTokenFile(file, agent);
          const backupDir = opts.backupDir === undefined ? undefined : resolve(opts.backupDir);
          if (backupDir !== undefined) {
            const { assertHeldDir, assertOwnerOnlyDir, assertUnlinkedDir } =
              await import("@harpoc/core");
            assertUnlinkedDir(backupDir, "--backup-dir");
            let held: string;
            try {
              held = await assertHeldDir(backupDir, "--backup-dir");
            } catch (err) {
              // A refused walk lets the directory's own refusal speak first.
              assertOwnerOnlyDir(backupDir, "--backup-dir");
              throw err;
            }
            assertOwnerOnlyDir(held, "--backup-dir");
          }

          const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir as string | undefined);
          // The unlock key is read last, after every refusal above — a bad source never costs a
          // session — and handed to the engine, which wipes it. Without either option the
          // daemon loads the session as before.
          let unlockKey: Uint8Array | undefined;
          const unlockKeyWarnings: string[] = [];
          if (opts.unlockKeyFile !== undefined) {
            const { readUnlockKeyFile } = await import("@harpoc/core");
            unlockKey = await readUnlockKeyFile(opts.unlockKeyFile, {
              onWarning: (warning) => unlockKeyWarnings.push(warning),
            });
          } else if (opts.unlockCredential !== undefined) {
            const { readUnlockCredential } = await import("@harpoc/core");
            unlockKey = await readUnlockCredential(opts.unlockCredential, process.env);
          } else if (opts.unlockKeyDpapi !== undefined) {
            const { readUnlockKeyDpapi } = await import("@harpoc/core");
            unlockKey = await readUnlockKeyDpapi(opts.unlockKeyDpapi);
          }
          console.error(`[harpoc] harpoc ${buildName()}`);
          if (opts.unlockKeyFile !== undefined) {
            console.error(
              `Warning: --unlock-key-file is a password file by another name: without a sealer, whoever can read ${opts.unlockKeyFile} unlocks the vault.`,
            );
            for (const warning of unlockKeyWarnings) {
              console.error(`Warning: --unlock-key-file: ${warning}`);
            }
          }
          // Model A's calls stay byte-identical: the options object in memory mode only.
          const engineOptions: [] | [{ sessionMode: "memory" }] =
            opts.session === "memory" ? [{ sessionMode: "memory" }] : [];
          engine =
            unlockKey === undefined
              ? await loadUnlockedEngine(vaultDir, ...engineOptions)
              : await unlockEngineWithKey(vaultDir, unlockKey, ...engineOptions);
          const unlocked = engine;
          const credentialsDir = process.env.CREDENTIALS_DIRECTORY;
          engine.declareDaemon({
            protectedDirs: [
              ...(runtimeDir !== undefined ? [resolve(runtimeDir.path)] : []),
              ...(opts.unlockCredential !== undefined &&
              credentialsDir !== undefined &&
              credentialsDir !== ""
                ? [resolve(credentialsDir)]
                : []),
              ...(backupDir !== undefined ? [backupDir] : []),
            ],
            protectedFiles: [
              ...(opts.unlockKeyFile !== undefined ? [resolve(opts.unlockKeyFile)] : []),
              ...(opts.unlockKeyDpapi !== undefined ? [resolve(opts.unlockKeyDpapi)] : []),
              ...rotationSpecs.map(({ file }) => resolve(file)),
              ...(opts.tokenFile !== undefined ? [resolve(opts.tokenFile)] : []),
            ],
          });
          if (opts.session === "memory") {
            console.error(
              "[harpoc] memory session: the vault stays unlocked in this process alone (no session file of its own, no idle seal; an expired session file in the vault directory is erased every 30 seconds) until POST /api/v1/vault/lock or SIGTERM",
            );
          }

          let rotationScheduler: { stop(): Promise<void> } | undefined;
          let mcpServer: { close(): Promise<void> } | undefined;
          let mcpHttpServer: { close(): Promise<void> } | undefined;
          let restServer: { close(): void } | undefined;
          let restOAuthManager: { cancelPendingFlows(): void } | undefined;
          let refreshScheduler: { stop(): Promise<void> } | undefined;
          let renewalScheduler: { stop(): Promise<void> } | undefined;
          let backupScheduler: { stop(): Promise<void> } | undefined;
          let egressProxy: { close(): Promise<void> } | undefined;
          let proxyBoundPort: number | undefined;
          const trustedConsumers: string[] = [];
          const trustedUids: { readonly agent: string; readonly uid: number }[] = [];
          const agentSockets: { readonly consumer: string; stop(): Promise<void> }[] = [];

          const startedAt = Date.now();
          let mcpHttpBoundPort: number | undefined;
          let stdioClosed = false;

          // The stop row mirrors the start row: one per started
          // listener, before its close. A sealed vault cannot take the row,
          // and a stop that cannot be recorded must not block the stop.
          const auditStop = (
            transport: ServerTransport,
            tokenless: boolean,
            listenerPort: number | undefined,
            trigger: ServerStopTrigger,
            consumer?: string,
            uid?: number,
          ): void => {
            try {
              engine?.auditServerStop({
                transport,
                tokenless,
                ...(listenerPort !== undefined ? { port: listenerPort } : {}),
                ...(consumer !== undefined ? { consumer } : {}),
                ...(uid !== undefined ? { uid } : {}),
                uptimeMs: Date.now() - startedAt,
                trigger,
              });
            } catch {
              // Best-effort on the sealed path.
            }
          };

          const settle = (step: () => unknown): Promise<unknown> =>
            Promise.resolve()
              .then(step)
              .catch(() => undefined);
          let stopping: Promise<void> | undefined;
          let pendingStart: Promise<void> | undefined;
          const stopAll = (trigger: ServerStopTrigger): Promise<void> =>
            (stopping ??= (async () => {
              if (pendingStart) await endedOrCapped(pendingStart);
              // First: no token file is written after the stop rows.
              if (rotationScheduler) await settle(() => rotationScheduler?.stop());
              // Drain an in-flight refresh tick before the store closes — a
              // rotated refresh_token arriving on a closed database is lost
              // permanently (the provider already invalidated the old one).
              if (refreshScheduler) await settle(() => refreshScheduler?.stop());
              // Same reasoning for certificate renewal: an order abandoned
              // between issuance and storage is lost for good.
              if (renewalScheduler) await settle(() => renewalScheduler?.stop());
              if (backupScheduler) await settle(() => backupScheduler?.stop());
              if (mcpServer && !stdioClosed) {
                auditStop("stdio", opts.allowTokenless === true, undefined, trigger);
                await settle(() => mcpServer?.close());
              }
              if (mcpHttpServer) {
                auditStop("http", false, mcpHttpBoundPort, trigger);
                await settle(() => mcpHttpServer?.close());
              }
              if (restServer) {
                auditStop("rest", false, port, trigger);
                await settle(() => restServer?.close());
              }
              if (egressProxy) {
                auditStop("proxy", false, proxyBoundPort, trigger);
                for (const consumer of trustedConsumers) {
                  auditStop("proxy", true, undefined, trigger, consumer);
                }
                for (const { agent, uid } of trustedUids) {
                  auditStop("proxy", true, proxyBoundPort, trigger, agent, uid);
                }
                await settle(() => egressProxy?.close());
              }
              for (const agentSocket of agentSockets) {
                auditStop("ssh-agent", true, undefined, trigger, agentSocket.consumer);
                await settle(() => agentSocket.stop());
              }
              // Abort the REST app's pending background OAuth flows before the
              // store closes: each authorization-code flow pins a loopback
              // listener and a 5-minute timer, and its completion writes to the
              // vault. Cancellation is a synchronous abort fan-out — nothing to
              // drain, unlike the schedulers above.
              await settle(() => restOAuthManager?.cancelPendingFlows());
            })());
          stopStarted = stopAll;

          // The starts run one after another, so one slot is enough. The refusal once a stop began
          // ends the action, whose catch leaves the exit to that stop.
          const bringUp = async <T>(
            start: () => Promise<T>,
            serving?: (listener: T) => void,
          ): Promise<T> => {
            if (stopping !== undefined) throw VaultError.vaultLocked();
            const up = start().then((listener) => {
              serving?.(listener);
              return listener;
            });
            pendingStart = up.then(
              () => undefined,
              () => undefined,
            );
            const listener = await up;
            pendingStart = undefined;
            if (stopping !== undefined) throw VaultError.vaultLocked();
            return listener;
          };

          const shutdown = async (trigger: ServerStopTrigger): Promise<void> => {
            if (shuttingDown) return;
            shuttingDown = true;
            await stopAll(trigger);
            await settle(() => engine?.destroy());
            process.exit(0);
          };

          const failStop = (err: VaultError): void => {
            if (shuttingDown) return;
            shuttingDown = true;
            listenerFailure = err;
            if (starting) return;
            void (async () => {
              await stopAll("listener_failed");
              await settle(() => engine?.destroy());
              handleError(err);
            })();
          };

          for (const signal of STOP_SIGNALS) process.on(signal, () => void shutdown(signal));

          // When stdio MCP runs alongside an HTTP server, MCP owns stdout for JSON-RPC.
          // Redirect console.log to stderr so HTTP startup messages don't corrupt the stream.
          if (opts.mcp && (opts.rest || opts.mcpHttp || opts.proxy || opts.sshAgent)) {
            console.log = console.error;
          }

          // The token files are written before the first listener accepts a request; an inactive
          // agent's spec is skipped with its warning and its file left as it was, and any other
          // refused first mint (an unknown agent, an unwritable file) fails the start.
          if (rotationSpecs.length > 0) {
            const { TokenRotationScheduler } = await import("@harpoc/core");
            const written: string[] = [];
            let firstMints = true;
            const scheduler = new TokenRotationScheduler(engine, rotationSpecs, {
              onError: (spec, err) => {
                // The code alone: the refusal's row is the engine's, and no message reaches stderr.
                if (shuttingDown) return;
                const code = err instanceof VaultError ? err.code : ErrorCode.INTERNAL_ERROR;
                console.error(`Warning: --issue-token agent=${spec.agent}: ${code}`);
              },
              onRotate: (spec) => {
                if (firstMints) written.push(spec.agent);
              },
            });
            await scheduler.start();
            firstMints = false;
            rotationScheduler = scheduler;
            const count = written.length;
            const agents = written.join(", ");
            console.error(
              count === 0
                ? "[harpoc] token rotation: no token file written"
                : count === 1
                  ? `[harpoc] token rotation: 1 token file written (${agents}), re-minted at half its TTL`
                  : `[harpoc] token rotation: ${String(count)} token files written (${agents}), each re-minted at half its TTL`,
            );
          }

          // The Harpoc CA, and the classical one beside it where an agent is named for it: loaded
          // once, after the vault opens and before the first listener, and the root of its agent's
          // chain written into every consumer directory — a write that fails refuses the start
          // before any listener's row, and so does a classical CA that is not served. Without a
          // CA, or with an expired one (a line on stderr), no host is intercepted: CONNECT answers
          // 501, or beside a --proxy-pass-connect spec is a blind tunnel where the caller's spec
          // admits it and no secret is brokered for it, else 403 PROXY_CONNECT_DENIED.
          if (opts.proxy) {
            proxyCa = await loadProxyCaWiring(engine, {
              classicalAgents,
              passConnectAgents: passSpecs.map(({ agent }) => agent),
            });
            if (proxyCa !== undefined) {
              const consumers = win32
                ? windowsConsumers
                : proxySockets.map((socketPath) => {
                    const dir = dirname(socketPath);
                    return { consumer: basename(dir), dir };
                  });
              const files = consumerCaFiles(proxyCa, consumers);
              writeConsumerCaFiles(files);
              const line = caFilesLine(proxyCa, consumers.length, files);
              if (line !== undefined) console.error(line);
            }
          }

          if (opts.mcp) {
            await bringUp(
              async () => {
                const { createStdioServerFactory } = await import("@harpoc/mcp-server");
                const { serveStdio } = await import("@modelcontextprotocol/server/stdio");
                // The launch token arrives through --token-file or the ambient
                // HARPOC_TOKEN (the file wins) — never argv. A profile-set
                // variable must not error out --rest-only starts, so the env var
                // is never checked without --mcp.
                const factory = createStdioServerFactory({
                  engine: unlocked,
                  launchToken: fileToken ?? process.env.HARPOC_TOKEN,
                  allowTokenless: opts.allowTokenless,
                  enableTtyPrompt: true,
                });
                return serveStdio(factory, {
                  onerror: (error) =>
                    process.stderr.write(
                      `[harpoc] MCP stdio error: ${failureText(error, "unexpected failure")}\n`,
                    ),
                });
              },
              (handle) => {
                mcpServer = handle;
                // The SDK transport listens for data and error only: an MCP host
                // that hangs up (stdin EOF) closes nothing. That hang-up is the
                // stdio server's graceful stop — alone, it ends the
                // process; beside a listener or a scheduler it ends only the stdio
                // server, and the rest keeps serving.
                process.stdin.once("end", () => {
                  if (stdioClosed || shuttingDown) return;
                  stdioClosed = true;
                  auditStop("stdio", opts.allowTokenless === true, undefined, "transport_closed");
                  const alone =
                    !opts.rest &&
                    !opts.mcpHttp &&
                    !opts.proxy &&
                    !opts.sshAgent &&
                    !opts.oauthRefresh &&
                    !opts.certRenew;
                  const closed = handle.close().catch(() => undefined);
                  if (alone) void closed.then(() => shutdown("transport_closed"));
                });
              },
            );
            console.error("[harpoc] MCP server running on stdio");
          }

          if (opts.mcpHttp) {
            const server = await bringUp(
              async () => {
                const { startMcpHttpServer } = await import("@harpoc/mcp-server");
                return startMcpHttpServer({
                  engine: unlocked,
                  port: mcpHttpPort,
                  onListenerError: failStop,
                });
              },
              (listener) => {
                mcpHttpServer = listener;
                mcpHttpBoundPort = listener.port;
              },
            );
            console.error(
              `[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:${server.port}${server.endpoint}`,
            );
          }

          if (opts.rest) {
            const server = await bringUp(
              async () => {
                const { startServer, createDefaultOAuthManager } = await import("@harpoc/rest-api");
                // Constructed here, not inside createApp: the shutdown path needs a
                // handle on the manager to cancel its pending flows.
                const oauthManager = createDefaultOAuthManager(unlocked);
                restOAuthManager = oauthManager;
                const uiDir = opts.ui ? resolveUiDistDir() : undefined;
                return startServer({
                  engine: unlocked,
                  port,
                  hostname: opts.host,
                  allowedHosts: opts.allowedHost,
                  oauthManager,
                  uiDir,
                  onListenerError: failStop,
                });
              },
              (listener) => {
                restServer = listener;
              },
            );
            if (opts.ui) {
              // Fragment, not query: the token must never appear in a request
              // line a server or proxy could log.
              const launchToken = engine.createToken(
                "web-ui",
                [Permission.ADMIN],
                uiTokenTtlMs ?? MAX_TOKEN_TTL_MS,
                {
                  principalType: "user",
                  label: "web-ui launch",
                },
              );
              // A browser looks a name up for itself, and the token goes where its answer leads; any
              // other host stays as given, since the host check need not admit the address it bound.
              const uiHost = isLoopbackName(opts.host.trim())
                ? (server.address() as AddressInfo).address
                : opts.host;
              const bare = uiHost.includes(":") && !uiHost.startsWith("[");
              console.error(
                `[harpoc] Web UI: http://${bare ? `[${uiHost}]` : uiHost}:${String(port)}/ui#token=${launchToken}`,
              );
              const validity =
                uiTokenTtlMs === undefined ? "24 h cap" : `${String(uiTokenTtlMs / 60_000)} min`;
              console.error(
                `[harpoc] The link grants admin access until the token expires (${validity}). Do not share it.`,
              );
            }
          }

          if (opts.proxy) {
            // Nothing for a missing credential's 407 but where its report carries the kernel's
            // uid: git draws that challenge on every healthy CONNECT and answers it.
            const onError = (err: VaultError, status: number, reported?: ProxyReported): void => {
              if (shuttingDown) return;
              if (
                status === 407 &&
                err.code === ErrorCode.INVALID_TOKEN &&
                reported?.uid === undefined
              ) {
                return;
              }
              console.error(refusalLine(err.code, reported, opts.proxyLog === true));
            };
            const onServed = (served: ProxyServed): void => {
              if (shuttingDown) return;
              console.error(servedLine(served));
            };
            const onHandshakeFailed: HandshakeFailedHook = (info) => {
              if (shuttingDown) return;
              console.error(handshakeFailedLine(info));
            };
            const { proxy, boundPort } = await bringUp(
              async () => {
                const { createEgressProxy } = await import("@harpoc/egress-proxy");
                // The proxy parses each CA's key when it is created (caSigner) and reads the bytes
                // no more: they are zero-filled here, whether the creation succeeds or throws.
                let created: ReturnType<typeof createEgressProxy>;
                try {
                  created = createEgressProxy({
                    engine: unlocked,
                    ...(proxyCa === undefined ? {} : { ca: proxyCa.options }),
                    ...(proxyCa?.classical === undefined
                      ? {}
                      : { classical: proxyCa.classical.options }),
                    ...(passSpecs.length === 0 ? {} : { passConnect: passSpecs }),
                    onListenerError: failStop,
                    onError,
                    ...(opts.proxyLog ? { onServed } : {}),
                    ...(proxyCa?.postQuantum ? { onHandshakeFailed } : {}),
                    ...proxyLimits,
                  });
                } finally {
                  wipeCaKeys(proxyCa);
                }
                const bound = await created.listenTcp(proxyPort, "127.0.0.1");
                return { proxy: created, boundPort: bound.port };
              },
              (listener) => {
                egressProxy = listener.proxy;
                proxyBoundPort = listener.boundPort;
              },
            );
            for (const socketPath of proxySockets) {
              await bringUp(() => proxy.listenSocket(socketPath));
            }
            for (const { socketPath, consumer, secrets } of trustedSockets) {
              await bringUp(
                () => proxy.listenTrustedSocket(socketPath, consumer, secrets),
                () => {
                  trustedConsumers.push(consumer);
                },
              );
            }
            for (const { uid, agent, secrets } of trustUidSpecs) {
              proxy.trustPeerUid(uid, agent, secrets);
              trustedUids.push({ agent, uid });
            }
            const sockets =
              runtimeDir === undefined
                ? " (TCP only: no --runtime-dir)"
                : win32
                  ? " (TCP only: Windows serves no proxy.sock)"
                  : proxySockets.length === 0
                    ? ` (TCP only: no consumer directory under ${runtimeDir.path})`
                    : ` and ${String(proxySockets.length)} consumer socket${proxySockets.length === 1 ? "" : "s"} (<consumer>/proxy.sock)`;
            const trusted =
              trustedSockets.length === 0
                ? ""
                : ` and ${String(trustedSockets.length)} trusted socket${trustedSockets.length === 1 ? "" : "s"} (<consumer>/proxy-trusted.sock)`;
            const uids =
              trustUidSpecs.length === 0
                ? ""
                : ` and ${String(trustUidSpecs.length)} trusted uid${trustUidSpecs.length === 1 ? "" : "s"} (${trustUidSpecs.map(({ agent }) => agent).join(", ")})`;
            const blind =
              passSpecs.length === 0
                ? ""
                : ` and blind tunnels for ${String(passSpecs.length)} agent${passSpecs.length === 1 ? "" : "s"} (${passSpecs.map(({ agent }) => agent).join(", ")})`;
            const connect = proxyCa === undefined ? "" : connectSummary(proxyCa);
            console.error(
              `[harpoc] egress proxy listening on http://127.0.0.1:${String(boundPort)}${sockets}${trusted}${uids}${blind}${connect}`,
            );
          }

          if (opts.sshAgent && runtimeDir !== undefined) {
            for (const { consumer, socketPath, sid } of sshAgentSockets) {
              await bringUp(
                async () => {
                  const { AgentSocketServer } = await import("@harpoc/core");
                  return AgentSocketServer.start({
                    socketPath,
                    consumer,
                    engine: unlocked,
                    ...(sid !== undefined ? { win32ConsumerSid: sid } : {}),
                    onError: (err) => {
                      // The code alone: the refusal's row is the engine's; no message reaches stderr.
                      if (shuttingDown) return;
                      console.error(`[harpoc] ssh-agent ${consumer}: ${err.code}`);
                    },
                  });
                },
                (listener) => {
                  agentSockets.push(listener);
                },
              );
            }
            const count = sshAgentSockets.length;
            console.error(
              win32
                ? `[harpoc] ssh-agent listening on ${String(count)} consumer pipe${count === 1 ? "" : "s"} (\\\\.\\pipe\\harpoc-<consumer>-ssh-agent) for the consumer directories under ${runtimeDir.path}`
                : `[harpoc] ssh-agent listening on ${String(count)} consumer socket${count === 1 ? "" : "s"} (<consumer>/ssh-agent.sock) under ${runtimeDir.path}`,
            );
          }

          if (opts.oauthRefresh) {
            const { TokenRefreshScheduler } = await import("@harpoc/oauth-proxy");
            const scheduler = new TokenRefreshScheduler(engine, {
              onRefreshError: (secretId, err) => {
                // A refresh racing shutdown fails with vaultLocked — not operator-actionable.
                if (shuttingDown) return;
                console.error(
                  `Warning: OAuth token refresh failed (${secretId}): ${failureText(err, "unexpected failure")}`,
                );
              },
            });
            scheduler.start();
            refreshScheduler = scheduler;
            console.error("[harpoc] OAuth token refresh scheduler running (60s interval)");
          }

          if (opts.certRenew) {
            const { CertManager, RenewalScheduler } = await import("@harpoc/cert-manager");
            const certManager = new CertManager(engine);
            const scheduler = new RenewalScheduler(
              engine,
              {
                renewCertificate: (secretId) =>
                  certManager.renewCertificate(secretId, { httpPort: certRenewPort }),
              },
              {
                onRenewError: (secretId, err, phase) => {
                  if (shuttingDown) return;
                  const detail = failureText(err, "unexpected failure");
                  console.error(
                    phase === "audit"
                      ? `Warning: the failed-renewal audit row could not be written (${secretId}): ${detail}`
                      : `Warning: certificate renewal failed (${secretId}): ${detail}`,
                  );
                },
              },
            );
            scheduler.start();
            renewalScheduler = scheduler;
            console.error(
              "[harpoc] certificate renewal scheduler running (checks hourly, first check in ~1 h; auto-renew certificates only)",
            );
          }

          if (backupDir !== undefined) {
            const { BackupScheduler } = await import("@harpoc/core");
            if (!shuttingDown) {
              const scheduler = new BackupScheduler(engine, {
                dir: backupDir,
                intervalMs: backupIntervalMinutes * 60_000,
                keep: backupKeep,
                label: "--backup-dir",
                onError: (err) => {
                  if (shuttingDown) return;
                  const code = err instanceof VaultError ? err.code : ErrorCode.INTERNAL_ERROR;
                  console.error(`Warning: --backup-dir: ${code}`);
                },
              });
              scheduler.start();
              backupScheduler = scheduler;
            }
          }
          starting = false;
          if (listenerFailure !== undefined) throw listenerFailure;
        } catch (err: unknown) {
          wipeCaKeys(proxyCa);
          if (shuttingDown && listenerFailure === undefined) return;
          shuttingDown = true;
          await stopStarted?.(listenerFailure === undefined ? "start_failed" : "listener_failed");
          await engine?.destroy().catch(() => undefined);
          handleError(listenerFailure ?? err);
        }
      },
    );
}
