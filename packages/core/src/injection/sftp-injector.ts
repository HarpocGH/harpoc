import { dirname } from "node:path";
import type {
  ConnectionConfig,
  InjectionPolicy,
  SftpAction,
  SftpResult,
  TextPart,
} from "@harpoc/shared";
import {
  DEFAULT_SSH_TIMEOUT_MS,
  ErrorCode,
  VaultError,
  echoField,
  token,
  vaultText,
} from "@harpoc/shared";
import { textOf } from "../crypto/plaintext.js";
import {
  controlledPathDirs,
  matchesHostAllowlist,
  resolveAndMatchCommand,
  resolveExecutable,
} from "./allowlist.js";
import type { FsIsolationMechanism } from "./fs-isolation.js";
import { isPortNumber } from "./host-port.js";
import type { DaemonPaths } from "./local-path.js";
import { resolveSftpLocalPath } from "./local-path.js";
import type { NetworkIsolationMechanism } from "./network-isolation.js";
import type { SpawnCapturedResult } from "./spawn-captured.js";
import { spawnCaptured } from "./spawn-captured.js";
import { EphemeralSshAgent } from "./ssh-agent/index.js";
import { pinnedByHybridAlone } from "./ssh-agent/known-hosts.js";
import {
  assertNativeWin32SshClient,
  buildSshEnv,
  isHostKeyFailure,
  kexRefusalOf,
  SSH_PQ_KEX,
  sshHardeningArgs,
  sshTargetRefusal,
  startsWithDash,
  writeIdentityFile,
  writeKnownHosts,
  writeTempSshFile,
} from "./ssh-common.js";
import type { SshPqKex, TempSshFile } from "./ssh-common.js";
import { refuseClientWithoutKeyType, refuseClientWithoutPqKex } from "./ssh-common-version.js";
import type { TreeKillMechanism } from "./win32-job-wrapper.js";

/**
 * Metadata-only audit projection of an SFTP operation — never a
 * credential or file content. Every field the builder writes is request- or
 * policy-derived (available before the operation runs), so the same projection
 * covers both a successful use and a denial: `buildSftpAuditDetails` needs only
 * the action and the policy's two isolation flags, not a result. Optional are
 * `host` and `remote_path`, each left out when the action's value is not a
 * string, and the six result-derived keys (`sanitized`, `descendant_sweep`,
 * `tree_kill`, `strict_tree_exit`, `isolation_mechanism`,
 * `fs_isolation_mechanism`), which the engine folds onto a row whose spawn
 * returned a result — a success, or a graceful non-throwing failure such as
 * PROCESS_TIMEOUT; a throw — before the spawn, or from `toSftpResult` after
 * it — carries the request- and policy-derived keys only.
 */
export interface SftpAuditDetails {
  host?: string;
  operation: string;
  port: number | null;
  remote_path?: string;
  local_path: string | null;
  /** The policy's network-isolation demand — on every row, like git's and ssh's. */
  network_isolation: boolean;
  /** Present on a spawned row when the network tier delivered the demand. */
  isolation_mechanism?: NetworkIsolationMechanism;
  /** The policy's filesystem-isolation demand — on every row. */
  fs_isolation: boolean;
  /** Present on a spawned row when the filesystem tier delivered the demand. */
  fs_isolation_mechanism?: FsIsolationMechanism;
  /** Present only when the credential redaction changed the captured output. */
  sanitized?: true;
  /** Present only when the win32 descendant sweep ran after a timed-out spawn. */
  descendant_sweep?: { killed: number; failed: boolean };
  /** The win32 spawn tier: the job wrapper, or the taskkill + sweep path behind it. */
  tree_kill?: TreeKillMechanism;
  /** Present when the policy's strict tree exit applied to the spawn. */
  strict_tree_exit?: true;
}

/**
 * The sftp executor's return to the engine: the wire result plus the six
 * result-derived keys the engine folds onto its post-spawn audit row —
 * whether the spawn seam's redaction changed the captured output, when a
 * sweep ran its outcome, on win32 the tier the spawn ran under, whether the
 * policy's strict tree exit applied, and the isolation tiers that delivered the
 * policy's demands. {@link SftpResult} stays byte-identical.
 */
export interface SftpExecution {
  result: SftpResult;
  sanitized: boolean;
  /** Set only when the win32 descendant sweep ran — rides the audit row, never the wire result. */
  descendantSweep?: { killed: number; failed: boolean };
  /** Set only on win32 — the spawn tier; rides the audit row, never the wire result. */
  treeKill?: TreeKillMechanism;
  /** Present when the policy's strict tree exit applied to the spawn. */
  strictTreeExit?: true;
  /** The network tier that delivered the policy's demand — rides the audit row, never the wire result. */
  isolationMechanism?: NetworkIsolationMechanism;
  /** The filesystem tier that delivered the policy's demand — rides the audit row, never the wire result. */
  fsIsolationMechanism?: FsIsolationMechanism;
}

/** Builds the metadata-only audit projection for an SFTP action and its policy's
 * isolation flags. Pure — the engine calls it for both success and failed
 * `secret.use` rows. */
export function buildSftpAuditDetails(
  action: SftpAction,
  policy: InjectionPolicy,
): SftpAuditDetails {
  return {
    ...(typeof action.host === "string" ? { host: action.host } : {}),
    operation: action.operation,
    port: isPortNumber(action.port) ? action.port : null,
    ...(typeof action.remote_path === "string" ? { remote_path: action.remote_path } : {}),
    local_path: typeof action.local_path === "string" ? action.local_path : null,
    network_isolation: policy.network_isolation === true,
    fs_isolation: policy.fs_isolation === true,
  };
}

/** sftp's line buffer (`char cmd[2048]`, read with `fgets`): a longer line is cut in two. */
const MAX_BATCH_COMMAND_BYTES = 2047;

const LOCAL_FILE_OPERATIONS: readonly string[] = ["upload", "download"];

/**
 * Write the single scripted sftp command to a 0600 batch file in a 0700 temp
 * directory — sftp's own argv carries no path at all beyond the
 * batch file itself, so the vault-authored command is the only thing that
 * reaches the transfer.
 */
function writeBatchFile(content: string): TempSshFile {
  return writeTempSshFile("harpoc-sftp-batch-", "batch", content);
}

/** True if `value` contains any C0 control character (including CR/LF/NUL) —
 * mirrors schemas.ts's `hasControlCharacters`. The schema already refuses
 * these on `remote_path`/`local_path` at the boundary, but core never
 * re-validates a caller-supplied action inside `useSecret`, so this is the
 * injector's own defense in depth — a newline is the one character that
 * could otherwise inject a second scripted batch command. */
function hasBatchControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) <= 0x1f) return true;
  }
  return false;
}

/**
 * Refuse a batch-injection-relevant path shape, then double-quote it for
 * sftp's batch-mode tokenizer (so a path containing whitespace survives as
 * one token). Quoting alone does not neutralize an attacker-controlled path:
 * OpenSSH sftp's batch reader (`makeargv`) strips the surrounding quotes
 * during tokenization, and only then do `parse_getput_flags`/`parse_ls_flags`
 * run `getopt(3)` over the result — so a token that arrived as `"-r"` is an
 * ordinary `-r` option by the time sftp's own flag parser sees it, regardless
 * of the quotes wrapped around it here. Refused, in order:
 *  - a leading `-` — would parse as an sftp option (`-r`/`-a`/`-P`/...)
 *    instead of a path (reachable from the `remote_path` slot, on either
 *    side of `getopt`'s argument permutation; the `local_path` slot holds the
 *    resolved absolute path);
 *  - a trailing `\` — immediately before the closing `"` it escapes that
 *    quote inside the double-quoted token, merging this token with whatever
 *    follows and silently retargeting the transfer;
 *  - a `"` — sftp's batch parser has no escape for a quote inside a quoted
 *    token, so an unescapable quote could desync the single scripted
 *    command;
 *  - a control character or newline — the schema already refuses these at
 *    the boundary, but this makes the injector's own defense symmetric with
 *    the checks above (a newline is the one character that could inject a
 *    second scripted command).
 */
function quotePath(path: unknown): string {
  if (typeof path !== "string" || path.startsWith("-")) {
    throw VaultError.invalidInput(
      vaultText`sftp path must not start with '-' (would be parsed as an sftp option)`,
    );
  }
  if (path.endsWith("\\")) {
    throw VaultError.invalidInput(
      vaultText`sftp path must not end with '\\' (would merge with the closing quote)`,
    );
  }
  if (path.includes('"')) {
    throw VaultError.invalidInput(vaultText`sftp path must not contain a double-quote character`);
  }
  if (hasBatchControlCharacters(path)) {
    throw VaultError.invalidInput(
      vaultText`sftp path must not contain control characters or newlines`,
    );
  }
  return `"${path}"`;
}

/**
 * `local_path` is schema-required for upload/download (`refineSftpAction`) —
 * this is defense in depth for a caller that reaches the injector without
 * going through schema validation.
 */
function requireLocalPath(action: SftpAction): string {
  if (!action.local_path) {
    throw VaultError.invalidInput(
      vaultText`local_path is required for ${token(action.operation, LOCAL_FILE_OPERATIONS)}`,
    );
  }
  return action.local_path;
}

/**
 * The single scripted sftp command for the action's operation;
 * an upload or download names `resolvedLocal`, the path `resolveSftpLocalPath`
 * judged, never the caller's spelling.
 */
function buildBatchCommand(action: SftpAction, resolvedLocal: string | null): string {
  const remote = quotePath(action.remote_path);
  if (
    (action.operation === "upload" || action.operation === "download") &&
    action.remote_path.includes("\\")
  ) {
    throw VaultError.invalidInput(vaultText`sftp remote path must not contain a backslash`);
  }
  switch (action.operation) {
    case "upload":
      return `put ${quotePath(resolvedLocal)} ${remote}\n`;
    case "download":
      return `get ${remote} ${quotePath(resolvedLocal)}\n`;
    case "list":
      return `ls -l ${remote}\n`;
  }
}

/** Maps a settled spawn result to the process-shaped `SftpResult`, or throws
 * for the outcomes the vault treats as a hard failure rather than a return
 * value: a pinned host-key mismatch, a key exchange refused where the policy requires the
 * post-quantum one and the agent was not asked (`kexOpen`), a connect failure (including OpenSSH's
 * generic exit 255 for connection/auth/protocol failure), or (unlike a
 * remote shell command's arbitrary exit status) any other non-zero exit from
 * the sftp client itself — sftp's batch mode aborts and reports failure on
 * the first failed scripted command, so a non-zero exit is always the
 * vault's own signal that the operation did not complete. */
function toSftpResult(r: SpawnCapturedResult, host: TextPart, kexOpen: boolean): SftpResult {
  if (isHostKeyFailure(r.stderr)) {
    throw VaultError.sshHostKeyMismatch(host);
  }
  if (r.spawn_failed) {
    throw VaultError.sshConnectFailed(host);
  }
  if (r.timed_out) {
    return {
      type: "sftp",
      exit_code: r.exit_code,
      stdout: r.stdout,
      stderr: r.stderr,
      timed_out: true,
      truncated: r.truncated ? true : undefined,
      signal: r.signal ?? undefined,
      error: ErrorCode.PROCESS_TIMEOUT,
    };
  }
  // OpenSSH clients exit 255 on connection/auth/protocol failure (a failed
  // batch command exits 1) — classify it as the connect failure it is. The
  // host-key check above must keep winning (a pinned-key mismatch also exits
  // 255), and a timeout is the vault's own kill, never a peer connect
  // failure — the same order the ssh injector classifies in.
  if (r.exit_code === 255) {
    const kexRefusal = kexOpen ? kexRefusalOf(r.stderr) : undefined;
    if (kexRefusal !== undefined) throw VaultError.pqKeyExchangeRequired(kexRefusal);
    throw VaultError.sshConnectFailed(host);
  }
  if (r.exit_code !== 0) {
    throw VaultError.sftpOperationFailed(r.exit_code);
  }
  return {
    type: "sftp",
    exit_code: r.exit_code,
    stdout: r.stdout,
    stderr: r.stderr,
    timed_out: undefined,
    truncated: r.truncated ? true : undefined,
    signal: r.signal ?? undefined,
    error: undefined,
  };
}

/**
 * Executes an SFTP file operation with the private key served through an
 * ephemeral in-process ssh-agent — the same agent lifecycle the SSH context
 * uses verbatim (thesis §4.5.7): host allowlist (fail-safe deny), strict
 * host-key verification against the pinned known_hosts (no TOFU), the sftp
 * binary pinned to a resolved absolute path in the command allowlist and handed
 * the ssh of its own directory where one stands there, and the single scripted
 * operation carried in a vault-authored 0600 batch file rather than sftp argv
 * (sftp has no per-path CLI flags of its own — the batch file is the only way
 * to script `put`/`get`/`ls` non-interactively).
 */
export async function executeSftpAction(
  action: SftpAction,
  secretValue: Uint8Array,
  policy: InjectionPolicy,
  config: ConnectionConfig | undefined,
  options?: { vaultFiles?: readonly string[]; daemon?: DaemonPaths; signal?: AbortSignal },
): Promise<SftpExecution> {
  // Defense in depth beside the schema's first-character anchor (mirrors the
  // SSH context): host and user reach argv, so a leading dash must never
  // parse as an option.
  if (startsWithDash(action.host) || startsWithDash(action.user)) {
    throw VaultError.invalidSshConfig(vaultText`host and user must not start with '-'`);
  }

  const targetRefusal = sshTargetRefusal(action);
  if (targetRefusal !== undefined) throw VaultError.invalidSshConfig(targetRefusal);

  // Host target allowlist — deny-by-default (an empty list refuses).
  if (!matchesHostAllowlist(action.host, policy.host_allowlist)) {
    throw VaultError.hostNotAllowed(echoField(action, "host"));
  }

  // Pinned host keys are required — no trust-on-first-use. SFTP reuses the
  // SSH known_hosts list unchanged.
  const knownHosts = config?.ssh?.known_hosts;
  if (!knownHosts || knownHosts.length === 0) {
    throw VaultError.sshNotConfigured();
  }

  const keyPem = textOf(secretValue);

  // Resolve + allowlist the sftp binary (fail-safe deny, absolute-path pinned).
  const sftpPath = resolveAndMatchCommand(
    "sftp",
    policy.command_allowlist,
    controlledPathDirs(),
    vaultText`sftp`,
  );
  assertNativeWin32SshClient(sftpPath, [keyPem]);
  // Asked for its lists and handed on with -S: by itself sftp starts the ssh of a compiled-in path.
  const sshPath = resolveExecutable("ssh", [dirname(sftpPath)]);
  const pqKeyExchange = policy.pq_key_exchange;
  let pqKex: readonly SshPqKex[] | null = null;
  if (pqKeyExchange && sshPath !== null) {
    pqKex = await refuseClientWithoutPqKex(sshPath, policy.env_allowlist);
  } else if (pqKeyExchange) {
    // No list tells what the client that sftp then starts knows, and a second name it does not
    // know would cost it the first: the one is passed alone, and a client without it refuses it.
    pqKex = [SSH_PQ_KEX[0]];
  }

  const resolvedLocal =
    action.operation === "upload" || action.operation === "download"
      ? await resolveSftpLocalPath({
          localPath: requireLocalPath(action),
          operation: action.operation,
          allowedDirs: policy.local_dirs,
          vaultFiles: options?.vaultFiles ?? [],
          daemon: options?.daemon,
        })
      : null;

  // The scripted command is built (and its paths validated) before any
  // temp resource is created, so a refused path never leaves a file behind.
  const batchCommand = buildBatchCommand(action, resolvedLocal);
  if (Buffer.byteLength(batchCommand) > MAX_BATCH_COMMAND_BYTES) {
    throw VaultError.invalidInput(vaultText`sftp paths are too long for one batch command`);
  }

  const timeoutMs = action.timeout_ms ?? DEFAULT_SSH_TIMEOUT_MS;
  const kh = writeKnownHosts(knownHosts);

  let agent: EphemeralSshAgent;
  try {
    agent = await EphemeralSshAgent.start(keyPem);
  } catch (err) {
    kh.dispose();
    throw err;
  }

  let identity: TempSshFile | null = null;
  let batch: TempSshFile | null = null;
  try {
    await refuseClientWithoutKeyType(
      sshPath,
      policy.env_allowlist,
      agent.keyType,
      pinnedByHybridAlone(knownHosts, action.host, action.port),
    );
    identity = writeIdentityFile(agent.publicKeyOpenssh);
    batch = writeBatchFile(batchCommand);

    const args = [
      ...sshHardeningArgs(kh, identity.file, Math.max(1, Math.ceil(timeoutMs / 1000)), pqKex),
      ...(sshPath === null ? [] : ["-S", sshPath]),
      ...(isPortNumber(action.port) ? ["-P", String(action.port)] : []),
      "-oBatchMode=yes",
      "-b",
      batch.file,
      `${action.user}@${action.host}`,
    ];
    const env = buildSshEnv(agent.authSock, policy.env_allowlist);
    const networkIsolation = policy.network_isolation === true;
    const fsIsolation = policy.fs_isolation === true;

    const r = await spawnCaptured(sftpPath, args, {
      env,
      timeoutMs,
      redact: [keyPem],
      networkIsolation,
      fsIsolation,
      strictTreeExit: policy.strict_tree_exit === true,
      signal: options?.signal,
    });

    return {
      result: toSftpResult(r, echoField(action, "host"), pqKeyExchange && !agent.asked),
      sanitized: r.redacted,
      ...(r.descendant_sweep ? { descendantSweep: r.descendant_sweep } : {}),
      ...(r.tree_kill ? { treeKill: r.tree_kill } : {}),
      ...(r.strict_tree_exit ? { strictTreeExit: true } : {}),
      ...(r.isolation_mechanism ? { isolationMechanism: r.isolation_mechanism } : {}),
      ...(r.fs_isolation_mechanism ? { fsIsolationMechanism: r.fs_isolation_mechanism } : {}),
    };
  } finally {
    agent.dispose();
    kh.dispose();
    identity?.dispose();
    batch?.dispose();
  }
}
