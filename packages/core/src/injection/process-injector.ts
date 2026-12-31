import { statSync } from "node:fs";
import type { ProcessAction, ProcessResult } from "@harpoc/shared";
import {
  DEDICATED_CONTEXT_BINARIES,
  DEFAULT_PROCESS_TIMEOUT_MS,
  ErrorCode,
  VaultError,
  dedicatedContextForBinary,
  echoField,
  normalizeBinaryBasename,
  token,
  vaultText,
} from "@harpoc/shared";
import type { AuditAttribution } from "../audit/attribution.js";
import { withAttribution } from "../audit/attribution.js";
import type { AuditLogger } from "../audit/audit-logger.js";
import { textOf } from "../crypto/plaintext.js";
import { controlledPathDirs, resolveAndMatchCommandPaths } from "./allowlist.js";
import { buildCleanEnv } from "./clean-env.js";
import { spawnCaptured } from "./spawn-captured.js";
import type { TreeKillMechanism } from "./win32-job-wrapper.js";

const DEDICATED_BINARY_WORDS: readonly string[] = [...DEDICATED_CONTEXT_BINARIES.keys()];
const DEDICATED_CONTEXT_WORDS: readonly string[] = [...DEDICATED_CONTEXT_BINARIES.values()];

/**
 * Executes a subprocess with an injected credential (process-mediated injection,
 * thesis §4.5.2). The credential is placed in the child's environment; the
 * command and args are passed as data with no shell interpretation. stdout and
 * stderr are captured, sanitized and returned to the caller — the credential is
 * never returned to the agent.
 *
 * Security invariants realized here:
 *  - No shell: spawn with shell:false so args cannot become instruction vehicles.
 *  - Command allowlisting: the command is pinned to a resolved absolute path.
 *  - Clean environment: only PATH, allowlisted vars and the injected credential.
 *  - Output sanitization: the value and its common encodings are redacted.
 */
export class ProcessInjector {
  constructor(private readonly auditLogger: AuditLogger | null) {}

  async executeWithSecret(
    action: ProcessAction,
    secretValue: Uint8Array,
    policy: {
      command_allowlist: string[];
      env_allowlist: string[];
      network_isolation?: boolean;
      fs_isolation?: boolean;
      strict_tree_exit?: boolean;
      pq_key_exchange?: boolean;
    },
    secretId?: string,
    attribution?: AuditAttribution,
    signal?: AbortSignal,
  ): Promise<ProcessResult> {
    const pathDirs = controlledPathDirs();
    const valueStr = textOf(secretValue);

    let resolvedPath: string;
    let env: Record<string, string>;
    try {
      const match = resolveAndMatchCommandPaths(
        action.command,
        policy.command_allowlist,
        pathDirs,
        echoField(action, "command"),
      );
      // The engine refuses such a use before the decrypt; a caller of the injector alone meets it here.
      if (policy.pq_key_exchange) throw VaultError.pqKeyExchangeRequired("context");
      resolvedPath = match.resolved;
      // A binary with its own injection context is only in the allowlist so that
      // context can spawn it under vault-authored arguments; running it here,
      // where no argument is inspected, would hand the credential to an
      // instruction vehicle. Checked against the path the command was found at,
      // before links are followed, its resolved, symlink-followed path, and the
      // found path of each allowlist entry that resolves to the same file.
      for (const path of [match.found, match.resolved, ...match.matchedEntries]) {
        const dedicated = dedicatedContextForBinary(path);
        if (dedicated !== null) {
          throw VaultError.dedicatedContextRequired(
            token(normalizeBinaryBasename(path), DEDICATED_BINARY_WORDS),
            token(dedicated, DEDICATED_CONTEXT_WORDS),
          );
        }
      }
      if (action.working_directory !== undefined) {
        this.assertDirectory(action.working_directory);
      }
      env = buildCleanEnv(action.env_var, valueStr, policy.env_allowlist);
    } catch (err) {
      if (err instanceof VaultError) {
        this.audit(action, secretId, { error: err.code }, false, attribution);
        throw err;
      }
      throw err;
    }

    const args = action.args ?? [];
    const timeoutMs = action.timeout_ms ?? DEFAULT_PROCESS_TIMEOUT_MS;
    const networkIsolation = policy.network_isolation === true;
    const fsIsolation = policy.fs_isolation === true;
    const strictTreeExit = policy.strict_tree_exit === true;

    let run: {
      result: ProcessResult;
      isolationMechanism?: string;
      fsIsolationMechanism?: string;
      redacted: boolean;
      descendantSweep?: { killed: number; failed: boolean };
      treeKill?: TreeKillMechanism;
      strictTreeExit?: true;
    };
    try {
      run = await this.runProcess(
        resolvedPath,
        args,
        env,
        action.working_directory,
        timeoutMs,
        valueStr,
        networkIsolation,
        fsIsolation,
        strictTreeExit,
        signal,
      );
    } catch (err) {
      // Fail-closed refusal from the spawn seam (NETWORK_ISOLATION_UNAVAILABLE,
      // FS_ISOLATION_UNAVAILABLE or STRICT_TREE_EXIT_UNAVAILABLE): no process
      // was spawned; audit the denial like an allowlist rejection.
      if (err instanceof VaultError) {
        this.audit(
          action,
          secretId,
          { error: err.code, network_isolation: networkIsolation, fs_isolation: fsIsolation },
          false,
          attribution,
        );
      }
      throw err;
    }
    const result = run.result;

    this.audit(
      action,
      secretId,
      {
        exit_code: result.exit_code,
        timed_out: result.timed_out ?? false,
        truncated: result.truncated ?? false,
        network_isolation: networkIsolation,
        ...(run.isolationMechanism ? { isolation_mechanism: run.isolationMechanism } : {}),
        fs_isolation: fsIsolation,
        ...(run.fsIsolationMechanism ? { fs_isolation_mechanism: run.fsIsolationMechanism } : {}),
        ...(run.redacted ? { sanitized: true } : {}),
        ...(run.descendantSweep ? { descendant_sweep: run.descendantSweep } : {}),
        ...(run.treeKill ? { tree_kill: run.treeKill } : {}),
        ...(run.strictTreeExit ? { strict_tree_exit: true } : {}),
      },
      result.error === undefined,
      attribution,
    );

    return result;
  }

  private async runProcess(
    command: string,
    args: string[],
    env: Record<string, string>,
    cwd: string | undefined,
    timeoutMs: number,
    secretStr: string,
    networkIsolation: boolean,
    fsIsolation: boolean,
    strictTreeExit: boolean,
    signal: AbortSignal | undefined,
  ): Promise<{
    result: ProcessResult;
    isolationMechanism?: string;
    fsIsolationMechanism?: string;
    redacted: boolean;
    descendantSweep?: { killed: number; failed: boolean };
    treeKill?: TreeKillMechanism;
    strictTreeExit?: true;
  }> {
    const r = await spawnCaptured(command, args, {
      env,
      cwd,
      timeoutMs,
      redact: [secretStr],
      networkIsolation,
      fsIsolation,
      strictTreeExit,
      signal,
    });
    return {
      result: {
        type: "process",
        exit_code: r.exit_code,
        stdout: r.stdout,
        stderr: r.stderr,
        timed_out: r.timed_out ? true : undefined,
        truncated: r.truncated ? true : undefined,
        signal: r.signal ?? undefined,
        error: r.spawn_failed
          ? ErrorCode.PROCESS_SPAWN_FAILED
          : r.timed_out
            ? ErrorCode.PROCESS_TIMEOUT
            : undefined,
      },
      isolationMechanism: r.isolation_mechanism,
      fsIsolationMechanism: r.fs_isolation_mechanism,
      redacted: r.redacted,
      ...(r.descendant_sweep ? { descendantSweep: r.descendant_sweep } : {}),
      ...(r.tree_kill ? { treeKill: r.tree_kill } : {}),
      ...(r.strict_tree_exit ? { strictTreeExit: true } : {}),
    };
  }

  private assertDirectory(dir: string): void {
    try {
      if (!statSync(dir).isDirectory()) {
        throw VaultError.invalidProcessConfig(vaultText`working_directory is not a directory`);
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.invalidProcessConfig(vaultText`working_directory does not exist`);
    }
  }

  private audit(
    action: ProcessAction,
    secretId: string | undefined,
    detail: Record<string, unknown>,
    success: boolean,
    attribution?: AuditAttribution,
  ): void {
    this.auditLogger?.log(
      withAttribution(
        {
          eventType: "secret.use",
          secretId,
          detail: {
            context: "process",
            command: action.command,
            args_count: action.args?.length ?? 0,
            ...detail,
          },
          success,
        },
        attribution,
      ),
    );
  }
}
