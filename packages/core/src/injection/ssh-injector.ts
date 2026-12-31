import type { ConnectionConfig, InjectionPolicy, SshAction, SshResult } from "@harpoc/shared";
import {
  DEFAULT_SSH_TIMEOUT_MS,
  ErrorCode,
  VaultError,
  echoField,
  vaultText,
} from "@harpoc/shared";
import type { AuditAttribution } from "../audit/attribution.js";
import { withAttribution } from "../audit/attribution.js";
import type { AuditLogger } from "../audit/audit-logger.js";
import { textOf } from "../crypto/plaintext.js";
import { controlledPathDirs, matchesHostAllowlist, resolveAndMatchCommand } from "./allowlist.js";
import { isPortNumber } from "./host-port.js";
import { spawnCaptured } from "./spawn-captured.js";
import { EphemeralSshAgent } from "./ssh-agent/index.js";
import { pinnedByHybridAlone } from "./ssh-agent/known-hosts.js";
import type { SshPqKex } from "./ssh-common.js";
import {
  assertNativeWin32SshClient,
  buildSshEnv,
  isHostKeyFailure,
  kexRefusalOf,
  sshHardeningArgs,
  sshTargetRefusal,
  startsWithDash,
  writeIdentityFile,
  writeKnownHosts,
} from "./ssh-common.js";
import { refuseClientWithoutKeyType, refuseClientWithoutPqKex } from "./ssh-common-version.js";

/**
 * Executes a remote command over SSH with the private key served through an
 * ephemeral in-process ssh-agent (process-mediated injection, thesis §4.5.7).
 *
 * Security controls realized here:
 *  - Host target allowlist — fail-safe deny (an empty allowlist blocks SSH).
 *  - Strict host-key verification against the pinned known_hosts (no TOFU).
 *  - Command allowlist: the ssh binary is pinned to a resolved absolute path.
 *  - Under `pq_key_exchange` the counted key exchanges alone, those the client itself lists.
 *  - A hybrid key only by a client that lists the type, and a host pinned by hybrid keys alone by none
 *    whose list lacks it.
 *  - The private key is confined to the ephemeral agent; only signatures leave it.
 *  - Output capture, sanitization and a timeout, as in the process context.
 */
export class SshInjector {
  constructor(private readonly auditLogger: AuditLogger | null) {}

  async executeWithSecret(
    action: SshAction,
    secretValue: Uint8Array,
    policy: InjectionPolicy,
    config: ConnectionConfig | undefined,
    secretId?: string,
    attribution?: AuditAttribution,
    signal?: AbortSignal,
  ): Promise<SshResult> {
    // Defense in depth beside the schema's first-character anchor: host and
    // user reach ssh's argv, so a leading dash must never parse as an option.
    if (startsWithDash(action.host) || startsWithDash(action.user)) {
      this.audit(action, secretId, { error: "INVALID_SSH_CONFIG" }, false, attribution);
      throw VaultError.invalidSshConfig(vaultText`host and user must not start with '-'`);
    }

    const targetRefusal = sshTargetRefusal(action);
    if (targetRefusal !== undefined) {
      this.audit(action, secretId, { error: "INVALID_SSH_CONFIG" }, false, attribution);
      throw VaultError.invalidSshConfig(targetRefusal);
    }

    // Host target allowlist — deny-by-default (an empty list refuses).
    if (!matchesHostAllowlist(action.host, policy.host_allowlist)) {
      this.audit(action, secretId, { error: "HOST_NOT_ALLOWED" }, false, attribution);
      throw VaultError.hostNotAllowed(echoField(action, "host"));
    }

    // Pinned host keys are required — no trust-on-first-use.
    const knownHosts = config?.ssh?.known_hosts;
    if (!knownHosts || knownHosts.length === 0) {
      this.audit(action, secretId, { error: "SSH_NOT_CONFIGURED" }, false, attribution);
      throw VaultError.sshNotConfigured();
    }

    const keyPem = textOf(secretValue);
    const pqKeyExchange = policy.pq_key_exchange;

    // Resolve + allowlist the ssh binary (fail-safe deny, absolute-path pinned).
    let sshPath: string;
    let pqKex: readonly SshPqKex[] | null;
    try {
      sshPath = resolveAndMatchCommand(
        "ssh",
        policy.command_allowlist,
        controlledPathDirs(),
        vaultText`ssh`,
      );
      assertNativeWin32SshClient(sshPath, [keyPem]);
      pqKex = pqKeyExchange ? await refuseClientWithoutPqKex(sshPath, policy.env_allowlist) : null;
    } catch (err) {
      if (err instanceof VaultError)
        this.audit(action, secretId, { error: err.code }, false, attribution);
      throw err;
    }

    const timeoutMs = action.timeout_ms ?? DEFAULT_SSH_TIMEOUT_MS;
    let kh: import("./ssh-common.js").KnownHostsFiles;
    try {
      kh = writeKnownHosts(knownHosts);
    } catch (err) {
      if (err instanceof VaultError)
        this.audit(action, secretId, { error: err.code }, false, attribution);
      throw err;
    }

    let agent: EphemeralSshAgent;
    try {
      agent = await EphemeralSshAgent.start(keyPem);
    } catch (err) {
      kh.dispose();
      if (err instanceof VaultError)
        this.audit(action, secretId, { error: err.code }, false, attribution);
      throw err;
    }

    let identity: import("./ssh-common.js").TempSshFile | null = null;
    try {
      try {
        await refuseClientWithoutKeyType(
          sshPath,
          policy.env_allowlist,
          agent.keyType,
          pinnedByHybridAlone(knownHosts, action.host, action.port),
        );
        identity = writeIdentityFile(agent.publicKeyOpenssh);
      } catch (err) {
        if (err instanceof VaultError)
          this.audit(action, secretId, { error: err.code }, false, attribution);
        throw err;
      }
      const args = [
        ...sshHardeningArgs(kh, identity.file, Math.max(1, Math.ceil(timeoutMs / 1000)), pqKex),
        ...(isPortNumber(action.port) ? ["-p", String(action.port)] : []),
        "-l",
        action.user,
        "--",
        action.host,
        action.command,
      ];
      const env = buildSshEnv(agent.authSock, policy.env_allowlist);
      const networkIsolation = policy.network_isolation === true;
      const fsIsolation = policy.fs_isolation === true;
      let r: import("./spawn-captured.js").SpawnCapturedResult;
      try {
        r = await spawnCaptured(sshPath, args, {
          env,
          timeoutMs,
          redact: [keyPem],
          networkIsolation,
          fsIsolation,
          strictTreeExit: policy.strict_tree_exit === true,
          signal,
        });
      } catch (err) {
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

      // A pinned-key mismatch (or unknown host) is a security rejection, not a result.
      if (isHostKeyFailure(r.stderr)) {
        // Carries the isolation posture like every other post-spawn row —
        // filtering the trail on it must not miss the denials.
        this.audit(
          action,
          secretId,
          {
            error: "SSH_HOST_KEY_MISMATCH",
            network_isolation: networkIsolation,
            fs_isolation: fsIsolation,
          },
          false,
          attribution,
        );
        throw VaultError.sshHostKeyMismatch(echoField(action, "host"));
      }

      const kexRefusal =
        pqKeyExchange && r.exit_code === 255 && !r.timed_out && !agent.asked
          ? kexRefusalOf(r.stderr)
          : undefined;
      if (kexRefusal !== undefined) {
        this.audit(
          action,
          secretId,
          {
            error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
            network_isolation: networkIsolation,
            fs_isolation: fsIsolation,
          },
          false,
          attribution,
        );
        throw VaultError.pqKeyExchangeRequired(kexRefusal);
      }

      const error = r.spawn_failed
        ? ErrorCode.SSH_CONNECT_FAILED
        : r.timed_out
          ? ErrorCode.PROCESS_TIMEOUT
          : r.exit_code === 255
            ? ErrorCode.SSH_CONNECT_FAILED
            : undefined;

      const result: SshResult = {
        type: "ssh",
        exit_code: r.exit_code,
        stdout: r.stdout,
        stderr: r.stderr,
        timed_out: r.timed_out ? true : undefined,
        truncated: r.truncated ? true : undefined,
        signal: r.signal ?? undefined,
        error,
      };
      this.audit(
        action,
        secretId,
        {
          exit_code: r.exit_code,
          timed_out: r.timed_out,
          network_isolation: networkIsolation,
          ...(r.isolation_mechanism ? { isolation_mechanism: r.isolation_mechanism } : {}),
          fs_isolation: fsIsolation,
          ...(r.fs_isolation_mechanism ? { fs_isolation_mechanism: r.fs_isolation_mechanism } : {}),
          ...(r.redacted ? { sanitized: true } : {}),
          ...(r.descendant_sweep ? { descendant_sweep: r.descendant_sweep } : {}),
          ...(r.tree_kill ? { tree_kill: r.tree_kill } : {}),
          ...(r.strict_tree_exit ? { strict_tree_exit: true } : {}),
        },
        error === undefined,
        attribution,
      );
      return result;
    } finally {
      agent.dispose();
      kh.dispose();
      identity?.dispose();
    }
  }

  private audit(
    action: SshAction,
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
            context: "ssh",
            ...(typeof action.host === "string" ? { host: action.host } : {}),
            ...(isPortNumber(action.port) ? { port: action.port } : {}),
            ...(typeof action.user === "string" ? { user: action.user } : {}),
            ...detail,
          },
          success,
        },
        attribution,
      ),
    );
  }
}
