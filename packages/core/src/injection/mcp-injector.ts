import { createHash } from "node:crypto";
import type { Client, FetchLike } from "@modelcontextprotocol/client";
import type {
  InjectionPolicy,
  McpAction,
  McpResult,
  McpServerConfig,
  TextPart,
  VaultText,
} from "@harpoc/shared";
import {
  DEFAULT_MCP_TIMEOUT_MS,
  ErrorCode,
  MAX_MCP_RESULT_BYTES,
  MCP_INIT_TIMEOUT_MS,
  McpProtocolRevision,
  McpTransport,
  HARPOC_VERSION,
  VaultError,
  echoField,
  num,
  token,
  vaultText,
} from "@harpoc/shared";
import { Agent, fetch as undiciFetch } from "undici";
import type { RequestInit as UndiciRequestInit } from "undici";
import type { AuditAttribution } from "../audit/attribution.js";
import { withAttribution } from "../audit/attribution.js";
import type { AuditLogger } from "../audit/audit-logger.js";
import { isRecordedRefusal } from "../audit/unwritten-row.js";
import { textOf } from "../crypto/plaintext.js";
import { controlledPathDirs, matchesUrlAllowlist, resolveAndMatchCommand } from "./allowlist.js";
import type { CappedOutput } from "./capped-output.js";
import { buildCleanEnv } from "./clean-env.js";
import { SIGNAL_WORDS, errnoToken } from "./error-words.js";
import type { FsIsolationMechanism } from "./fs-isolation.js";
import { createPinnedLookup } from "./http-injector.js";
import type { IsolationDimensions } from "./isolation.js";
import { requireIsolation } from "./isolation.js";
import type { McpConnectionEntry, McpConnectionRegistry } from "./mcp-registry.js";
import { OlderStateSignal, sanitizeWrapperFailureLine } from "./mcp-registry.js";
import { StdioChildTransport } from "./mcp-stdio-transport.js";
import type { NetworkIsolationMechanism } from "./network-isolation.js";
import {
  mapStringLeavesTracked,
  outside,
  redactSecretEncodings,
  redactionReach,
} from "./output-sanitizer.js";
import { TlsWitness, vaultConnector } from "./pq-tls.js";
import type { ValidationSubject } from "./url-validator.js";
import { validateUrl } from "./url-validator.js";
import type { TreeKillMechanism } from "./win32-job-wrapper.js";
import { wrapInJob } from "./win32-job-wrapper.js";

/** Hard ceiling on a per-invocation timeout override (parity with http/process). */
const MAX_TIMEOUT_MS = 300_000;

/**
 * How many connections of another state one use ends on its way to its own. Unbounded, a use that
 * read an older credential would end each newer connection as it comes, with the uses on it.
 */
const MAX_STALE_CONNECTIONS = 2;

/**
 * The SDK wraps what a request of its probe threw, undici what its connector answered; one more
 * stands for a wrapper around them.
 */
const MAX_CAUSES = 3;

/**
 * The target check's refusals that end the secret's connection. They rest on the stored target, its
 * allowlist and what the command resolves to on the host, never on what the caller sent. A failed
 * name lookup is left out: it says nothing of the connection.
 */
const OFF_ALLOWLIST: ReadonlySet<ErrorCode> = new Set([
  ErrorCode.COMMAND_NOT_ALLOWED,
  ErrorCode.URL_NOT_ALLOWED,
]);

type McpSdkClientModule = typeof import("@modelcontextprotocol/client");

/** The slice of the MCP SDK the injector uses at runtime. */
interface McpSdk {
  Client: McpSdkClientModule["Client"];
  StreamableHTTPClientTransport: McpSdkClientModule["StreamableHTTPClientTransport"];
  SdkError: McpSdkClientModule["SdkError"];
  SdkErrorCode: McpSdkClientModule["SdkErrorCode"];
  ProtocolError: McpSdkClientModule["ProtocolError"];
}

/**
 * What the stdio transport spawns (thesis §4.5.3 layer 4): the
 * allowlist-resolved command bare, or the platform isolation wrapper carrying
 * it as the payload, with the win32 job wrapper around whatever that produced.
 * `isolation` is the posture the child is spawned with,
 * recorded on the registry entry so a dimension demanded later — from this
 * process or another — is noticed on the next call; `treeKill` is the tier
 * that ends the child's tree, absent where neither applies (off win32). On an
 * `mcp.spawn` row `taskkill` means "unwrapped: the transport's direct kill of
 * the child, as before" — the transport's close is `stdin.end` → `SIGTERM` →
 * `SIGKILL` on the child alone, and it runs no taskkill and no sweep.
 * `strictTreeExit` is set when the policy's strict tree exit applied to the
 * launch — the mode the wrapper ran in on win32, the detached
 * group on POSIX.
 */
interface StdioLaunch {
  command: string;
  args: string[];
  isolation: IsolationDimensions;
  networkMechanism?: NetworkIsolationMechanism;
  fsMechanism?: FsIsolationMechanism;
  treeKill?: TreeKillMechanism;
  strictTreeExit?: true;
}

/**
 * A failed connect with the witness of its connection: every call that joined the connect gets this
 * failure, and only the one that began it made the witness.
 */
class FailedConnect extends Error {
  constructor(
    readonly failure: unknown,
    readonly tls: TlsWitness | undefined,
  ) {
    super("the MCP connect failed");
  }
}

/**
 * The MCP SDK is imported lazily (dependency confinement, §5.2): a process
 * embedding core that never executes an MCP action — the REST API among
 * them — must not load SDK code. Same seam as the db-adapters driver
 * imports; the ESM module registry caches, so only the first MCP action
 * pays the load cost.
 */
async function loadMcpSdk(): Promise<McpSdk> {
  const client = await import("@modelcontextprotocol/client");
  return {
    Client: client.Client,
    StreamableHTTPClientTransport: client.StreamableHTTPClientTransport,
    SdkError: client.SdkError,
    SdkErrorCode: client.SdkErrorCode,
    ProtocolError: client.ProtocolError,
  };
}

/**
 * MCP proxy injector (thesis §4.5.4). The vault interposes between the agent
 * and a downstream MCP server, authenticating at the transport layer:
 *
 *  - stdio (process-mediated): the downstream server is spawned with the
 *    credential in a clean environment; the launch command is validated
 *    against the secret's command allowlist (fail-safe deny, pinned resolved
 *    absolute path) on EVERY call. Under `network_isolation` / `fs_isolation`
 *    the spawn goes through the same isolation wrappers as the process
 *    contexts (`requireIsolation`), the mechanisms recorded on `mcp.spawn`; a
 *    host that cannot deliver a demanded dimension refuses before any spawn,
 *    any live child terminated first.
 *  - Streamable HTTP (request-mediated): the credential is injected as an
 *    `Authorization: Bearer` header; the endpoint is validated against the
 *    secret's URL allowlist and SSRF checks on every outbound request, the
 *    connection is pinned to the validated addresses (DNS rebinding), and
 *    redirects are refused.
 *
 * Lifecycle: spawn on first use, reuse across calls, terminate on session end
 * (McpConnectionRegistry). Crashes fail visibly with a structured error and
 * respawn only on the next invocation. Tool results are sanitized (raw value
 * + encodings across every string leaf) before returning to the agent.
 */
export class McpInjector {
  constructor(
    private readonly auditLogger: AuditLogger | null,
    private readonly registry: McpConnectionRegistry,
  ) {}

  /**
   * `current` is the engine's question to its store, asked where the use takes its seat
   * (`McpConnectionRegistry.acquire`): with it a use that is the older side throws the registry's
   * `OlderStateSignal`, without a row, and the engine judges it again. Without it a use counts as
   * current.
   */
  async executeWithSecret(
    action: McpAction,
    secretValue: Uint8Array,
    policy: InjectionPolicy,
    config: McpServerConfig,
    secretId: string,
    attribution?: AuditAttribution,
    signal?: AbortSignal,
    current?: () => boolean,
  ): Promise<McpResult> {
    const valueStr = textOf(secretValue);
    const server = outside(config.server_name, [valueStr]);

    if (action.server !== config.server_name) {
      const err = VaultError.mcpServerMismatch(echoField(action, "server"), server);
      this.audit(action, secretId, config, { error: err.code }, false, attribution);
      throw err;
    }

    // Target validation on every call — complete mediation, independent of
    // whether a live connection is reused.
    let resolvedCommand: string | undefined;
    try {
      if (config.transport === McpTransport.STDIO) {
        resolvedCommand = resolveAndMatchCommand(
          config.command as string,
          policy.command_allowlist,
          controlledPathDirs(),
          outside(config.command as string, [valueStr]),
        );
        // The engine refuses such a use before the decrypt; a caller of the injector alone meets it here.
        if (policy.pq_key_exchange) throw VaultError.pqKeyExchangeRequired("context");
      } else {
        const url = config.url as string;
        if (!matchesUrlAllowlist(url, policy.url_allowlist)) {
          throw VaultError.urlNotAllowed(outside(url, [valueStr]));
        }
        await validateUrl(url, undefined, endpointSubject(url, valueStr));
      }
    } catch (err) {
      if (err instanceof VaultError) {
        const ends = OFF_ALLOWLIST.has(err.code);
        try {
          this.audit(action, secretId, config, { error: err.code }, false, attribution);
        } catch (unwritten) {
          // Not `endRefused`: the engine's net writes the use's row only for an error left as it came.
          if (ends) await this.registry.terminate(secretId, "use_denied", attribution);
          throw unwritten;
        }
        if (ends) await this.endRefused(secretId, attribution);
      }
      throw err;
    }

    let launch: StdioLaunch | undefined;
    if (config.transport === McpTransport.STDIO) {
      launch = await this.resolveStdioLaunch(
        action,
        secretId,
        config,
        policy,
        resolvedCommand as string,
        attribution,
      );
    }

    const sdk = await loadMcpSdk();
    const credentialFingerprint = sha256Hex(secretValue);
    const configFingerprint = sha256Hex(Buffer.from(JSON.stringify(config), "utf8"));

    // Staleness: a live server holding a rotated/refreshed credential, an
    // outdated config, or spawned without a dimension the policy now demands
    // is deliberately terminated; the fresh connect below re-injects the
    // newly resolved credential, wrapped as demanded. The posture branch is
    // the backstop for a policy tightened from a separate process, whose
    // engine cannot reach this registry (the same-process flip already
    // terminated at setInjectionPolicy); loosening leaves the child alone.
    // Asked of what was acquired, never of the live entries: those do not show
    // a connect still pending, which a call can join though it was begun under
    // an older state.
    const staleness = (acquired: McpConnectionEntry): string | undefined => {
      if (acquired.credentialFingerprint !== credentialFingerprint) return "credential_rotated";
      if (acquired.configFingerprint !== configFingerprint) return "config_changed";
      if (launch?.isolation.network === true && !acquired.isolation.network) {
        return "network_isolation_enabled";
      }
      if (launch?.isolation.fs === true && !acquired.isolation.fs) return "fs_isolation_enabled";
      if (launch?.strictTreeExit === true && !acquired.strictTreeExit) {
        return "strict_tree_exit_enabled";
      }
      return config.transport === McpTransport.HTTP
        ? staleKeyExchange(acquired, policy)
        : undefined;
    };

    const connect = async (): Promise<McpConnectionEntry> => {
      try {
        return await this.registry.acquire(
          secretId,
          () =>
            this.establish(
              sdk,
              secretId,
              config,
              launch,
              valueStr,
              policy,
              {
                credentialFingerprint,
                configFingerprint,
              },
              attribution,
              signal,
            ),
          current,
        );
      } catch (caught) {
        if (caught instanceof OlderStateSignal) throw caught;
        const { failure: err, tls } =
          caught instanceof FailedConnect ? caught : { failure: caught, tls: undefined };
        // A refusal of the vault's own (SSRF, redirect policy, key exchange)
        // keeps its code — flattening it to a generic connect failure would
        // hide the security decision from the caller and audit. Under a pinned
        // revision it comes as a cause of the SDK's failed probe alone.
        const refusal = refusalIn(err) ?? tls?.refusal();
        if (refusal !== undefined) {
          this.audit(action, secretId, config, { error: refusal.code }, false, attribution, tls);
          throw refusal;
        }
        const vaultErr = VaultError.mcpConnectFailed(server, connectFailure(err, valueStr));
        this.audit(action, secretId, config, { error: vaultErr.code }, false, attribution, tls);
        throw vaultErr;
      }
    };

    let entry = await connect();
    let stale = staleness(entry);
    for (let met = 0; stale !== undefined; met += 1) {
      if (met === MAX_STALE_CONNECTIONS) {
        const err = VaultError.mcpConnectFailed(server, vaultText`connection closed`);
        this.audit(action, secretId, config, { error: err.code }, false, attribution);
        throw err;
      }
      await this.registry.endEntry(entry, stale, attribution);
      entry = await connect();
      stale = staleness(entry);
    }

    const timeout = Math.min(action.timeout_ms ?? DEFAULT_MCP_TIMEOUT_MS, MAX_TIMEOUT_MS);
    let rawResult: { content?: unknown; structuredContent?: unknown; isError?: unknown };
    try {
      rawResult = (await entry.client.callTool(
        { name: action.tool, arguments: action.arguments ?? {} },
        { timeout },
      )) as { content?: unknown; structuredContent?: unknown; isError?: unknown };
    } catch (err) {
      const vaultErr = this.mapCallError(sdk, err, entry, server, valueStr);
      this.audit(action, secretId, config, { error: vaultErr.code }, false, attribution, entry.tls);
      throw vaultErr;
    }

    const { result, sanitized } = this.sanitizeResult(rawResult, valueStr);
    this.audit(
      action,
      secretId,
      config,
      {
        is_error: result.is_error ?? false,
        truncated: result.truncated ?? false,
        ...(sanitized ? { sanitized: true } : {}),
      },
      true,
      attribution,
      entry.tls,
    );
    return result;
  }

  /** The connection's end behind a refusal's row: a row of its own that cannot be written adds the use no second one. */
  private async endRefused(
    secretId: string,
    attribution: AuditAttribution | undefined,
  ): Promise<void> {
    try {
      await this.registry.terminate(secretId, "use_denied", attribution);
    } catch (err) {
      if (isRecordedRefusal(err)) throw err;
      throw VaultError.internalError(vaultText`the use failed unexpectedly`);
    }
  }

  /** Factory for a fresh downstream connection — the only injection moment. */
  private async establish(
    sdk: McpSdk,
    secretId: string,
    config: McpServerConfig,
    launch: StdioLaunch | undefined,
    valueStr: string,
    policy: InjectionPolicy,
    fingerprints: { credentialFingerprint: string; configFingerprint: string },
    attribution?: AuditAttribution,
    signal?: AbortSignal,
  ): Promise<McpConnectionEntry> {
    const client = new sdk.Client(
      { name: "harpoc-vault", version: HARPOC_VERSION },
      {
        versionNegotiation: {
          mode:
            config.protocol === McpProtocolRevision.MODERN
              ? { pin: McpProtocolRevision.MODERN }
              : "legacy",
        },
      },
    );

    const tls = config.transport === McpTransport.HTTP ? new TlsWitness() : undefined;
    let stdioTransport: StdioChildTransport | undefined;
    let dispose: (() => void) | undefined;
    try {
      return await this.establishInner(
        sdk,
        client,
        secretId,
        config,
        launch,
        valueStr,
        policy,
        fingerprints,
        attribution,
        tls,
        (t) => (stdioTransport = t),
        (d) => (dispose = d),
        signal,
      );
    } catch (err) {
      // The child already holds the plaintext credential in its environment, so
      // ANY failure after the spawn — a failed handshake, a refused audit write
      // (audit is fail-closed), a thrown mapper — must take it down here. It is
      // not in the registry yet, so no seal, terminate or crash path can ever
      // reach it afterwards.
      stdioTransport?.killSync();
      void client.close().catch(() => undefined);
      dispose?.();
      // The wrapper's own failure is a spawn that never ran:
      // the ENOENT twin, not a crash — the transport recorded it before
      // onclose fired, so it is readable here.
      throw new FailedConnect(
        stdioTransport?.exitInfo?.wrapper_failure === true
          ? VaultError.mcpConnectFailed(
              outside(config.server_name, [valueStr]),
              wrapperFailureDetail(stdioTransport.stderrTail, valueStr),
            )
          : err,
        tls,
      );
    }
  }

  private async establishInner(
    sdk: McpSdk,
    client: Client,
    secretId: string,
    config: McpServerConfig,
    launch: StdioLaunch | undefined,
    valueStr: string,
    policy: InjectionPolicy,
    fingerprints: { credentialFingerprint: string; configFingerprint: string },
    attribution: AuditAttribution | undefined,
    tls: TlsWitness | undefined,
    setStdioTransport: (t: StdioChildTransport) => void,
    setDispose: (d: () => void) => void,
    signal: AbortSignal | undefined,
  ): Promise<McpConnectionEntry> {
    let stdioTransport: StdioChildTransport | undefined;
    let dispose: (() => void) | undefined;
    if (config.transport === McpTransport.STDIO) {
      if (signal?.aborted) throw VaultError.vaultLocked();
      const stdioLaunch = launch as StdioLaunch;
      stdioTransport = new StdioChildTransport({
        resolvedCommand: stdioLaunch.command,
        args: stdioLaunch.args,
        env: buildCleanEnv(config.env_var as string, valueStr, policy.env_allowlist),
        cwd: config.working_directory,
        ...(stdioLaunch.treeKill ? { treeKill: stdioLaunch.treeKill } : {}),
        strictTreeExit: stdioLaunch.strictTreeExit === true,
        stderrSlack: redactionReach([valueStr]),
      });
      setStdioTransport(stdioTransport);
      const end = (): void => stdioTransport?.killSync();
      signal?.addEventListener("abort", end);
      try {
        await client.connect(stdioTransport, { timeout: MCP_INIT_TIMEOUT_MS });
      } catch (err) {
        if (!signal?.aborted) throw err;
      } finally {
        signal?.removeEventListener("abort", end);
      }
      if (signal?.aborted) throw VaultError.vaultLocked();
    } else {
      // DNS-rebinding TOCTOU protection (parity with the HTTP injector): every
      // outbound request connects through a dispatcher whose connection-time
      // lookup serves only the addresses the per-request validateUrl approved.
      const pins = new Map<string, readonly string[]>();
      const dispatcher = new Agent({
        connect: vaultConnector(
          { lookup: createPinnedLookup(pins) },
          { pqKeyExchange: policy.pq_key_exchange, witness: tls },
        ),
      });
      dispose = (): void => void dispatcher.close().catch(() => undefined);
      setDispose(dispose);
      const transport = new sdk.StreamableHTTPClientTransport(new URL(config.url as string), {
        fetch: this.validatingAuthFetch(valueStr, pins, dispatcher, signal),
        reconnectionOptions: {
          // A lost connection must fail visibly (no-auto-respawn semantics),
          // not be silently re-established mid-call.
          maxRetries: 0,
          maxReconnectionDelay: 30_000,
          initialReconnectionDelay: 1_000,
          reconnectionDelayGrowFactor: 1.5,
        },
      });
      const end = (): void => void client.close().catch(() => undefined);
      signal?.addEventListener("abort", end);
      try {
        await client.connect(transport, { timeout: MCP_INIT_TIMEOUT_MS });
      } catch (err) {
        if (!signal?.aborted) throw err;
      } finally {
        signal?.removeEventListener("abort", end);
      }
      if (signal?.aborted) throw VaultError.vaultLocked();
    }

    // The spawn is the credential-injection moment — attributed to the
    // invocation that triggered it. Crash/terminate rows stay
    // unattributed: no requesting principal exists for those paths.
    this.auditLogger?.log(
      withAttribution(
        {
          eventType: "mcp.spawn",
          secretId,
          detail: {
            server: config.server_name,
            transport: config.transport,
            ...(config.transport === McpTransport.STDIO
              ? {
                  // The configured command stays the audited one; the pid is
                  // the process the vault holds — under bwrap the monitor's,
                  // under the job wrapper the wrapper's — which is the kill
                  // target.
                  command: config.command,
                  pid: stdioTransport?.pid ?? null,
                  ...(launch?.networkMechanism
                    ? { isolation_mechanism: launch.networkMechanism }
                    : {}),
                  ...(launch?.fsMechanism ? { fs_isolation_mechanism: launch.fsMechanism } : {}),
                  ...(launch?.treeKill ? { tree_kill: launch.treeKill } : {}),
                  ...(launch?.strictTreeExit ? { strict_tree_exit: true } : {}),
                }
              : { url: config.url }),
          },
          success: true,
        },
        attribution,
      ),
    );

    return {
      secretId,
      serverName: config.server_name,
      transportKind: config.transport,
      client,
      stdioTransport,
      dispose,
      state: "connecting",
      // The crash path records a downstream stderr tail; only the injector
      // knows the value that went into this child's environment.
      redact: valueStr,
      crashed: false,
      ...fingerprints,
      isolation: launch?.isolation ?? { network: false, fs: false },
      strictTreeExit: launch?.strictTreeExit === true,
      pqKeyExchange: config.transport === McpTransport.HTTP && policy.pq_key_exchange,
      tls,
      spawnedAt: Date.now(),
      lastUsedAt: Date.now(),
    };
  }

  /**
   * The stdio launch argv — bare, or wrapped in the platform isolation
   * wrappers when the policy demands a dimension (thesis §4.5.3 layer 4).
   * Resolved on every call right after the allowlist match, like the
   * match itself (complete mediation; a successful probe is cached by the
   * resolvers), and applied at the spawn. Fail closed: a host that cannot
   * deliver a demanded dimension refuses before any acquire — and a live
   * child predating the demand still holds the credential un-isolated, so it
   * is terminated first, which makes a policy tightened from a separate
   * process take effect at this invocation at the latest. The network reason
   * keeps precedence on the terminate; the audit row carries every demanded
   * flag; the error code is the composer's (the filesystem dimension is
   * resolved first off darwin). The win32 job wrapper then goes around
   * whatever that produced — the outermost layer on every
   * launch path, the un-isolated one included, so `close()` takes the whole
   * tree; where the tier is unavailable the launch records the `taskkill`
   * tier on win32 and nothing off it.
   */
  private async resolveStdioLaunch(
    action: McpAction,
    secretId: string,
    config: McpServerConfig,
    policy: InjectionPolicy,
    resolvedCommand: string,
    attribution: AuditAttribution | undefined,
  ): Promise<StdioLaunch> {
    const isolation: IsolationDimensions = {
      network: policy.network_isolation === true,
      fs: policy.fs_isolation === true,
    };
    const args = config.args ?? [];
    let launch: StdioLaunch = { command: resolvedCommand, args, isolation };
    if (isolation.network || isolation.fs) {
      try {
        const wrapped = await requireIsolation(resolvedCommand, args, isolation);
        launch = {
          command: wrapped.command,
          args: wrapped.args,
          isolation,
          ...(wrapped.networkMechanism ? { networkMechanism: wrapped.networkMechanism } : {}),
          ...(wrapped.fsMechanism ? { fsMechanism: wrapped.fsMechanism } : {}),
        };
      } catch (err) {
        await this.registry.terminate(
          secretId,
          isolation.network ? "network_isolation_enabled" : "fs_isolation_enabled",
          attribution,
        );
        if (err instanceof VaultError) {
          this.audit(
            action,
            secretId,
            config,
            {
              error: err.code,
              ...(isolation.network ? { network_isolation: true } : {}),
              ...(isolation.fs ? { fs_isolation: true } : {}),
            },
            false,
            attribution,
          );
        }
        throw err;
      }
    }
    // The job wrapper is the outermost layer: killing it
    // takes the isolation monitor and the payload alike, in the mode the
    // policy asks for. Off win32 it is a miss.
    const strict = policy.strict_tree_exit === true;
    const job = await wrapInJob(launch.command, launch.args, strict ? "strict" : "keep");
    if (job.mechanism === "job") {
      return {
        ...launch,
        command: job.command,
        args: job.args,
        treeKill: "job",
        ...(strict ? { strictTreeExit: true as const } : {}),
      };
    }
    if (process.platform === "win32") {
      if (strict) {
        // No job, no strict launch: refused before the spawn, audited
        // like the isolation refusals above; a live keep-mode child is taken
        // down first so the demand is not left half-met.
        await this.registry.terminate(secretId, "strict_tree_exit_enabled", attribution);
        const err = VaultError.strictTreeExitUnavailable(job.reason);
        this.audit(
          action,
          secretId,
          config,
          { error: err.code, strict_tree_exit: true },
          false,
          attribution,
        );
        throw err;
      }
      return { ...launch, treeKill: "taskkill" };
    }
    return strict ? { ...launch, strictTreeExit: true as const } : launch;
  }

  /**
   * Every outbound request (POST send, GET stream, DELETE terminate) is
   * re-validated against SSRF rules, pinned at the socket layer to the
   * addresses that validation resolved (the driver-level lookup serves only
   * pinned addresses, closing the DNS-rebinding TOCTOU window), and carries
   * the bearer credential — injected here, never visible upstream. Redirects
   * are refused outright (fail closed): the downstream endpoint is
   * admin-configured and exact, and a followed hop would silently escape both
   * the URL allowlist and SSRF validation.
   */
  private validatingAuthFetch(
    valueStr: string,
    pins: Map<string, readonly string[]>,
    dispatcher: Agent,
    signal: AbortSignal | undefined,
  ): FetchLike {
    return async (url, init) => {
      const validated = await validateUrl(
        String(url),
        undefined,
        endpointSubject(String(url), valueStr),
      );
      if (signal?.aborted) throw VaultError.vaultLocked();
      if (validated.resolvedAddresses) {
        pins.set(validated.url.hostname.toLowerCase(), validated.resolvedAddresses);
      }
      const headers = new Headers(init?.headers);
      headers.set("Authorization", `Bearer ${valueStr}`);
      const response = await undiciFetch(String(url), {
        ...(init as UndiciRequestInit | undefined),
        headers: [...headers.entries()],
        redirect: "manual",
        dispatcher,
      });
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel().catch(() => undefined);
        throw new VaultError(
          ErrorCode.REDIRECT_POLICY_VIOLATION,
          vaultText`Downstream MCP server redirected (${num(response.status)}); redirects are refused — configure the final endpoint URL`,
        );
      }
      return response as unknown as Response;
    };
  }

  /** Map SDK call failures to structured vault errors — never secret material. */
  private mapCallError(
    sdk: McpSdk,
    err: unknown,
    entry: McpConnectionEntry,
    server: TextPart,
    valueStr: string,
  ): VaultError {
    const refusal = refusedExchange(err, entry.tls);
    if (refusal !== undefined) return refusal;
    if (err instanceof sdk.SdkError) {
      if (err.code === sdk.SdkErrorCode.ConnectionClosed) {
        if (entry.crashed) {
          const transport = entry.stdioTransport;
          const exit = transport?.exitInfo ?? null;
          if (transport !== undefined && exit?.wrapper_failure === true)
            return VaultError.mcpConnectFailed(
              server,
              wrapperFailureDetail(transport.stderrTail, valueStr),
            );
          const signal = exit?.signal ?? null;
          return VaultError.mcpServerCrashed(
            server,
            exit?.code ?? null,
            signal === null ? null : token(signal, SIGNAL_WORDS),
          );
        }
        return VaultError.mcpConnectFailed(server, vaultText`connection closed`);
      }
      if (err.code === sdk.SdkErrorCode.RequestTimeout) {
        // A slow tool is not a crash: the server stays alive and the agent may retry.
        return VaultError.mcpTimeout(server);
      }
      return VaultError.mcpProtocolError(server, toldBy(err, valueStr));
    }
    if (err instanceof sdk.ProtocolError) {
      return VaultError.mcpProtocolError(server, toldBy(err, valueStr));
    }
    if (err instanceof VaultError) return err;
    const detail = err instanceof Error ? toldBy(err, valueStr) : undefined;
    return VaultError.mcpProtocolError(server, detail);
  }

  /**
   * Redact the credential (raw + encodings) from every string leaf of the tool
   * result, then enforce the serialized size cap: structured_content is dropped
   * first, then trailing content blocks, with `truncated` flagged.
   */
  private sanitizeResult(
    raw: { content?: unknown; structuredContent?: unknown; isError?: unknown },
    valueStr: string,
  ): { result: McpResult; sanitized: boolean } {
    const redact = (s: string): string => redactSecretEncodings(s, valueStr);

    const content = mapStringLeavesTracked(
      Array.isArray(raw.content) ? raw.content : [],
      redact,
      0,
    );
    const structured =
      raw.structuredContent !== undefined && raw.structuredContent !== null
        ? mapStringLeavesTracked(raw.structuredContent, redact, 0)
        : undefined;
    const sanitized = content.changed || structured?.changed === true;

    const result: McpResult = {
      type: "mcp",
      content: content.value as unknown[],
      ...(structured !== undefined
        ? { structured_content: structured.value as Record<string, unknown> }
        : {}),
      ...(raw.isError === true ? { is_error: true } : {}),
    };

    if (byteLength(result) > MAX_MCP_RESULT_BYTES) {
      result.truncated = true;
      delete result.structured_content;
      while (result.content.length > 0 && byteLength(result) > MAX_MCP_RESULT_BYTES) {
        result.content.pop();
      }
    }

    return { result, sanitized };
  }

  private audit(
    action: McpAction,
    secretId: string,
    config: McpServerConfig,
    detail: Record<string, unknown>,
    success: boolean,
    attribution?: AuditAttribution,
    tls?: TlsWitness,
  ): void {
    this.auditLogger?.log(
      withAttribution(
        {
          eventType: "secret.use",
          secretId,
          detail: {
            context: "mcp",
            server: action.server,
            tool: action.tool,
            transport: config.transport,
            ...detail,
            ...tls?.facts(),
          },
          success,
        },
        attribution,
      ),
    );
  }
}

/** The validator's subject for the stored endpoint: the host its refusals quote, as outside text. */
function endpointSubject(url: string, valueStr: string): ValidationSubject {
  const quoted = URL.canParse(url) ? new URL(url).hostname : url;
  return { parts: outside(quoted, [valueStr]) };
}

/**
 * A refused entry whose requirement the policy has dropped would refuse every call, and each call
 * would keep it from the idle sweep.
 */
function staleKeyExchange(entry: McpConnectionEntry, policy: InjectionPolicy): string | undefined {
  if (policy.pq_key_exchange) return entry.pqKeyExchange ? undefined : "pq_key_exchange_enabled";
  return entry.pqKeyExchange && entry.tls?.refusal() !== undefined
    ? "pq_key_exchange_disabled"
    : undefined;
}

function withCauses(err: unknown): Error[] {
  const errors: Error[] = [];
  let next = err;
  while (next instanceof Error && errors.length <= MAX_CAUSES) {
    errors.push(next);
    next = next.cause;
  }
  return errors;
}

function refusalIn(err: unknown): VaultError | undefined {
  return withCauses(err).find(isRecordedRefusal);
}

/**
 * A kept connection's witness never forgets a refusal, an earlier call's or one's that runs beside
 * this, so it counts where undici named the connector's refusal as this call's own `cause`.
 */
function refusedExchange(err: unknown, tls: TlsWitness | undefined): VaultError | undefined {
  const refusal = tls?.refusal();
  const cause = err instanceof Error ? err.cause : undefined;
  return cause instanceof VaultError && cause.code === refusal?.code ? cause : undefined;
}

/** node's spawn error names the file it could not start: it is read by its code alone. */
function connectFailure(err: unknown, valueStr: string): VaultText | TextPart | undefined {
  if (!(err instanceof Error)) return undefined;
  const { code, syscall } = err as NodeJS.ErrnoException;
  if (typeof code === "string" && typeof syscall === "string" && syscall.startsWith("spawn")) {
    return vaultText`spawn failed (${errnoToken(code)})`;
  }
  return toldBy(err, valueStr);
}

/**
 * A JSON parser quotes a cut piece of the answer it could not read. Of a value that stands across
 * the cut the redaction finds nothing, so no such message is embedded.
 */
function toldBy(err: Error, valueStr: string): VaultText | TextPart {
  if (withCauses(err).some((cause) => cause.name === "SyntaxError")) {
    return vaultText`the downstream server's answer was not valid JSON`;
  }
  return outside(err.message, [valueStr]);
}

function wrapperFailureDetail(ring: CappedOutput, valueStr: string): VaultText {
  return vaultText`spawn failed: ${outside(sanitizeWrapperFailureLine(ring, valueStr), [valueStr])}`;
}

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function byteLength(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value), "utf8");
}
