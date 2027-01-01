import type { VaultEngine } from "@harpoc/core";
import type {
  CallerContext,
  OAuthFlowResult,
  OAuthGrantType,
  OAuthProviderConfig,
} from "@harpoc/shared";
import {
  ErrorCode,
  VaultError,
  LOOPBACK_URL_HOSTS,
  OAUTH_FLOW_RECHECK_MS,
  errnoOf,
} from "@harpoc/shared";
import { AuthorizationCodeFlow, buildAuthorizationUrl } from "./flows/authorization-code.js";
import { ClientCredentialsFlow } from "./flows/client-credentials.js";
import { DeviceCodeFlow } from "./flows/device-code.js";
import type { DeviceCodeStartResult } from "./flows/device-code.js";
import { CallbackServer } from "./callback-server.js";
import type { CallbackResult } from "./callback-server.js";
import { generateCodeChallenge } from "./pkce.js";
import { resolveProvider } from "./providers.js";

export interface OAuthManagerOptions {
  openBrowser?: (url: string) => Promise<void>;
  callbackPort?: number;
  callbackTimeoutMs?: number;
  /**
   * How long a device-code flow waits for its user, from the device start's
   * answer on; past it the flow ends `OAUTH_CALLBACK_TIMEOUT`, a poll that is
   * out not waited for. Unset by default, as is a value that is not finite,
   * below 1 or above 2147483647: the flow then polls for as long as the
   * provider's `expires_in` lets it.
   */
  deviceTimeoutMs?: number;
  /**
   * Called when a background flow fails: an authorization-code flow's wait
   * for the callback and its exchange, or a device-code poll, one that the
   * vault refused to let go on among them. A flow that the host cancelled or
   * that a restart through this manager superseded is not reported. Default:
   * no-op — the package stays console-free; the host decides how to report.
   */
  onBackgroundFlowError?: (secretId: string, err: unknown) => void;
  /**
   * Ceiling on concurrently pending authorization-code flows, each of which
   * holds a loopback callback listener until the redirect arrives or the
   * callback times out. Default {@link DEFAULT_MAX_PENDING_AUTHORIZATIONS}.
   * Device-code flows hold no socket and are not counted.
   */
  maxPendingAuthorizations?: number;
  /**
   * The interval at which every running flow's secret is asked whether it
   * still holds the flow's start. Default {@link OAUTH_FLOW_RECHECK_MS},
   * which a value that is not finite, below 1 or above 2147483647 falls back
   * to.
   */
  flowRecheckMs?: number;
}

/** Default ceiling on socket-holding authorization-code flows. */
export const DEFAULT_MAX_PENDING_AUTHORIZATIONS = 32;

/** Node's timer takes a delay that is not finite, below 1 or above this as one of 1 ms. */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

function isTimerDelay(ms: number | undefined): ms is number {
  return ms !== undefined && ms >= 1 && ms <= MAX_TIMER_DELAY_MS;
}

/** Where a flow stood when it ended: the word of its failed row. */
type FlowPosition = Parameters<VaultEngine["auditOAuthFlowFailure"]>[1];

/**
 * A registered background flow. `holdsSocket` marks the authorization-code
 * flows — the ones that pin a loopback listener and a timeout timer for the
 * whole callback window, and therefore the ones the cap counts.
 */
interface PendingFlow {
  secretId: string;
  controller: AbortController;
  holdsSocket: boolean;
  /** Set by the completer before it unregisters: this flow can no longer run. */
  settled: boolean;
  /** Set at a restart's re-insert: the row now carries the successor's config, so this flow's
   * tokens must never be stored. The engine refuses them by the mark below; a flow noted here is
   * dropped before it, without a failed row or a report. */
  superseded: boolean;
  /** Set once the flow's end is decided, with the error the flow ends with, or without one in the
   * turn in which the engine's completion is called, whose answer is the end. The engine is asked
   * nothing more of such a flow: its answer would be a second failed row, or one behind a
   * success. `by` is whose answer the end is, and so whose row: the manager writes none for an
   * end that a call of the engine answered, a fault of that call among them. */
  ended?: { by: "engine" | "manager"; error: unknown };
  /** What the engine answered to this flow's own start; read again later, it could be a restart's. */
  flowMark: string;
  /** Settles once a socket-holding flow's callback server has closed (its port free again). */
  released?: Promise<void>;
}

/**
 * Result of starting a device-code flow. `completion` settles when the
 * background poll finishes: resolves once the secret is ACTIVE, rejects on
 * poll failure/timeout/abort. Safe to ignore: rejections are marked handled
 * internally and, unless the flow was cancelled or superseded, routed to
 * onBackgroundFlowError. Never serialize this into wire output — the promise
 * serializes as `{}`; hosts build their own shape.
 */
export interface DeviceCodeFlowResult extends OAuthFlowResult {
  completion: Promise<void>;
}

/**
 * Result of a non-blocking authorization-code start: the callback server is
 * listening and `authUrl` is ready for the user, while `completion` settles
 * when the redirect arrives and the code has been exchanged (resolves once the
 * secret is ACTIVE; rejects on callback timeout/exchange failure/abort). Safe
 * to ignore — rejections are marked handled internally and, unless the flow
 * was cancelled or superseded, routed to onBackgroundFlowError. Never serialize
 * this: the promise serializes as `{}`.
 */
export interface AuthorizationCodeStart {
  handle: string;
  secretId: string;
  authUrl: string;
  completion: Promise<void>;
}

/** System-browser opener (the constructor default); exported so hosts can gate it behind a flag. */
export async function defaultOpenBrowser(url: string): Promise<void> {
  const openModule = await import("open");
  await openModule.default(url);
}

function toFlowError(err: unknown): VaultError {
  if (err instanceof VaultError) return err;
  const code = errnoOf(err);
  return VaultError.oauthFlowFailed(
    code === undefined ? "unexpected failure" : `unexpected failure (${code})`,
  );
}

/** A fault says nothing of the flow; the engine's check answers one `INTERNAL_ERROR`, and no refusal has that code. */
function isRefusal(err: unknown): err is VaultError {
  return err instanceof VaultError && err.code !== ErrorCode.INTERNAL_ERROR;
}

/** An abort stops the server too: no redirect can be honoured once the flow is over. */
function waitForCallbackOrAbort(
  callbackServer: CallbackServer,
  signal: AbortSignal,
): Promise<CallbackResult> {
  return new Promise<CallbackResult>((resolve, reject) => {
    const onAbort = (): void => {
      void callbackServer.stop();
      reject(VaultError.oauthFlowFailed("Authorization flow aborted"));
    };
    if (signal.aborted) {
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    callbackServer.waitForCallback().then(
      (result) => {
        signal.removeEventListener("abort", onAbort);
        resolve(result);
      },
      (err: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(toFlowError(err));
      },
    );
  });
}

/**
 * `client_secret_basic` puts the client credentials in an Authorization
 * header; without a secret there is nothing to put there and the helper would
 * fall through to a public-client body — an RFC-consistent fall-through for
 * refresh, but a configuration mistake at flow start.
 * Checked on the resolved config, after the preset merge and before the
 * pending secret is created, so no row and no network precede the refusal.
 */
function assertAuthMethodPairing(config: OAuthProviderConfig): void {
  if (
    config.token_endpoint_auth_method === "client_secret_basic" &&
    (config.client_secret === undefined || config.client_secret === "")
  ) {
    throw VaultError.invalidInput(
      "client_secret_basic requires a client secret: the method sends the client credentials in an Authorization header, which a public client cannot form — supply the secret, or choose client_secret_post (the default) for a public client",
    );
  }
}

/** What no flow of the grant can run without, judged where the pairing above is, for its reason. */
function assertGiven(
  config: OAuthProviderConfig,
  key: "auth_endpoint" | "device_authorization_endpoint" | "client_secret",
  grant: OAuthGrantType,
): void {
  if (!config[key]) throw VaultError.invalidInput(`${key} is required for ${grant} flow`);
}

/**
 * The answer holds a stored requirement that the start did not ask. What the start asked counts
 * beside it: an engine older than this package answers no such member, and the flow would run
 * without what was asked.
 */
function underRequirement(
  asked: OAuthProviderConfig,
  answered: boolean | undefined,
): OAuthProviderConfig {
  return { ...asked, pq_key_exchange: Boolean(answered || asked.pq_key_exchange) };
}

/**
 * An `http://localhost…` or `http://127.0.0.1…` redirect_uri override is where
 * the callback server itself must listen: its port (80 when the URL names none)
 * and its path. Any other override is a forwarder's address — the server keeps
 * its own port and `/oauth/callback` for the forwarder to reach. `[::1]` is
 * deliberately left out of shared's loopback URL hosts here: the server binds
 * `127.0.0.1`, which a browser sent to `[::1]` would never reach.
 */
function loopbackCallbackTarget(
  redirectUri: string | undefined,
): { port: number; path: string } | undefined {
  if (!redirectUri) return undefined;
  let url: URL;
  try {
    url = new URL(redirectUri);
  } catch {
    return undefined;
  }
  if (
    url.protocol !== "http:" ||
    url.hostname === "[::1]" ||
    !LOOPBACK_URL_HOSTS.has(url.hostname)
  ) {
    return undefined;
  }
  return { port: url.port === "" ? 80 : Number(url.port), path: url.pathname };
}

export class OAuthManager {
  private engine: VaultEngine;
  private openBrowser: (url: string) => Promise<void>;
  private callbackPort: number;
  private callbackTimeoutMs: number;
  private readonly deviceTimeoutMs: number | undefined;
  private onBackgroundFlowError?: (secretId: string, err: unknown) => void;
  private maxPendingAuthorizations: number;
  private readonly flowRecheckMs: number;
  private recheckTimer: ReturnType<typeof setInterval> | null = null;
  private readonly pendingFlows = new Map<string, PendingFlow>();
  /**
   * Every flow that can still run. The per-secret map holds only the newest
   * flow for each secret; a superseded predecessor is aborted on every exit of
   * the restart, but between the re-insert and that abort
   * it is marked, unnamed by the map and still live — only this set lets the
   * dispose reach it — and an authorization-code predecessor aborted
   * mid-exchange pins its listener until its completion settles, so the cap
   * counts it from here.
   */
  private readonly liveFlows = new Set<PendingFlow>();

  constructor(engine: VaultEngine, options?: OAuthManagerOptions) {
    this.engine = engine;
    this.openBrowser = options?.openBrowser ?? defaultOpenBrowser;
    this.callbackPort = options?.callbackPort ?? 19876;
    this.callbackTimeoutMs = options?.callbackTimeoutMs ?? 5 * 60 * 1000;
    this.onBackgroundFlowError = options?.onBackgroundFlowError;
    // A non-finite cap would make every `count >= max` comparison false, i.e.
    // silently disable the control — the one fail-open direction here.
    const requestedMax = options?.maxPendingAuthorizations;
    this.maxPendingAuthorizations =
      requestedMax !== undefined && Number.isFinite(requestedMax)
        ? requestedMax
        : DEFAULT_MAX_PENDING_AUTHORIZATIONS;
    // Taken as they stand, such values would end every device flow at once and read the store each
    // millisecond for every running flow.
    this.deviceTimeoutMs = isTimerDelay(options?.deviceTimeoutMs)
      ? options.deviceTimeoutMs
      : undefined;
    this.flowRecheckMs = isTimerDelay(options?.flowRecheckMs)
      ? options.flowRecheckMs
      : OAUTH_FLOW_RECHECK_MS;
  }

  /**
   * Abort one pending background flow — a device-code poll, a client-credentials exchange, or
   * an authorization-code flow from its reservation onward (bind window included).
   */
  cancelFlow(secretId: string): boolean {
    const flow = this.pendingFlows.get(secretId);
    if (!flow) return false;
    flow.controller.abort();
    return true;
  }

  /**
   * Abort every pending background flow, device-code polls, client-credentials exchanges and
   * authorization-code flows alike (owner dispose path) — over the live set, so
   * a flow the per-secret map no longer names is cancelled too.
   */
  cancelPendingFlows(): void {
    for (const flow of this.liveFlows) {
      flow.controller.abort();
    }
  }

  /** Pending flows currently pinning a loopback callback listener. */
  private countSocketFlows(): number {
    let count = 0;
    for (const flow of this.liveFlows) {
      if (flow.holdsSocket) count++;
    }
    return count;
  }

  /**
   * Start an authorization_code flow without blocking on the user:
   * 1. Create OAuth secret in vault (PENDING)
   * 2. Start callback server (to get the bound port)
   * 3. Generate PKCE pair + state, construct auth URL
   * 4. Return handle + auth URL; steps 5–7 run in the background
   * 5. Wait for callback with auth code
   * 6. Exchange code for tokens
   * 7. Complete OAuth flow (secret → ACTIVE)
   *
   * The flow is registered in `pendingFlows` and the live set, so
   * `cancelFlow`/`cancelPendingFlows` abort it and stop the callback server. A
   * failing flow leaves the secret PENDING — the user can retry or delete it.
   */
  async startAuthorizationCodeDeferred(
    name: string,
    config: OAuthProviderConfig,
    project?: string,
    caller?: CallerContext,
  ): Promise<AuthorizationCodeStart> {
    return (await this.beginAuthorizationCode(name, config, project, caller)).start;
  }

  private async beginAuthorizationCode(
    name: string,
    config: OAuthProviderConfig,
    project?: string,
    caller?: CallerContext,
  ): Promise<{ start: AuthorizationCodeStart; pending: PendingFlow }> {
    const asked = resolveProvider(config);
    assertAuthMethodPairing(asked);
    assertGiven(asked, "auth_endpoint", "authorization_code");
    const { handle, secretId, flowMark, pqKeyExchange } = await this.engine.createOAuthSecret(
      name,
      asked,
      project,
      caller,
    );
    const resolved = underRequirement(asked, pqKeyExchange);
    // The note lands in the microtask drain `createOAuthSecret`'s return
    // settles in: the engine's resume path yields to no I/O between its
    // row-replacing transaction and its return (its comment states the
    // invariant), so no predecessor completion can interleave here.
    const predecessor = this.pendingFlows.get(secretId);
    if (predecessor) predecessor.superseded = true;

    // Cap the concurrently pinned loopback listeners. Checked here — the
    // secretId is known, so a supersede (same secret, its predecessor already
    // holding a socket that this start replaces) is exempt — and before the
    // CallbackServer exists, so a refusal binds no socket and arms no timer.
    // The PENDING secret row above stays; resuming it takes `rotate` on it
    // (or the trusted path), as a refresh does. So this refusal, unlike another
    // rate limit's, stands behind a committed write, and has its failed row.
    if (
      predecessor?.holdsSocket !== true &&
      this.countSocketFlows() >= this.maxPendingAuthorizations
    ) {
      predecessor?.controller.abort();
      const refused = new VaultError(
        ErrorCode.RATE_LIMIT_EXCEEDED,
        "Too many pending authorization flows",
      );
      this.recordFailure(secretId, "start", refused);
      throw refused;
    }

    // Reserve the slot before the bind: a fresh start counts toward the
    // cap from here, and cancelFlow during the bind window aborts this very
    // controller. A supersede overwrites the predecessor's entry but aborts it
    // only once the successor is bound, so two starts never race one port —
    // except under an http loopback override, whose fixed port the predecessor
    // may still hold: there the predecessor is aborted and its listener awaited
    // closed before the bind. A failed bind never restores the
    // predecessor: the re-insert already replaced the row's config, so its
    // tokens could no longer be stored correctly.
    const controller = new AbortController();
    const pending: PendingFlow = {
      secretId,
      controller,
      holdsSocket: true,
      settled: false,
      superseded: false,
      flowMark,
    };
    this.registerPendingFlow(pending);

    const loopbackTarget = loopbackCallbackTarget(resolved.redirect_uri);
    const callbackServer = loopbackTarget
      ? new CallbackServer(loopbackTarget.port, loopbackTarget.path)
      : new CallbackServer(this.callbackPort);
    const flow = new AuthorizationCodeFlow();

    try {
      // Generate PKCE pair + state. We need the state for the callback server.
      // Use a temporary redirectUri — we'll adjust after the server is listening.
      const tempRedirectUri =
        resolved.redirect_uri ?? `http://localhost:${this.callbackPort}/oauth/callback`;
      const { state, code_verifier } = flow.startFlow(resolved, tempRedirectUri);

      if (loopbackTarget && predecessor?.holdsSocket) {
        predecessor.controller.abort();
        await predecessor.released;
      }
      await callbackServer.start(state, this.callbackTimeoutMs);
      predecessor?.controller.abort();

      // Final redirect URI carries the actually bound port (callbackPort 0)
      const redirectUri =
        resolved.redirect_uri ?? `http://localhost:${callbackServer.listenPort}/oauth/callback`;
      const authUrl = buildAuthorizationUrl(
        resolved,
        redirectUri,
        state,
        generateCodeChallenge(code_verifier),
      );

      const completion = this.completeAuthorizationCodeInBackground(
        flow,
        callbackServer,
        resolved,
        redirectUri,
        code_verifier,
        secretId,
        pending,
      );
      pending.released = completion.then(
        () => undefined,
        () => undefined,
      );

      return { start: { handle, secretId, authUrl, completion }, pending };
    } catch (err) {
      const end = this.endOf(pending, "start", err);
      this.unregisterPendingFlow(secretId, pending);
      predecessor?.controller.abort();
      await callbackServer.stop();
      throw end;
    }
  }

  /**
   * Blocking authorization_code flow: the deferred start plus opening the
   * browser and awaiting the exchange.
   */
  async startAuthorizationCode(
    name: string,
    config: OAuthProviderConfig,
    project?: string,
    caller?: CallerContext,
  ): Promise<OAuthFlowResult> {
    const { start, pending } = await this.beginAuthorizationCode(name, config, project, caller);

    try {
      await this.openBrowser(start.authUrl);
    } catch (err) {
      // No browser means no callback will ever arrive: abort the flow (which
      // stops the callback server) instead of leaving it pending. A plain
      // abort, no end that the host is told of: the caller reads the error here.
      const error = toFlowError(err);
      if (this.isAsked(pending)) this.recordFailure(pending.secretId, "start", error);
      pending.controller.abort();
      throw error;
    }

    await start.completion;

    return {
      handle: start.handle,
      status: "authorized",
      message: `OAuth flow completed successfully for ${config.provider}`,
    };
  }

  private completeAuthorizationCodeInBackground(
    flow: AuthorizationCodeFlow,
    callbackServer: CallbackServer,
    resolved: OAuthProviderConfig,
    redirectUri: string,
    codeVerifier: string,
    secretId: string,
    pending: PendingFlow,
  ): Promise<void> {
    const completion = (async () => {
      let position: FlowPosition = "callback";
      try {
        const { code } = await waitForCallbackOrAbort(callbackServer, pending.controller.signal);
        position = "exchange";
        const tokens = await this.untilEnded(
          pending,
          flow.handleCallback(code, resolved, redirectUri, codeVerifier, () => {
            this.assertMaySend(pending);
          }),
        );
        this.assertNotSuperseded(pending);
        this.assertNotCancelled(pending);
        const expiresAt = tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined;
        pending.ended = { by: "engine", error: undefined };
        await this.engine.completeOAuthFlow(
          secretId,
          tokens.access_token,
          tokens.refresh_token,
          expiresAt,
          pending.flowMark,
        );
      } catch (err) {
        throw this.endOf(pending, position, err);
      } finally {
        await callbackServer.stop();
      }
    })();
    // Derived chain: keeps onBackgroundFlowError semantics AND marks the
    // rejection handled, so an unawaited `completion` never becomes an
    // unhandled rejection.
    completion
      .catch((err: unknown) => {
        // A cancellation is the host's own act; anything else (callback
        // timeout, token exchange failure, a flow the engine refused) is
        // surfaced.
        if (pending.ended) {
          try {
            this.onBackgroundFlowError?.(secretId, err);
          } catch {
            // An embedder callback that throws must not poison the derived
            // chain — the chain exists precisely to keep rejections observed.
          }
        }
      })
      .finally(() => {
        pending.settled = true;
        this.unregisterPendingFlow(secretId, pending);
      });
    return completion;
  }

  private assertNotSuperseded(pending: PendingFlow): void {
    if (pending.superseded) throw VaultError.oauthFlowFailed("OAuth flow superseded");
  }

  private assertNotCancelled(pending: PendingFlow): void {
    if (pending.controller.signal.aborted) {
      throw VaultError.oauthFlowFailed("OAuth flow cancelled");
    }
  }

  /** Over by its host's word or by a restart here: no failure to record or to report. */
  private isGivenUp(pending: PendingFlow): boolean {
    return pending.superseded || pending.controller.signal.aborted;
  }

  private isAsked(pending: PendingFlow): boolean {
    return !pending.ended && !this.isGivenUp(pending);
  }

  /** The one way this manager ends a running flow with an error: the first end stands, and the completion rejects with it. */
  private endFlow(pending: PendingFlow, by: "engine" | "manager", error: unknown): void {
    if (pending.ended) return;
    pending.ended = { by, error };
    pending.controller.abort(error);
  }

  /**
   * What a flow ends with, asked once, in its own `catch`: an end of the manager's has its row
   * before the rejection tells anyone, since a host may destroy its engine on it. A flow given up
   * by its host or for a restart here has none.
   */
  private endOf(pending: PendingFlow, position: FlowPosition, err: unknown): VaultError {
    if (this.isAsked(pending)) pending.ended = { by: "manager", error: err };
    const error = toFlowError(pending.ended?.error ?? err);
    if (pending.ended?.by === "manager") this.recordFailure(pending.secretId, position, error);
    return error;
  }

  private recordFailure(secretId: string, position: FlowPosition, error: VaultError): void {
    try {
      this.engine.auditOAuthFlowFailure(secretId, position, error);
    } catch {
      // A row that cannot be written changes nothing for the flow: its caller and its host are
      // owed the flow's own error.
    }
  }

  /** `step`, but for a flow that this manager ends under it: a request that is out is not waited for. */
  private untilEnded<T>(pending: PendingFlow, step: Promise<T>): Promise<T> {
    const { signal } = pending.controller;
    return new Promise<T>((resolve, reject) => {
      const onAbort = (): void => {
        if (pending.ended) reject(pending.ended.error);
      };
      signal.addEventListener("abort", onAbort, { once: true });
      void step.then(resolve, reject).finally(() => {
        signal.removeEventListener("abort", onAbort);
      });
    });
  }

  /**
   * Ahead of each request that carries the client secret, in its turn. A fault of the check ends
   * the flow as a refusal does: nothing goes out unjudged. A flow superseded here goes on unasked
   * until its restart aborts it, since the engine would refuse its mark with a failed row.
   */
  private assertMaySend(pending: PendingFlow): void {
    if (this.isAsked(pending)) {
      try {
        this.engine.assertFlowPending(pending.secretId, pending.flowMark);
      } catch (err) {
        this.endFlow(pending, "engine", err);
        throw err;
      }
    } else if (pending.controller.signal.aborted) {
      this.assertNotSuperseded(pending);
      this.assertNotCancelled(pending);
    }
  }

  /** A throw out of a timer ends the process: no error of the check leaves here. */
  private recheckLiveFlows(): void {
    for (const pending of this.liveFlows) {
      if (!this.isAsked(pending)) continue;
      try {
        this.engine.assertFlowPending(pending.secretId, pending.flowMark);
      } catch (err) {
        if (isRefusal(err)) this.endFlow(pending, "engine", err);
      }
    }
  }

  /** A flow given up already is not ended a second time, as a failure: its poll alone stops. */
  private boundDeviceFlow(pending: PendingFlow): ReturnType<typeof setTimeout> | undefined {
    if (this.deviceTimeoutMs === undefined) return undefined;
    const bound = setTimeout(() => {
      if (this.isAsked(pending)) {
        this.endFlow(pending, "manager", VaultError.oauthCallbackTimeout());
      } else {
        pending.controller.abort();
      }
    }, this.deviceTimeoutMs);
    bound.unref();
    return bound;
  }

  private registerPendingFlow(flow: PendingFlow): void {
    this.pendingFlows.set(flow.secretId, flow);
    this.liveFlows.add(flow);
    if (this.recheckTimer === null) {
      this.recheckTimer = setInterval(() => {
        this.recheckLiveFlows();
      }, this.flowRecheckMs);
      this.recheckTimer.unref();
    }
  }

  /**
   * Drop a settled flow: out of the live set always, out of the per-secret map
   * only while it still owns that entry — never a successor's (same-secretId
   * restart).
   */
  private unregisterPendingFlow(secretId: string, flow: PendingFlow): void {
    this.liveFlows.delete(flow);
    if (this.pendingFlows.get(secretId) === flow) {
      this.pendingFlows.delete(secretId);
    }
    if (this.liveFlows.size === 0 && this.recheckTimer !== null) {
      clearInterval(this.recheckTimer);
      this.recheckTimer = null;
    }
  }

  /**
   * Start a client_credentials flow:
   * 1. Create OAuth secret in vault (PENDING)
   * 2. Exchange client_id + client_secret for access token
   * 3. Complete OAuth flow (secret → ACTIVE)
   * The flow is registered like the other two, so a restart for the same name supersedes it and `cancelFlow` reaches it.
   */
  async startClientCredentials(
    name: string,
    config: OAuthProviderConfig,
    project?: string,
    caller?: CallerContext,
  ): Promise<OAuthFlowResult> {
    const asked = resolveProvider(config);
    assertAuthMethodPairing(asked);
    assertGiven(asked, "client_secret", "client_credentials");
    const { handle, secretId, flowMark, pqKeyExchange } = await this.engine.createOAuthSecret(
      name,
      asked,
      project,
      caller,
    );
    const resolved = underRequirement(asked, pqKeyExchange);
    // The same invariant as the authorization-code note above.
    const predecessor = this.pendingFlows.get(secretId);
    if (predecessor) predecessor.superseded = true;
    predecessor?.controller.abort();

    const pending: PendingFlow = {
      secretId,
      controller: new AbortController(),
      holdsSocket: false,
      settled: false,
      superseded: false,
      flowMark,
    };
    this.registerPendingFlow(pending);

    try {
      const flow = new ClientCredentialsFlow();
      const tokens = await this.untilEnded(
        pending,
        flow.authenticate(resolved, () => {
          this.assertMaySend(pending);
        }),
      );
      this.assertNotSuperseded(pending);
      this.assertNotCancelled(pending);

      const expiresAt = tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined;
      pending.ended = { by: "engine", error: undefined };
      await this.engine.completeOAuthFlow(
        secretId,
        tokens.access_token,
        undefined,
        expiresAt,
        pending.flowMark,
      );

      return {
        handle,
        status: "authorized",
        message: `Client credentials flow completed for ${resolved.provider}`,
      };
    } catch (err) {
      throw this.endOf(pending, "exchange", err);
    } finally {
      pending.settled = true;
      this.unregisterPendingFlow(secretId, pending);
    }
  }

  /**
   * Start a device_code flow:
   * 1. Create OAuth secret in vault (PENDING)
   * 2. Request device code from provider
   * 3. Return user_code + verification_uri for display
   * 4. Start polling in the background
   */
  async startDeviceCode(
    name: string,
    config: OAuthProviderConfig,
    project?: string,
    caller?: CallerContext,
  ): Promise<DeviceCodeFlowResult> {
    const asked = resolveProvider(config);
    assertAuthMethodPairing(asked);
    assertGiven(asked, "device_authorization_endpoint", "device_code");
    const { handle, secretId, flowMark, pqKeyExchange } = await this.engine.createOAuthSecret(
      name,
      asked,
      project,
      caller,
    );
    const resolved = underRequirement(asked, pqKeyExchange);
    // The same invariant as the authorization-code note above.
    const predecessor = this.pendingFlows.get(secretId);
    if (predecessor) predecessor.superseded = true;

    // A device-code poll holds no listener: registered for cancellation, but
    // outside the authorization cap.
    const pending: PendingFlow = {
      secretId,
      controller: new AbortController(),
      holdsSocket: false,
      settled: false,
      superseded: false,
      flowMark,
    };
    this.registerPendingFlow(pending);

    const flow = new DeviceCodeFlow();
    let deviceResult: DeviceCodeStartResult;
    try {
      deviceResult = await flow.startFlow(resolved);
    } catch (err) {
      const end = this.endOf(pending, "device_start", err);
      this.unregisterPendingFlow(secretId, pending);
      predecessor?.controller.abort();
      throw end;
    }
    predecessor?.controller.abort();

    // Start polling in the background (non-blocking)
    const completion = this.pollDeviceCodeInBackground(
      flow,
      deviceResult.device_code,
      deviceResult.interval,
      resolved,
      deviceResult.expires_in,
      secretId,
      pending,
    );

    return {
      handle,
      status: "pending_authorization",
      auth_url: deviceResult.verification_uri,
      user_code: deviceResult.user_code,
      message: `Please visit ${deviceResult.verification_uri} and enter code: ${deviceResult.user_code}`,
      completion,
    };
  }

  private pollDeviceCodeInBackground(
    flow: DeviceCodeFlow,
    deviceCode: string,
    interval: number,
    config: OAuthProviderConfig,
    expiresIn: number,
    secretId: string,
    pending: PendingFlow,
  ): Promise<void> {
    const completion = (async () => {
      const bound = this.boundDeviceFlow(pending);
      try {
        const tokens = await this.untilEnded(
          pending,
          flow.pollForToken(
            deviceCode,
            interval,
            config,
            expiresIn,
            pending.controller.signal,
            () => {
              this.assertMaySend(pending);
            },
          ),
        );
        this.assertNotSuperseded(pending);
        this.assertNotCancelled(pending);
        const expiresAt = tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined;
        pending.ended = { by: "engine", error: undefined };
        await this.engine.completeOAuthFlow(
          secretId,
          tokens.access_token,
          tokens.refresh_token,
          expiresAt,
          pending.flowMark,
        );
      } catch (err) {
        throw this.endOf(pending, "poll", err);
      } finally {
        clearTimeout(bound);
      }
    })();
    // Derived chain: keeps onBackgroundFlowError semantics AND marks the
    // rejection handled, so an unawaited `completion` never becomes an
    // unhandled rejection.
    completion
      .catch((err: unknown) => {
        // A cancellation is the host's own act; anything else (poll failure,
        // timeout, a flow the engine refused) is surfaced.
        if (pending.ended) {
          try {
            this.onBackgroundFlowError?.(secretId, err);
          } catch {
            // An embedder callback that throws must not poison the derived
            // chain — the chain exists precisely to keep rejections observed.
          }
        }
      })
      .finally(() => {
        pending.settled = true;
        this.unregisterPendingFlow(secretId, pending);
      });
    return completion;
  }
}
