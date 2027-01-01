import { McpServer } from "@modelcontextprotocol/server";
import { CertManager } from "@harpoc/cert-manager";
import type { VaultEngine } from "@harpoc/core";
import { OAuthManager } from "@harpoc/oauth-proxy";
import type { AccessInterface, VaultApiToken } from "@harpoc/shared";
import { ErrorCode, HARPOC_VERSION, VaultError, failureText } from "@harpoc/shared";
import { valueRequestState } from "./elicitation/request-state.js";
import { netted } from "./handler-net.js";
import { InjectionGuard } from "./guards/injection-guard.js";
import { RateLimiter } from "./guards/rate-limiter.js";
import { ScopeGuard } from "./guards/scope-guard.js";
import { registerCheckHealth } from "./tools/check-health.js";
import { registerCreateSecret } from "./tools/create-secret.js";
import { registerGetSecretInfo } from "./tools/get-secret-info.js";
import { registerListSecrets } from "./tools/list-secrets.js";
import { registerRenewCertificate } from "./tools/renew-certificate.js";
import { registerRevokeSecret } from "./tools/revoke-secret.js";
import { registerRotateSecret } from "./tools/rotate-secret.js";
import { registerStartOauthFlow } from "./tools/start-oauth-flow.js";
import { registerUseSecret } from "./tools/use-secret.js";
import { registerAuditResource } from "./resources/audit.js";
import { registerHealthResource } from "./resources/health.js";
import { registerProjectsResource } from "./resources/projects.js";
import { registerSecretsResource } from "./resources/secrets.js";

export interface CreateMcpServerOptions {
  engine: VaultEngine;
  launchToken?: string;
  /**
   * Explicitly accept the unrestricted local full-access mode when no launch
   * token is provided (the handle+token pair is the
   * access model, so tokenless operation must be a deliberate operator
   * decision, never a silent default). Without a token and without this flag,
   * construction throws TOKEN_REQUIRED. Set only by the stdio entry points'
   * --allow-tokenless flag — the Streamable HTTP transport always carries a
   * per-request token and never sets it.
   *
   * Taking this branch writes the `tokenless: true` `server.start` row and
   * fails closed if that row cannot be written; a token-bearing stdio start
   * writes the `tokenless: false` row the same way.
   */
  allowTokenless?: boolean;
  /** Shared across per-session servers (Streamable HTTP) so limits span sessions. */
  rateLimiter?: RateLimiter;
  injectionGuard?: InjectionGuard;
  /**
   * Shared across per-session servers like `rateLimiter`: the manager owns the
   * in-flight background flows (device-code polls), so one instance per
   * transport keeps them cancellable across sessions.
   */
  oauthManager?: OAuthManager;
  certManager?: CertManager;
  /**
   * Allow create/rotate to fall back to a masked prompt on the controlling
   * terminal (thesis value-collection channel 2). Only stdio entry points
   * enable this — never the Streamable HTTP transport, whose clients are
   * remote from the vault host's terminal.
   */
  enableTtyPrompt?: boolean;
  /**
   * Which MCP transport this server serves — stamped on the token-derived
   * caller for audit attribution ("through which interface", thesis §4.2.4).
   * Stdio entry points keep the default; the Streamable HTTP listener passes
   * "mcp-http" per session.
   */
  accessInterface?: Extract<AccessInterface, "mcp" | "mcp-http">;
  /**
   * Socket peer of the session's connection — set by the Streamable HTTP
   * listener per session, stamped on the derived caller as `remote_address`
   * and landing in `ip_address`. Never set for stdio.
   */
  remoteAddress?: string;
}

/**
 * The OAuth manager an MCP host runs with: MCP never drives the browser leg —
 * the CLI does — and a background flow's failure is reported on stderr,
 * never through the model's channel. Exported so the Streamable HTTP transport
 * can share ONE instance across its per-session servers: the manager owns the
 * in-flight device-code polls, which must stay cancellable across sessions.
 */
export function createDefaultOAuthManager(engine: VaultEngine): OAuthManager {
  return new OAuthManager(engine, {
    openBrowser: async () => {},
    onBackgroundFlowError: (secretId, err) =>
      process.stderr.write(
        `[harpoc] OAuth background flow failed (${secretId}): ${failureText(err, "the flow failed unexpectedly")}\n`,
      ),
  });
}

const LAUNCH_REFUSALS: ReadonlySet<string> = new Set([
  ErrorCode.INVALID_TOKEN,
  ErrorCode.TOKEN_EXPIRED,
  ErrorCode.TOKEN_REVOKED,
]);

interface SharedServerParts {
  rateLimiter: RateLimiter;
  injectionGuard: InjectionGuard;
  oauthManager: OAuthManager;
  certManager: CertManager;
}

/**
 * The launch gate: the token verified and the `server.start` row written, or
 * the waiver, or the refusal — once per process for a stdio start, once per
 * session or request for the HTTP leg (which writes no row here).
 */
function resolveScopeGuard(options: CreateMcpServerOptions, rateLimiter: RateLimiter): ScopeGuard {
  const { engine, launchToken } = options;
  const accessInterface = options.accessInterface ?? "mcp";

  if (launchToken) {
    let token: VaultApiToken;
    try {
      token = engine.verifyToken(launchToken);
    } catch (err) {
      if (accessInterface === "mcp" && err instanceof VaultError && LAUNCH_REFUSALS.has(err.code)) {
        engine.auditServerStart({
          transport: "stdio",
          tokenless: false,
          ttyPrompt: options.enableTtyPrompt ?? false,
          success: false,
          error: err.code,
        });
      }
      throw err;
    }
    if (accessInterface === "mcp") {
      // One row per stdio process start, before the guard and the
      // server like the waiver: no record, no server. The Streamable HTTP
      // listener writes its own row at bind and builds a server per session,
      // none of which is a start.
      engine.auditServerStart({
        transport: "stdio",
        tokenless: false,
        ttyPrompt: options.enableTtyPrompt ?? false,
        subject: token.sub,
      });
    }
    // The guard asks again at each call, on both transports, though the engine
    // judges the caller behind it: the server outlives the verification above,
    // the guard's refusal is the door's and leaves no row, and a call that
    // reaches no engine method meets no other judgement.
    const guard = new ScopeGuard(
      token,
      accessInterface,
      (jti) => engine.isTokenRevoked(jti),
      options.remoteAddress,
      (operation, reason) => {
        rateLimiter.checkLimit();
        engine.auditScopeRefusal(guard.caller, operation, reason);
      },
    );
    return guard;
  }
  if (options.allowTokenless) {
    // The waiver goes into the tamper-evident trail before anything else
    // happens: a failed write must leave neither a warning on stderr nor
    // a constructed server behind — no record, no unrestricted server.
    engine.auditServerStart({
      transport: "stdio",
      tokenless: true,
      ttyPrompt: options.enableTtyPrompt ?? false,
    });
    process.stderr.write(
      "[harpoc] WARNING: --allow-tokenless — all tools and resources are unrestricted (no launch token)\n",
    );
    return new ScopeGuard(null, accessInterface);
  }
  // The refusal is as much a start decision as the waiver: without a row the
  // trail shows nothing at all for a launch that was attempted and denied.
  engine.auditServerStart({
    transport: "stdio",
    tokenless: false,
    ttyPrompt: options.enableTtyPrompt ?? false,
    success: false,
    error: ErrorCode.TOKEN_REQUIRED,
  });
  throw VaultError.tokenRequired();
}

function sharedParts(options: CreateMcpServerOptions, rateLimiter: RateLimiter): SharedServerParts {
  return {
    rateLimiter,
    injectionGuard: options.injectionGuard ?? new InjectionGuard(),
    oauthManager: options.oauthManager ?? createDefaultOAuthManager(options.engine),
    certManager: options.certManager ?? new CertManager(options.engine),
  };
}

function buildMcpServer(
  options: CreateMcpServerOptions,
  scopeGuard: ScopeGuard,
  parts: SharedServerParts,
): McpServer {
  const { engine } = options;
  const { rateLimiter, injectionGuard, oauthManager, certManager } = parts;

  const server = netted(
    new McpServer(
      { name: "harpoc", version: HARPOC_VERSION },
      {
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        requestState: { verify: (state, ctx) => valueRequestState.verify(state, ctx) },
      },
    ),
  );

  const enableTtyPrompt = options.enableTtyPrompt ?? false;

  // Register tools
  registerListSecrets(server, engine, scopeGuard, rateLimiter);
  registerGetSecretInfo(server, engine, scopeGuard, rateLimiter);
  registerUseSecret(server, engine, scopeGuard, rateLimiter, injectionGuard);
  registerCreateSecret(server, engine, scopeGuard, rateLimiter, enableTtyPrompt);
  registerRotateSecret(server, engine, scopeGuard, rateLimiter, enableTtyPrompt);
  registerRevokeSecret(server, engine, scopeGuard, rateLimiter);
  registerCheckHealth(server, engine, scopeGuard, rateLimiter);
  registerStartOauthFlow(server, engine, scopeGuard, rateLimiter, oauthManager, enableTtyPrompt);
  registerRenewCertificate(server, engine, scopeGuard, rateLimiter, certManager);

  // Register resources
  registerSecretsResource(server, engine, scopeGuard, rateLimiter);
  registerHealthResource(server, engine, scopeGuard, rateLimiter);
  registerAuditResource(server, engine, scopeGuard, rateLimiter);
  registerProjectsResource(server, engine, scopeGuard, rateLimiter);

  return server;
}

/**
 * Create and configure the Harpoc MCP server with all tools and resources.
 * If a launch token is provided, it is verified and used for scope enforcement.
 * Without a token, construction is refused (TOKEN_REQUIRED) unless the caller
 * explicitly opts into the unrestricted local full-access mode via
 * `allowTokenless` — which is audited as `server.start`, fail-closed.
 */
export function createMcpServer(options: CreateMcpServerOptions): McpServer {
  const rateLimiter = options.rateLimiter ?? new RateLimiter();
  return buildMcpServer(
    options,
    resolveScopeGuard(options, rateLimiter),
    sharedParts(options, rateLimiter),
  );
}

/**
 * The stdio launchers' factory: the launch gate runs once, here, and every
 * call builds a fresh instance over the same guard and shared parts — so the
 * SDK's stdio entry can discard its discover-probe instance and pin a fresh
 * one without closing and reconnecting a singleton.
 */
export function createStdioServerFactory(options: CreateMcpServerOptions): () => McpServer {
  const rateLimiter = options.rateLimiter ?? new RateLimiter();
  const scopeGuard = resolveScopeGuard(options, rateLimiter);
  const parts = sharedParts(options, rateLimiter);
  return () => buildMcpServer(options, scopeGuard, parts);
}
