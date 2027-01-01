import type {
  AccessInterface,
  AuditVisibilityScope,
  CallerContext,
  Permission,
  ProxyTrustedBy,
  VaultApiToken,
} from "./types.js";
import { TokenPrincipalType } from "./types.js";
import { VaultError } from "./errors.js";
import { matchesSecretNameScope } from "./name-pattern.js";

/**
 * Map a verified token to the engine's caller identity — the single
 * construction point used by every interface layer (REST, MCP). The
 * `principal_type` claim is required — `createToken` always mints it and
 * `verifyToken` refuses a payload without one — so the caller's type is the
 * claim, verbatim; the `project` claim rides along so the engine can derive
 * the (project, <claim>) principal. The token's id and its expiry, in
 * milliseconds, are written here and nowhere else (pinned by a tripwire in
 * @harpoc/integration). The optional `iface` tags which interface
 * the request arrived through and `remoteAddress` its socket peer — audit
 * attribution only, never consulted by policy matching.
 */
export function callerFromToken(
  token: VaultApiToken,
  iface?: AccessInterface,
  remoteAddress?: string,
): CallerContext {
  const caller: CallerContext = {
    principal_type: token.principal_type,
    principal_id: token.sub,
    token_id: token.jti,
    token_expires_at: token.exp * 1000,
  };
  if (token.project) {
    caller.project = token.project;
  }
  if (token.secrets?.length) {
    caller.secrets = token.secrets;
  }
  if (iface) {
    caller.interface = iface;
  }
  if (remoteAddress) {
    caller.remote_address = remoteAddress;
  }
  if (token.scope.includes("admin")) {
    caller.admin_scope = true;
  }
  return caller;
}

/** The principal id every row of a `--allow-tokenless` stdio server carries. */
export const TOKENLESS_STDIO_PRINCIPAL = "tokenless-stdio";

/**
 * The attribution-only caller of a `--allow-tokenless` stdio MCP server:
 * a user-type principal carrying `admin_scope`, so the
 * engine treats it exactly as it treated the absent caller it replaces —
 * exempt from per-secret grants and the enumeration filter — while
 * every row it writes names the unrestricted server instead of blending into
 * the CLI's NULL-principal rows.
 */
export function tokenlessStdioCaller(iface: AccessInterface): CallerContext {
  return {
    principal_type: TokenPrincipalType.USER,
    principal_id: TOKENLESS_STDIO_PRINCIPAL,
    interface: iface,
    admin_scope: true,
  };
}

/**
 * The caller of a consumer's ssh-agent socket (deployment model B, M5): the
 * registered agent the consumer directory is named for, without a token — the
 * ssh-agent protocol carries no caller identity, so the directory's mode is
 * the authentication (design § 3 M5). An agent-type principal without
 * `admin_scope`, so every per-secret grant applies; no project, no name
 * patterns, and no socket peer (a Unix-socket peer's `ip_address` is NULL).
 */
export function agentSocketCaller(consumer: string): CallerContext {
  return {
    principal_type: TokenPrincipalType.AGENT,
    principal_id: consumer,
    interface: "ssh_agent",
  };
}

const PROXY_TRUSTED_BY = { socket: true, uid: true } satisfies Record<ProxyTrustedBy, true>;

/** Whether a value is one of the two ways: a hand-built caller's or a hook's field is no proof of its type. */
export function isProxyTrustedBy(value: unknown): value is ProxyTrustedBy {
  return typeof value === "string" && Object.hasOwn(PROXY_TRUSTED_BY, value);
}

/**
 * The caller the egress proxy serves without a token, on a consumer's trusted
 * socket or under a declared uid: the registered agent the consumer names, on
 * the interface `proxy`, holding a copy of the secret-name patterns the
 * administrator opted in and the way it came in (`trusted_by`). An agent-type
 * principal without `admin_scope`, so every per-secret grant applies; no
 * project and no socket peer. The only caller marked `tokenless`.
 */
export function proxySocketCaller(
  consumer: string,
  secrets: readonly string[],
  by: ProxyTrustedBy,
): CallerContext {
  return {
    principal_type: TokenPrincipalType.AGENT,
    principal_id: consumer,
    secrets: [...secrets],
    interface: "proxy",
    tokenless: true,
    trusted_by: by,
  };
}

/**
 * The one caller class exempt from per-secret access policies since v1.4.1 —
 * a user-type principal whose token carried admin scope, or the tokenless
 * stdio server's synthetic caller. The flag exists only on contexts built by
 * callerFromToken and tokenlessStdioCaller, so hand-built callers are never
 * exempt (pinned by a tripwire in @harpoc/integration).
 */
export function isAdminUserCaller(caller: CallerContext): boolean {
  return caller.principal_type === TokenPrincipalType.USER && caller.admin_scope === true;
}

/** The branch a token-scope check refused on — the `reason` every `access.denied` row carries. */
export type ScopeRefusalReason = "permission" | "project" | "secret" | "governance";

/** A token's project and secret-name claims; a `CallerContext` is one. */
export type TokenNameScope = Readonly<Pick<VaultApiToken, "project" | "secrets">>;

/**
 * The token's project and secret-name scope for one handle: the branch that
 * refuses it, or `undefined` where the scope admits it. Nothing thrown,
 * nothing audited — each caller answers the refusal in its own way.
 */
export function tokenScopeRefusal(
  scope: TokenNameScope,
  project: string | undefined,
  secretName: string | undefined,
): "project" | "secret" | undefined {
  // Project scope check
  if (scope.project && project !== undefined && project !== scope.project) {
    return "project";
  }
  // Deny individual access to global (project-less) secrets for project-scoped tokens
  if (scope.project && secretName !== undefined && project === undefined) {
    return "project";
  }

  // Secret name scope check (name patterns, thesis §4.7)
  if (secretName !== undefined && !matchesSecretNameScope(secretName, scope.secrets)) {
    return "secret";
  }
  return undefined;
}

/**
 * Enforce 3-dimensional token scope (permission, project, secret-name
 * patterns — `*` wildcards, thesis §4.7). The single scope predicate shared by
 * every token-bearing interface that checks scope outside a ScopeGuard: the
 * REST middleware and the CLI token path both call it (relocated here from
 * rest-api so the CLI can enforce identical semantics without a Hono
 * dependency — the `applyTokenEndpointAuth` precedent). Its project and
 * secret-name branches are tokenScopeRefusal, shared with
 * ScopeGuard.checkAccess() from mcp-server, which adds the per-call
 * revocation recheck the long-lived MCP transports need. `onRefusal` is
 * invoked once, immediately before the throw, with the branch that refused, so
 * an interface can record the refusal before it answers.
 */
export function checkTokenScope(
  token: VaultApiToken,
  permission: Permission,
  project?: string,
  secretName?: string,
  onRefusal?: (reason: ScopeRefusalReason) => void,
): void {
  // 1. Permission check
  if (!token.scope.includes(permission) && !token.scope.includes("admin")) {
    onRefusal?.("permission");
    throw VaultError.accessDenied(`Token lacks permission: ${permission}`);
  }

  const refusal = tokenScopeRefusal(token, project, secretName);
  if (refusal === "project") {
    onRefusal?.("project");
    throw VaultError.accessDenied(`Token is scoped to project: ${token.project as string}`);
  }
  if (refusal === "secret") {
    onRefusal?.("secret");
    throw VaultError.accessDenied("Token does not grant access to this secret");
  }
}

/**
 * The token's non-permission scope dimensions, for surfaces that return rows
 * about *other* secrets than the one addressed — today the audit log. The audit
 * surfaces checked the permission dimension only, so a project- or name-scoped
 * admin token read audit detail (handles, principals, config changes) for every
 * secret in the vault, with `?secret_id=` as a targeted oracle.
 *
 * Returns undefined when the token is unrestricted in both dimensions — the
 * engine then does no filtering work at all.
 */
export function auditScopeFromToken(token: VaultApiToken): AuditVisibilityScope | undefined {
  const scope: AuditVisibilityScope = {};
  if (token.project) {
    scope.project = token.project;
  }
  if (token.secrets?.length) {
    scope.secrets = token.secrets;
  }
  return scope.project === undefined && scope.secrets === undefined ? undefined : scope;
}
