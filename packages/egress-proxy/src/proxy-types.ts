import type { ProxyLease, ProxyTarget } from "@harpoc/core";
import type {
  CallerContext,
  ErrorCode,
  KeptResponseHeaders,
  ProxyConnectDenial,
  ProxyTrustedBy,
  ProxyUseCheck,
  ScopeRefusalReason,
  ServerTransport,
  VaultApiToken,
} from "@harpoc/shared";

/**
 * The engine surface the proxy uses — ten members a `VaultEngine` has;
 * declared here so the package depends on them, not on the class. The lease
 * types are core's (`resolveForProxy`).
 */
export interface ProxyEngine {
  verifyToken(token: string): VaultApiToken;
  auditScopeRefusal(
    caller: CallerContext | undefined,
    operation: string,
    reason: ScopeRefusalReason,
  ): void;
  auditProxyRefusal(caller: CallerContext | undefined, operation: string, code: ErrorCode): void;
  /** The `proxy.pass` row; `options.pqKeyExchange` where the request is held to its agent's `pq=require`. */
  auditProxyPass(
    caller: CallerContext | undefined,
    operation: string,
    error?: ErrorCode,
    options?: { pqKeyExchange?: true },
  ): void;
  auditServerStart(options: {
    transport: ServerTransport;
    tokenless: boolean;
    port?: number;
    host?: string;
    consumer?: string;
    uid?: number;
    passConnect?: readonly {
      agent: string;
      hosts: readonly string[];
      deny?: readonly string[];
      tunnels?: number;
      rate?: number;
      pq?: "require";
    }[];
    proxyCa?: {
      algorithm: string;
      classical?: { algorithm: string; agents: readonly string[]; expired?: true };
    };
  }): void;
  assertProxyConsumer(caller: CallerContext): void;
  /** Whether a secret the caller may use through the proxy is allowed for `origin`, an `https:` origin as the URL parser spells it. */
  proxyBrokersAuthority(caller: CallerContext, origin: string): boolean;
  resolveForProxy(handle: string, caller: CallerContext, target: ProxyTarget): Promise<ProxyLease>;
  /** What the answers to the caller's principal's brokered requests kept of the secret's named response headers: an own request's read. */
  keptResponseHeaders(handle: string, caller: CallerContext): Promise<KeptResponseHeaders>;
  /** Whether a use of the secret through the proxy would pass for the caller at `target`, judged without the use: an own request's check. */
  checkForProxy(handle: string, caller: CallerContext, target: ProxyTarget): Promise<ProxyUseCheck>;
}

/** A request the proxy served, for the daemon's journal: never a path, a query, a header or a body. */
export interface ProxyServed {
  /** The request's method; `CONNECT` for a blind tunnel. */
  method: string;
  /** The origin the request was served to; a blind tunnel's `<host>:<port>` as `parseConnectTarget` admitted it. */
  target: string;
  /** The status the client was answered: the upstream's, relayed, or a blind tunnel's 200. */
  status: number;
  /** The caller's id where it has an agent name's letters (`agentNameSchema`), else `undefined`: a `tool` or `user` subject has no enforced alphabet. */
  principal: string | undefined;
  /** A brokered request's secret handle. */
  handle?: string;
  /** The caller was served without a token. */
  tokenless: boolean;
  /** The way a caller served without a token came in: with `tokenless: true` alone. */
  trustedBy?: ProxyTrustedBy;
}

/** Which limit a `429` met: the handle's bucket (an own request's bucket of its principal and handle among them), the pass bucket, the blind tunnels' cap, the intercepted tunnels' cap, or the refusal budget at its trip. */
export type ProxyLimit = "secret" | "pass" | "tunnels" | "intercepted" | "refusals";

/**
 * What a refusal's report names beside its error and status, for the daemon's
 * journal: each field only where the proxy knows it, never a path, a query, a
 * header or a body.
 */
export interface ProxyReported {
  /** `CONNECT <host>:<port>` or `<METHOD> <origin>` — a denied request's under its host as judged, its trailing dots dropped —, cut at `MAX_PROXY_REFUSAL_OPERATION_CHARS`: once the target has parsed and its host is one a CONNECT line can name; an own request's `proxy response-headers` or `proxy check` once its name is known. */
  operation?: string;
  /** The caller's id where `agentNameSchema` takes it, `null` where it does not: once a caller is admitted. */
  principal?: string | null;
  /** The caller was admitted without a token: with `principal`. */
  tokenless?: boolean;
  /** The way a caller admitted without a token came in: with `tokenless: true` alone. */
  trustedBy?: ProxyTrustedBy;
  /** The one placeholder's handle, cut at `MAX_PROXY_REFUSAL_OPERATION_CHARS`. */
  handle?: string;
  /** On a `429` of a limit and on the refusal budget's trip. */
  limit?: ProxyLimit;
  /** Why a CONNECT was denied, on its `403 PROXY_CONNECT_DENIED`; `deny` too on a request's `403 PROXY_PASS_DENIED`, the caller's spec denying its host. */
  reason?: ProxyConnectDenial;
  /** The uid the kernel named for a `407` under the uid rule, `null` where it named none. */
  uid?: number | null;
  /** How many credentials of its code were refused unreported since that code's last report: on a refused credential's report alone, where above 0. */
  unreported?: number;
}

/** What the proxy carries without a secret: its caller and its `proxy.pass` operation. */
export interface Pass {
  caller: CallerContext;
  operation: string;
  /** The caller's spec has `pq: "require"`: set for a request, never for a blind tunnel. */
  pqKeyExchange?: true;
}
