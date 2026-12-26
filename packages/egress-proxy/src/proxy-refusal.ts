import {
  ErrorCode,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  VaultError,
  agentNameSchema,
  retryAfterSeconds,
} from "@harpoc/shared";
import type { CallerContext, ProxyTrustedBy } from "@harpoc/shared";
import type { ProxyLimit, ProxyReported } from "./proxy-types.js";

export interface Refusal {
  status: number;
  error: VaultError;
  headers?: Record<string, string | string[]>;
  /** What `onError` receives instead of `error` — a post-lease refusal behind the generic 500. */
  reported?: VaultError;
  /** The fields this refusal adds to its report over those its request or CONNECT has given: a limit, a reason — a denied request's with its operation as judged —, a refused credential's count (`unreported`), or — before a CONNECT has given any — a due untrusted uid's `uid` and `operation`. */
  fields?: ProxyReported;
  /** Not handed to `onError`. */
  silent?: true;
}

/** The caller's id where `agentNameSchema` takes it: a `tool` or `user` subject has no enforced alphabet. */
export function agentPrincipal(caller: CallerContext): string | undefined {
  return agentNameSchema.safeParse(caller.principal_id).success ? caller.principal_id : undefined;
}

/** Whether a caller came without a token and, for one that did, the way it came in, as a report's or a served request's fields. */
export function reportedWay(caller: CallerContext): {
  tokenless: boolean;
  trustedBy?: ProxyTrustedBy;
} {
  const tokenless = caller.tokenless === true;
  const by = tokenless ? caller.trusted_by : undefined;
  return by === undefined ? { tokenless } : { tokenless, trustedBy: by };
}

/** A report's caller: its agent name, `null` for an id that is none, whether it came without a token and, for one that did, the way it came in. */
export function reportedCaller(caller: CallerContext): ProxyReported {
  return { principal: agentPrincipal(caller) ?? null, ...reportedWay(caller) };
}

/** A report's operation or handle, cut at `MAX_PROXY_REFUSAL_OPERATION_CHARS`. */
export function reportedText(text: string): string {
  return text.slice(0, MAX_PROXY_REFUSAL_OPERATION_CHARS);
}

/** What a refusal reports: the fields its request or CONNECT has given, then its own; none where neither has any. */
export function reportedWith(
  given: ProxyReported | undefined,
  own: ProxyReported | undefined,
): ProxyReported | undefined {
  return own === undefined ? given : { ...given, ...own };
}

export function internalProxyError(): VaultError {
  return new VaultError(ErrorCode.INTERNAL_ERROR, "Internal proxy error");
}

export const BUDGET_EXCEEDED = "Proxy refusal budget exceeded";

/** What a proxy without CONNECT still serves, in both `501` texts. */
export const PLAIN_HTTP_MODE =
  "the plain-HTTP rewrite mode answers http://<proxy>/<host>/<path> and absolute http:// URIs";

/** A refusal's `retry-after`, where its error carries `retry_after_ms`: whole seconds, rounded up, at least 1. */
export function retryAfter(error: VaultError): Pick<Refusal, "headers"> {
  const seconds = retryAfterSeconds(error);
  return seconds === undefined ? {} : { headers: { "retry-after": String(seconds) } };
}

/** A spent budget's 429, unreported; `retry-after` the seconds to its window's end. */
export function budgetExceeded(remainingMs: number): Refusal {
  const error = new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, BUDGET_EXCEEDED, {
    retry_after_ms: remainingMs,
  });
  return { status: error.statusCode, error, silent: true, ...retryAfter(error) };
}

/** A limiter's or a tunnel cap's error as its refusal, with `retry-after`: its report names `limit` on a `RATE_LIMIT_EXCEEDED` alone, any other error answered with its own status and no field. */
export function limiterRefusal(error: VaultError, limit: ProxyLimit): Refusal {
  return {
    status: statusOf(error),
    error,
    ...retryAfter(error),
    ...(error.code === ErrorCode.RATE_LIMIT_EXCEEDED ? { fields: { limit } } : {}),
  };
}

/** REST's remap: a sealed vault is a temporarily unavailable service (`error-handler.ts`). */
export function statusOf(err: VaultError): number {
  return err.code === ErrorCode.VAULT_LOCKED ? 503 : err.statusCode;
}
