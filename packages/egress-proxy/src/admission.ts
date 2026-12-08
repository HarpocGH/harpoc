import type { IncomingMessage } from "node:http";
import type { Socket } from "node:net";
import {
  ErrorCode,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  MAX_PROXY_UNTRUSTED_UID_REPORTS,
  PROXY_PEER_LOOKUP_REPORT_MS,
  PROXY_UNTRUSTED_UID_REPORT_MS,
  VaultError,
  agentNameSchema,
  callerFromToken,
  normalizeSocketPeer,
  proxySocketCaller,
  retryAfterSeconds,
} from "@harpoc/shared";
import type { CallerContext, VaultApiToken } from "@harpoc/shared";
import { parseConnectTarget } from "./connect.js";
import type { TrustedConsumer, Tunnel } from "./connect.js";
import type { PeerUidLookup } from "./peer-uid.js";
import type { ProxyEngine, ProxyReported } from "./proxy.js";

const CHALLENGE = 'Bearer realm="harpoc"';

/** Every 407 offers both schemes, Basic first: curl's and git's `anyauth` answer a Basic challenge only. */
const PROXY_CHALLENGES: string[] = ['Basic realm="harpoc"', CHALLENGE];

export interface Refusal {
  status: number;
  error: VaultError;
  headers?: Record<string, string | string[]>;
  /** What `onError` receives instead of `error` — a post-lease refusal behind the generic 500. */
  reported?: VaultError;
  /** The fields this refusal adds to its report over those its request or CONNECT has given: a limit, a reason, or — before a CONNECT has given any — a due untrusted uid's `uid` and `operation`. */
  fields?: ProxyReported;
  /** Not handed to `onError`. */
  silent?: true;
}

/** The caller's id where `agentNameSchema` takes it: a `tool` or `user` subject has no enforced alphabet. */
export function agentPrincipal(caller: CallerContext): string | undefined {
  return agentNameSchema.safeParse(caller.principal_id).success ? caller.principal_id : undefined;
}

/** A report's caller: its agent name, `null` for an id that is none, and whether it came without a token. */
export function reportedCaller(caller: CallerContext): ProxyReported {
  return { principal: agentPrincipal(caller) ?? null, tokenless: caller.tokenless === true };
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

/** REST's remap: a sealed vault is a temporarily unavailable service (`error-handler.ts`). */
export function statusOf(err: VaultError): number {
  return err.code === ErrorCode.VAULT_LOCKED ? 503 : err.statusCode;
}

interface TokenAuthenticated {
  token: VaultApiToken;
  caller: CallerContext;
  /** The token as verified — a Bearer's as sent, a Basic credential's decoded; a tunnel keeps it to verify every request it carries again. */
  raw: string;
}

/** A request or a CONNECT without `Proxy-Authorization`: the consumer it is served as and that consumer's `proxySocketCaller`. */
interface ConsumerAuthenticated {
  token?: undefined;
  caller: CallerContext;
  trusted: TrustedConsumer;
}

export type Authenticated = TokenAuthenticated | ConsumerAuthenticated;

function peerOf(req: IncomingMessage): string | undefined {
  const address = req.socket.remoteAddress;
  return address ? normalizeSocketPeer(address) : undefined;
}

/** A request or a CONNECT without `Proxy-Authorization` that no consumer serves. */
function missingCredential(): Refusal {
  return {
    status: 407,
    error: new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"),
    headers: { "proxy-authenticate": PROXY_CHALLENGES },
  };
}

/**
 * The token of a request's `Proxy-Authorization: Basic base64(<user>:<token>)`,
 * the form clients build from `HTTPS_PROXY=http://harpoc:<token>@…`; the user is
 * ignored. `null` unless the credentials are canonical base64 of UTF-8 text
 * with a colon and a token without whitespace after it.
 */
function basicToken(credentials: string): string | null {
  const decoded = Buffer.from(credentials, "base64");
  if (decoded.toString("base64") !== credentials) return null;
  const text = decoded.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(decoded)) return null;
  const colon = text.indexOf(":");
  if (colon === -1) return null;
  const token = text.slice(colon + 1);
  return /^\S+$/.test(token) ? token : null;
}

export interface AdmissionState {
  engine: Pick<ProxyEngine, "verifyToken">;
  peerUid: PeerUidLookup;
  /** The proxy's own map, which `trustPeerUid` fills after the start: read at each CONNECT. */
  trustedUids: ReadonlyMap<number, TrustedConsumer>;
  report: (err: VaultError, status: number) => void;
}

export interface Admission {
  admit: (
    req: IncomingMessage,
    trusted: TrustedConsumer | undefined,
    connect?: Socket,
  ) => Promise<Authenticated | Refusal>;
  tunnelled: (tunnel: Tunnel) => Authenticated | Refusal;
}

export function createAdmission({
  engine,
  peerUid,
  trustedUids,
  report,
}: AdmissionState): Admission {
  let lookupReportedAt: number | undefined;
  /** Each uid whose `407` was reported with it — `null` for a lookup that named none — at that report, on `performance.now()`. */
  const untrustedUidReportedAt = new Map<number | null, number>();

  /**
   * `Proxy-Authorization: Bearer <jwt>` or `Basic base64(<user>:<jwt>)`, the
   * user ignored — the form clients build from a proxy URL's userinfo — on
   * every request outside a tunnel, a CONNECT included, but one without such a
   * header that `admit` serves as a consumer; nothing else is read before it.
   * An expired token is `407` with a missing credential's challenges, so the
   * client asks for a new one; inside a tunnel `verify` answers it `401`.
   */
  function authenticate(req: IncomingMessage): TokenAuthenticated | Refusal {
    const header = req.headers["proxy-authorization"];
    if (header === undefined) return missingCredential();
    const match = /^Bearer\s+(\S+)$/i.exec(header);
    const basic = match === null ? /^Basic\s+(\S+)$/i.exec(header) : null;
    const raw = match ? (match[1] as string) : basic ? basicToken(basic[1] as string) : null;
    if (raw === null) {
      return {
        status: 401,
        error: new VaultError(ErrorCode.INVALID_TOKEN, "Malformed Proxy-Authorization header"),
        headers: { "www-authenticate": CHALLENGE },
      };
    }
    const verified = verify(raw, peerOf(req));
    if ("error" in verified && verified.error.code === ErrorCode.TOKEN_EXPIRED) {
      return {
        status: 407,
        error: verified.error,
        headers: { "proxy-authenticate": PROXY_CHALLENGES },
      };
    }
    return verified;
  }

  function verify(raw: string, peer: string | undefined): TokenAuthenticated | Refusal {
    let token: VaultApiToken;
    try {
      token = engine.verifyToken(raw);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      const status = statusOf(err);
      return {
        status,
        error: err,
        ...(status === 401 ? { headers: { "www-authenticate": CHALLENGE } } : {}),
      };
    }
    return { token, caller: callerFromToken(token, "proxy", peer), raw };
  }

  function served(trusted: TrustedConsumer): ConsumerAuthenticated {
    return { caller: proxySocketCaller(trusted.consumer, trusted.secrets), trusted };
  }

  /**
   * A lookup's fault: `503` with `retry-after: 1` every time — a client that
   * holds no token would read a `407` as final — reported once in
   * `PROXY_PEER_LOOKUP_REPORT_MS` however many fail.
   */
  function lookupFailed(): Refusal {
    const error = VaultError.proxyPeerLookupFailed();
    const now = performance.now();
    if (lookupReportedAt === undefined || now - lookupReportedAt >= PROXY_PEER_LOOKUP_REPORT_MS) {
      lookupReportedAt = now;
      report(error, error.statusCode);
    }
    return { status: error.statusCode, error, headers: { "retry-after": "1" }, silent: true };
  }

  /**
   * Whether a `407` is reported with its uid: at most once in
   * `PROXY_UNTRUSTED_UID_REPORT_MS` for a uid, and for at most
   * `MAX_PROXY_UNTRUSTED_UID_REPORTS` uids of the running window — an account
   * with a subordinate range presents thousands.
   */
  function untrustedUidReportDue(uid: number | null): boolean {
    const now = performance.now();
    for (const [key, reportedAt] of untrustedUidReportedAt) {
      if (now - reportedAt >= PROXY_UNTRUSTED_UID_REPORT_MS) untrustedUidReportedAt.delete(key);
    }
    if (
      untrustedUidReportedAt.has(uid) ||
      untrustedUidReportedAt.size >= MAX_PROXY_UNTRUSTED_UID_REPORTS
    ) {
      return false;
    }
    untrustedUidReportedAt.set(uid, now);
    return true;
  }

  /**
   * A CONNECT without `Proxy-Authorization` on the TCP listener whose uid no
   * spec names, or whose lookup named none: the missing credential's `407`,
   * its report naming that uid and, where the target parses, the operation —
   * where due, and only for a connection still there to be answered, since
   * the CONNECT path reports nothing for one that is not.
   */
  function untrustedUid(req: IncomingMessage, connect: Socket, uid: number | null): Refusal {
    const refusal = missingCredential();
    if (connect.destroyed || !untrustedUidReportDue(uid)) return refusal;
    const target = parseConnectTarget(req.url ?? "");
    const operation = target.ok ? { operation: reportedText(`CONNECT ${target.authority}`) } : {};
    return { ...refusal, fields: { uid, ...operation } };
  }

  /**
   * Who a request or a CONNECT outside a tunnel is — one admission for both.
   * A `Proxy-Authorization` header present, in any state, is authenticated as
   * on every listener: a malformed or refused one never falls back. Without
   * one, a trusted socket's caller is its consumer, and a CONNECT on the TCP
   * listener (`connect`, its socket) is the consumer whose trusted uid owns
   * the client's end of the connection; anyone else is `407`, such a CONNECT
   * from a uid no spec names reported with that uid where due (`untrustedUid`).
   */
  async function admit(
    req: IncomingMessage,
    trusted: TrustedConsumer | undefined,
    connect?: Socket,
  ): Promise<Authenticated | Refusal> {
    if (req.headers["proxy-authorization"] === undefined) {
      if (trusted !== undefined) return served(trusted);
      if (connect !== undefined && trustedUids.size > 0) {
        let uid: number | undefined;
        try {
          uid = await peerUid(connect);
        } catch {
          return lookupFailed();
        }
        const named = uid === undefined ? undefined : trustedUids.get(uid);
        if (named !== undefined) return served(named);
        return untrustedUid(req, connect, uid ?? null);
      }
    }
    return authenticate(req);
  }

  /** Who a request inside a tunnel is: a token's tunnel verifies its token again, a tokenless one's request is its consumer's. */
  function tunnelled(tunnel: Tunnel): Authenticated | Refusal {
    return tunnel.token === undefined ? served(tunnel.trusted) : verify(tunnel.token, tunnel.peer);
  }

  return { admit, tunnelled };
}
