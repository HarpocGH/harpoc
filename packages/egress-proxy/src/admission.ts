import type { IncomingMessage } from "node:http";
import type { Socket } from "node:net";
import {
  ErrorCode,
  MAX_PROXY_UNTRUSTED_UID_REPORTS,
  PROXY_CREDENTIAL_REPORT_MS,
  PROXY_PEER_LOOKUP_REPORT_MS,
  PROXY_UNTRUSTED_UID_REPORT_MS,
  VaultError,
  callerFromToken,
  normalizeSocketPeer,
  proxySocketCaller,
} from "@harpoc/shared";
import type { CallerContext, VaultApiToken } from "@harpoc/shared";
import { withOwnBytes } from "@harpoc/core";
import { connectOperation, parseConnectTarget } from "./connect.js";
import type { TrustedConsumer, Tunnel } from "./connect.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { reportedText, statusOf } from "./proxy-refusal.js";
import type { Refusal } from "./proxy-refusal.js";
import type { ProxyEngine } from "./proxy-types.js";

const CHALLENGE = 'Bearer realm="harpoc"';

/** Every 407 offers both schemes, Basic first: curl's and git's `anyauth` answer a Basic challenge only. */
const PROXY_CHALLENGES: string[] = ['Basic realm="harpoc"', CHALLENGE];

/** A token's end: `verifyToken`'s refusal at the door and, of a call admitted before it, the engine's. */
export const TOKEN_ENDS: ReadonlySet<ErrorCode> = new Set([
  ErrorCode.TOKEN_REVOKED,
  ErrorCode.TOKEN_EXPIRED,
]);

/** The codes of a token `verify` refuses as a credential — its signature, format or payload, a revocation, an expiry; a sealed vault's is none. */
const CREDENTIAL_CODES: ReadonlySet<ErrorCode> = new Set([ErrorCode.INVALID_TOKEN, ...TOKEN_ENDS]);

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
  const text = withOwnBytes(credentials, "base64", (decoded) => {
    if (decoded.toString("base64") !== credentials) return null;
    const pair = decoded.toString("utf8");
    return withOwnBytes(pair, "utf8", (encoded) => encoded.equals(decoded)) ? pair : null;
  });
  if (text === null) return null;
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
  /** The engine's `TOKEN_ENDS` refusal of a request admitted before its token ended, as the next request with that token is refused — outside a tunnel `authenticate`'s answer, inside `tunnel` `verify`'s —, for `bounded` to judge; `undefined` for any other error. */
  ended: (err: VaultError, tunnel: Tunnel | undefined) => Refusal | undefined;
  /** A refused credential whose code's minute is spent, marked silent and counted; any other refusal as it is. A call that hands a refused credential back unsilenced spends its code's minute and carries the count of its code since its last report as `unreported`, where above 0. */
  bounded: (refusal: Refusal) => Refusal;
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
  /** Each refused credential `authenticate`, `verify` or `ended` made, until `bounded` judges it. */
  const refusedCredentials = new WeakSet<Refusal>();
  /** Each code of a refused credential at its last report, on `performance.now()`. */
  const credentialReportedAt = new Map<ErrorCode, number>();
  /** Each code's refused credentials marked silent since its last report. */
  const credentialUnreported = new Map<ErrorCode, number>();

  /**
   * A credential refused — a malformed header, a token `verify` refuses for
   * one of `CREDENTIAL_CODES`, one the engine found ended behind its
   * admission — marked where it is made; its minute is spent, and a silenced
   * one counted, only where it is about to be reported (`bounded`), never
   * here: a blind tunnel's re-check goes through `verify` and reports and
   * counts nothing. The missing credential's `407`, which carries
   * `INVALID_TOKEN` too, is none.
   */
  function credentialRefused(refusal: Refusal): Refusal {
    refusedCredentials.add(refusal);
    return refusal;
  }

  function bounded(refusal: Refusal): Refusal {
    if (!refusedCredentials.delete(refusal)) return refusal;
    const code = refusal.error.code;
    const now = performance.now();
    const reportedAt = credentialReportedAt.get(code);
    const unreported = credentialUnreported.get(code) ?? 0;
    if (reportedAt === undefined || now - reportedAt >= PROXY_CREDENTIAL_REPORT_MS) {
      credentialReportedAt.set(code, now);
      credentialUnreported.delete(code);
      if (unreported === 0) return refusal;
      return { ...refusal, fields: { ...refusal.fields, unreported } };
    }
    credentialUnreported.set(code, unreported + 1);
    return { ...refusal, silent: true };
  }

  function tokenRefused(err: VaultError): Refusal {
    const status = statusOf(err);
    const refusal: Refusal = {
      status,
      error: err,
      ...(status === 401 ? { headers: { "www-authenticate": CHALLENGE } } : {}),
    };
    return CREDENTIAL_CODES.has(err.code) ? credentialRefused(refusal) : refusal;
  }

  function outsideTunnel(refusal: Refusal): Refusal {
    if (refusal.error.code !== ErrorCode.TOKEN_EXPIRED) return refusal;
    return credentialRefused({
      status: 407,
      error: refusal.error,
      headers: { "proxy-authenticate": PROXY_CHALLENGES },
    });
  }

  function ended(err: VaultError, tunnel: Tunnel | undefined): Refusal | undefined {
    if (!TOKEN_ENDS.has(err.code)) return undefined;
    return tunnel === undefined ? outsideTunnel(tokenRefused(err)) : tokenRefused(err);
  }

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
      return credentialRefused({
        status: 401,
        error: new VaultError(ErrorCode.INVALID_TOKEN, "Malformed Proxy-Authorization header"),
        headers: { "www-authenticate": CHALLENGE },
      });
    }
    const verified = verify(raw, peerOf(req));
    return "error" in verified ? outsideTunnel(verified) : verified;
  }

  function verify(raw: string, peer: string | undefined): TokenAuthenticated | Refusal {
    let token: VaultApiToken;
    try {
      token = engine.verifyToken(raw);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return tokenRefused(err);
    }
    return { token, caller: callerFromToken(token, "proxy", peer), raw };
  }

  function served(trusted: TrustedConsumer): ConsumerAuthenticated {
    return { caller: proxySocketCaller(trusted.consumer, trusted.secrets, trusted.by), trusted };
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
    const operation = target.ok
      ? { operation: reportedText(connectOperation(target.authority)) }
      : {};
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

  return { admit, tunnelled, ended, bounded };
}
