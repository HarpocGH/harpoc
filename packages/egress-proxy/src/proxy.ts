import { chmodSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { prepareUnixSocketPath, validateUrl } from "@harpoc/core";
import type { ProxyLease, ProxyOutcome, ProxyTarget } from "@harpoc/core";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  ErrorCode,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  PROXY_PEER_LOOKUP_REPORT_MS,
  RATE_LIMIT_PROXY_REFUSALS,
  RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS,
  RateLimiter,
  VaultError,
  agentNameSchema,
  callerFromToken,
  checkTokenScope,
  errnoOf,
  isLoopbackBindHost,
  normalizeSocketPeer,
  parseHandle,
  proxySocketCaller,
  retryAfterSeconds,
  tokenScopeRefusal,
} from "@harpoc/shared";
import type {
  CallerContext,
  ScopeRefusalReason,
  ServerTransport,
  VaultApiToken,
} from "@harpoc/shared";
import type { Agent } from "undici";
import { createLeafCache, hostPermitted } from "./ca.js";
import type { LeafCache, ProxyCaOptions } from "./ca.js";
import {
  connectReply,
  createTunnelHost,
  holdConnect,
  parseConnectTarget,
  tunnelTarget,
} from "./connect.js";
import type { HeldConnect, TrustedConsumer, Tunnel } from "./connect.js";
import { passConnectTarget } from "./pass-connect.js";
import type { PassConnectSpec } from "./pass-connect.js";
import { createPassTunnels, dialPass, passFloor, passTunnelLimit } from "./pass-tunnel.js";
import { createPeerUidLookup } from "./peer-uid.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { findPlaceholder } from "./placeholder.js";
import type { PlaceholderMatch } from "./placeholder.js";
import { createRedactingTransform } from "./redact.js";
import { RefusalBudget, refusalBudgetKey } from "./refusal-budget.js";
import { swapCredential } from "./swap.js";
import {
  failureClass,
  forwardUpstream,
  parseTarget,
  redactText,
  relayResponseHeaders,
  upstreamRequestHeaders,
} from "./upstream.js";
import type { ParsedTarget, ProxyHeaders } from "./upstream.js";

/**
 * The engine surface the proxy uses — seven members a `VaultEngine` has;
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
  auditProxyPass(caller: CallerContext | undefined, operation: string, error?: ErrorCode): void;
  auditServerStart(options: {
    transport: ServerTransport;
    tokenless: boolean;
    port?: number;
    host?: string;
    consumer?: string;
    uid?: number;
  }): void;
  assertProxyConsumer(caller: CallerContext): void;
  resolveForProxy(handle: string, caller: CallerContext, target: ProxyTarget): Promise<ProxyLease>;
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
}

export interface EgressProxyOptions {
  engine: ProxyEngine;
  /** The per-handle bucket of brokered requests and the per-principal bucket of pass-throughs; `RATE_LIMIT_USE_SECRET` per minute each by default. */
  rateLimiter?: Pick<RateLimiter, "checkSecret">;
  /** The per-principal budget of refusals that leave a row; `RATE_LIMIT_PROXY_REFUSALS` per `RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS` by default. */
  refusalBudget?: RefusalBudget;
  /** Upstream connect budget and response-head budget, each — a blind tunnel's connect included; `DEFAULT_HTTP_TIMEOUT_MS` by default. */
  timeoutMs?: number;
  /** Upstream idle budget between response body chunks; `DEFAULT_HTTP_TIMEOUT_MS` by default. */
  bodyIdleTimeoutMs?: number;
  /** A tunnel's deadline — its TLS handshake and the gaps between its requests, where node's keep-alive timer does not end the tunnel first (`createTunnelHost`); `DEFAULT_HTTP_TIMEOUT_MS` by default. */
  tunnelTimeoutMs?: number;
  /** Every refusal and failure but five, value-free: a spent budget's 429, a repeated CONNECT host refusal, a peer lookup's fault after the first in `PROXY_PEER_LOOKUP_REPORT_MS` (each still answered 503), a CONNECT that ends unanswered while it is admitted — its client reset, half-closed before its tunnel opened or sent the hold's mark (`holdConnect`), or the proxy closed; but a client that left while a blind tunnel's floor was pending has that floor's refusal or unresolved name reported —, and a blind tunnel whose admission fails its re-check (`readmitted`): before its 200 the CONNECT ends unanswered, after it the tunnel ends. `err` is the error the client was answered with, or — for a refusal after the lease behind the generic 500 — the refusal's own code. `status` is the HTTP status the refusal answers, or would have answered once the response head was sent — never a relayed one. `target` is a refused CONNECT's authority (`403 PROXY_CONNECT_DENIED`) as `parseConnectTarget` admitted it, cut at `MAX_PROXY_REFUSAL_OPERATION_CHARS`; no other refusal has one. The budget's trip is reported once, with its own error and the 429 the principal gets from then on. */
  onError?: (err: VaultError, status: number, target?: string) => void;
  /** Every request served, once: a brokered one when its lease completes with the status its response began with, a pass-through at its response's head, a blind tunnel at its 200 — never a refusal, and never an intercepted CONNECT, whose tunnel's requests are served each. A hook that throws changes no answer. */
  onServed?: (served: ProxyServed) => void;
  /** A listener's error after its bind (an accept failure), value-free: `INTERNAL_ERROR` naming the address and the errno; without it the error is ignored. */
  onListenerError?: (err: VaultError) => void;
  /** The CA a CONNECT tunnel's TLS is terminated with (`secret://harpoc-ca`); without one, and without `passConnect`, CONNECT answers 501. */
  ca?: ProxyCaOptions;
  /** The hosts outside the CA's names each named agent's CONNECT may reach, as blind TCP tunnels — recorded, bounded per principal, floored against loopback, private and other non-global addresses and the vault host's own (`passFloor`), and ended when the admission ends. */
  passConnect?: readonly PassConnectSpec[];
  /** The uid owning a TCP client's end of its connection, asked only for a CONNECT without `Proxy-Authorization` once a uid is trusted (`trustPeerUid`) — a test's seam; `createPeerUidLookup()` by default. */
  peerUid?: PeerUidLookup;
}

export interface EgressProxy {
  /** Listen on loopback TCP; `host` must be 127.0.0.1, ::1 or localhost. Resolves with the bound port. */
  listenTcp(port: number, host: string): Promise<{ port: number }>;
  /** Listen on a Unix socket (`<runtime-dir>/<consumer>/proxy.sock`), mode 0660, no row of its own; refused on Windows. */
  listenSocket(path: string): Promise<void>;
  /** Listen on a consumer's trusted Unix socket (`<runtime-dir>/<consumer>/proxy-trusted.sock`), mode 0660, then one `server.start` row naming the consumer; a request or a CONNECT outside a tunnel without `Proxy-Authorization` is served as `consumer`, limited to the `secrets` patterns. Refused on Windows, for an empty `secrets` and on a closed proxy — before the ladder and again after the bind, before the row (no file, no row); a `close()` at the listening tick leaves the call unsettled, one after the start row leaves the row and resolves the call, the file removed either way. */
  listenTrustedSocket(path: string, consumer: string, secrets: readonly string[]): Promise<void>;
  /** Serve a CONNECT without `Proxy-Authorization` on the TCP listener as `consumer`, limited to the `secrets` patterns, where the client's end of the connection is `uid`'s; the TCP listener then reads every request field. One `server.start` row naming the consumer, the uid and the TCP listener first; refused off Linux, for an empty `secrets`, on a closed proxy, without a TCP listener and for a uid already trusted (no row). */
  trustPeerUid(uid: number, consumer: string, secrets: readonly string[]): void;
  /** Close every listener and tunnel, destroy every CONNECT still admitted and every refused one its client keeps open, end every in-flight request (its lease completed), remove the socket files. */
  close(): Promise<void>;
}

const CHALLENGE = 'Bearer realm="harpoc"';

/** Every 407 offers both schemes, Basic first: curl's and git's `anyauth` answer a Basic challenge only. */
const PROXY_CHALLENGES: string[] = ['Basic realm="harpoc"', CHALLENGE];

const NO_CA_MESSAGE =
  "CONNECT is not enabled: no proxy CA is enrolled (harpoc proxy ca init, then restart server start --proxy); the plain-HTTP rewrite mode answers http://<proxy>/<host>/<path> and absolute http:// URIs";

interface Refusal {
  status: number;
  error: VaultError;
  headers?: Record<string, string | string[]>;
  /** What `onError` receives instead of `error` — a post-lease refusal behind the generic 500. */
  reported?: VaultError;
  /** What `onError` receives as its third argument — a refused CONNECT host's authority. */
  target?: string;
  /** Not handed to `onError`. */
  silent?: true;
}

function internalProxyError(): VaultError {
  return new VaultError(ErrorCode.INTERNAL_ERROR, "Internal proxy error");
}

const BUDGET_OPERATION = "proxy refusal budget";
const BUDGET_EXCEEDED = "Proxy refusal budget exceeded";
const PASS_LIMITED = "Rate limit exceeded for traffic without a secret";

function refusesConsumer(err: unknown): boolean {
  return err instanceof VaultError && statusOf(err) < 500 && err.code !== ErrorCode.INVALID_INPUT;
}

/** A refusal's `retry-after`, where its error carries `retry_after_ms`: whole seconds, rounded up, at least 1. */
function retryAfter(error: VaultError): Pick<Refusal, "headers"> {
  const seconds = retryAfterSeconds(error);
  return seconds === undefined ? {} : { headers: { "retry-after": String(seconds) } };
}

/** A spent budget's 429, unreported; `retry-after` the seconds to its window's end. */
function budgetExceeded(remainingMs: number): Refusal {
  const error = new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, BUDGET_EXCEEDED, {
    retry_after_ms: remainingMs,
  });
  return { status: error.statusCode, error, silent: true, ...retryAfter(error) };
}

const TCP_LABEL = "Egress proxy";
const SOCKET_LABEL = "Egress proxy socket";

/** The agent socket's `bindRefusal` (core), mirrored: a ladder, bind or mode errno as a code, never node's text. */
function socketRefusal(err: unknown, path: string): VaultError {
  if (err instanceof VaultError) return err;
  if (errnoOf(err) === "EADDRINUSE") {
    return VaultError.invalidInput(`${SOCKET_LABEL}: another process is listening on ${path}`);
  }
  return VaultError.invalidInput(
    `${SOCKET_LABEL}: cannot listen on ${path} (${errnoOf(err) ?? "unknown error"})`,
  );
}

function closedRefusal(path: string): VaultError {
  return VaultError.invalidInput(`${SOCKET_LABEL}: the proxy is closed: ${path}`);
}

function tcpAddress(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${String(port)}` : `${host}:${String(port)}`;
}

function tcpRefusal(err: unknown, host: string, port: number): VaultError {
  if (err instanceof VaultError) return err;
  const errno = errnoOf(err);
  const address = tcpAddress(host, port);
  const message =
    errno === "EADDRINUSE"
      ? `${TCP_LABEL}: another process is listening on ${address} (EADDRINUSE)`
      : `${TCP_LABEL}: cannot listen on ${address} (${errno ?? "unknown error"})`;
  return new VaultError(
    ErrorCode.INVALID_INPUT,
    message,
    errno === undefined ? undefined : { errno },
  );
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

type Authenticated = TokenAuthenticated | ConsumerAuthenticated;

/** What the proxy carries without a secret: its caller and its `proxy.pass` operation. */
interface Pass {
  caller: CallerContext;
  operation: string;
}

/** REST's remap: a sealed vault is a temporarily unavailable service (`error-handler.ts`). */
function statusOf(err: VaultError): number {
  return err.code === ErrorCode.VAULT_LOCKED ? 503 : err.statusCode;
}

function peerOf(req: IncomingMessage): string | undefined {
  const address = req.socket.remoteAddress;
  return address ? normalizeSocketPeer(address) : undefined;
}

function hasBody(req: IncomingMessage): boolean {
  return (
    req.headers["content-length"] !== undefined || req.headers["transfer-encoding"] !== undefined
  );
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

type ListenTarget = { port: number; host: string } | { path: string };

function listen(server: Server, target: ListenTarget, onFailure: (err: unknown) => void) {
  return new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(target, () => {
      server.removeListener("error", reject);
      server.on("error", onFailure);
      resolve();
    });
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise<void>((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

export function createEgressProxy(options: EgressProxyOptions): EgressProxy {
  const { engine, onError, onServed, onListenerError } = options;
  const limiter = options.rateLimiter ?? new RateLimiter();
  const budget =
    options.refusalBudget ??
    new RefusalBudget(RATE_LIMIT_PROXY_REFUSALS, RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS);
  const timeoutMs = options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const bodyIdleTimeoutMs = options.bodyIdleTimeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const tunnelTimeoutMs = options.tunnelTimeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const servers = new Set<Server>();
  const socketPaths = new Set<string>();
  const dispatchers = new Set<Agent>();
  const inFlight = new Set<Promise<void>>();
  const caHosts = options.ca?.hosts;
  const leaves: LeafCache | null =
    options.ca === undefined ? null : createLeafCache({ ca: options.ca });
  const tunnels = createTunnelHost((req, res) => track(req, res), tunnelTimeoutMs);
  const passSpecs = options.passConnect ?? [];
  const passTunnels = createPassTunnels();
  const peerUid = options.peerUid ?? createPeerUidLookup();
  const trustedUids = new Map<number, TrustedConsumer>();
  const tcpListeners: { server: Server; port: number; host: string }[] = [];
  /** CONNECT sockets whose admission is pending: `close()` destroys them. */
  const admitting = new Set<Socket>();
  /** Refused CONNECT sockets until they close: `close()` destroys them. */
  const refusedConnects = new Set<Socket>();
  let lookupReportedAt: number | undefined;
  let closed = false;

  function report(err: VaultError, status: number, target?: string): void {
    try {
      onError?.(err, status, target);
    } catch {
      /* a throwing hook changes no answer */
    }
  }

  /** A served request to `onServed`, its principal and tokenless mark the caller's. */
  function journal(
    caller: CallerContext,
    served: Pick<ProxyServed, "method" | "target" | "status" | "handle">,
  ): void {
    if (onServed === undefined) return;
    try {
      onServed({
        ...served,
        principal: agentNameSchema.safeParse(caller.principal_id).success
          ? caller.principal_id
          : undefined,
        tokenless: caller.tokenless === true,
      });
    } catch {
      /* a throwing hook changes no answer */
    }
  }

  function refuse(res: ServerResponse, refusal: Refusal): void {
    if (refusal.silent !== true) report(refusal.reported ?? refusal.error, refusal.status);
    if (res.headersSent) {
      res.destroy();
      return;
    }
    const body = JSON.stringify({ error: refusal.error.code, message: refusal.error.message });
    res.writeHead(refusal.status, {
      ...refusal.headers,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
    });
    res.end(body);
  }

  function charge(caller: CallerContext): void {
    if (!budget.charge(refusalBudgetKey(caller))) return;
    engine.auditProxyRefusal(caller, BUDGET_OPERATION, ErrorCode.RATE_LIMIT_EXCEEDED);
    const trip = new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, BUDGET_EXCEEDED);
    report(trip, trip.statusCode);
  }

  /** The refusal's `access.denied` row, then its charge; a row that cannot be written answers in its place. */
  function audited(caller: CallerContext, operation: string, refusal: Refusal): Refusal {
    try {
      engine.auditProxyRefusal(caller, operation, refusal.error.code);
      charge(caller);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return { status: statusOf(err), error: err };
    }
    return refusal;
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
    if (header === undefined) {
      return {
        status: 407,
        error: new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"),
        headers: { "proxy-authenticate": PROXY_CHALLENGES },
      };
    }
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
   * Who a request or a CONNECT outside a tunnel is — one admission for both.
   * A `Proxy-Authorization` header present, in any state, is authenticated as
   * on every listener: a malformed or refused one never falls back. Without
   * one, a trusted socket's caller is its consumer, and a CONNECT on the TCP
   * listener (`connect`, its socket) is the consumer whose trusted uid owns
   * the client's end of the connection; anyone else is `407`.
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
      }
    }
    return authenticate(req);
  }

  /** Who a request inside a tunnel is: a token's tunnel verifies its token again, a tokenless one's request is its consumer's. */
  function tunnelled(tunnel: Tunnel): Authenticated | Refusal {
    return tunnel.token === undefined ? served(tunnel.trusted) : verify(tunnel.token, tunnel.peer);
  }

  /**
   * The engine's gate on a request served without a token: a refusal of the
   * consumer is answered after its `access.denied` row and charge, a sealed
   * vault `503` without either.
   */
  function gate(caller: CallerContext, operation: string): Refusal | undefined {
    try {
      engine.assertProxyConsumer(caller);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      if (err.code === ErrorCode.VAULT_LOCKED) return { status: statusOf(err), error: err };
      return audited(caller, operation, { status: statusOf(err), error: err });
    }
    return undefined;
  }

  /**
   * The principal's pass bucket in the handles' limiter, under a key no handle
   * can spell: a refusal is its reported `429` with `retry-after`, no row and
   * no charge, in the proxy's own words — the limiter's speak of a secret.
   */
  function passLimited(caller: CallerContext): Refusal | undefined {
    try {
      limiter.checkSecret(`pass ${refusalBudgetKey(caller)}`, true);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      const error =
        err.code === ErrorCode.RATE_LIMIT_EXCEEDED
          ? new VaultError(err.code, PASS_LIMITED, err.details)
          : err;
      return { status: statusOf(error), error, ...retryAfter(error) };
    }
    return undefined;
  }

  /** The `proxy.pass` row, failed with `error`; a row that cannot be written answers in its place. */
  function passRecorded(pass: Pass, error?: ErrorCode): Refusal | undefined {
    try {
      engine.auditProxyPass(pass.caller, pass.operation, error);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return { status: statusOf(err), error: err };
    }
    return undefined;
  }

  /**
   * A pass the target's validation refused: the floor's `SSRF_BLOCKED` keeps
   * its `access.denied` row and charge, any other code leaves a failed
   * `proxy.pass` row — an unresolved name went through the vault's resolver.
   */
  function passRefused(pass: Pass, refusal: Refusal): Refusal {
    if (refusal.error.code === ErrorCode.SSRF_BLOCKED) {
      return audited(pass.caller, pass.operation, refusal);
    }
    return passRecorded(pass, refusal.error.code) ?? refusal;
  }

  /**
   * Which side ended a relayed body, read once the relay has failed: the first
   * of the upstream body's `error` and the response's `close` before it
   * finished decides. The upstream's error is answered only when it came first
   * and the proxy was not closing; a client's hang-up, `close()` and a relay
   * neither event ended answer `null`.
   */
  function watchCut(body: Readable, res: ServerResponse): () => { error: unknown } | null {
    let first: { error: unknown } | null | undefined;
    body.once("error", (error: unknown) => {
      if (first === undefined) first = closed ? null : { error };
    });
    res.once("close", () => {
      if (first === undefined && !res.writableFinished) first = null;
    });
    return () => first ?? null;
  }

  /**
   * Validate, forward, relay. `needles` is set on a brokered request: the body
   * runs through the redactor and every response field is redacted. A brokered
   * request goes upstream to `brokered.url` (the credential in place), while a
   * `Location` is mapped against `target`, the client's own URL. The outcome is
   * what the lease's `complete` records; a pass-through ignores it and hands
   * `pass`: its `proxy.pass` row is written between the validation and the
   * upstream call, a refused validation is answered through `passRefused`, and
   * its response's head is served to `onServed`. Once `close()` began nothing
   * goes upstream and a pass writes no row; a brokered request's refused
   * validation keeps its code for the lease's row. A body the upstream cuts after
   * the head (`watchCut`) is reported once, a 502 `PROXY_UPSTREAM_FAILED`, and
   * its outcome carries that code beside the relayed status.
   */
  async function exchange(
    req: IncomingMessage,
    res: ServerResponse,
    target: ParsedTarget,
    headers: ProxyHeaders,
    brokered: { url: URL; caPem?: string; needles: Uint8Array[] } | null,
    pass?: Pass,
  ): Promise<ProxyOutcome> {
    const needles = brokered?.needles ?? null;
    const scrub = (err: VaultError): VaultError =>
      needles === null
        ? err
        : new VaultError(err.code, redactText(err.message, needles, "utf8").text);

    let resolvedAddresses: string[] | undefined;
    let invalid: VaultError | undefined;
    try {
      resolvedAddresses = (await validateUrl(target.url.origin)).resolvedAddresses;
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      invalid = err;
    }
    if (closed && (pass !== undefined || invalid === undefined)) {
      const failure = VaultError.proxyUpstreamFailed(target.url.origin);
      refuse(res, { status: failure.statusCode, error: scrub(failure) });
      return { error: ErrorCode.PROXY_UPSTREAM_FAILED };
    }
    if (invalid !== undefined) {
      const refusal: Refusal = { status: statusOf(invalid), error: scrub(invalid) };
      refuse(res, pass === undefined ? refusal : passRefused(pass, refusal));
      return { error: invalid.code };
    }
    const unrecorded = pass === undefined ? undefined : passRecorded(pass);
    if (unrecorded !== undefined) {
      refuse(res, unrecorded);
      return { error: unrecorded.error.code };
    }

    let upstream: Awaited<ReturnType<typeof forwardUpstream>>;
    try {
      upstream = await forwardUpstream({
        url: brokered?.url ?? target.url,
        method: req.method ?? "GET",
        headers,
        body: hasBody(req) ? req : null,
        ...(resolvedAddresses === undefined ? {} : { resolvedAddresses }),
        ...(brokered?.caPem === undefined ? {} : { caPem: brokered.caPem }),
        timeoutMs,
        bodyIdleTimeoutMs,
        dispatchers,
      });
    } catch (err) {
      // undici's own text never leaves: the factory names the origin and a fixed
      // class keyed on the error's code.
      const failure = VaultError.proxyUpstreamFailed(target.url.origin, failureClass(err));
      refuse(res, { status: failure.statusCode, error: scrub(failure) });
      return { error: ErrorCode.PROXY_UPSTREAM_FAILED };
    }

    const transform = needles === null ? null : createRedactingTransform(needles);
    try {
      const relayed = relayResponseHeaders(upstream.headers, target, needles);
      // A body that disagrees with a relayed Content-Length errors instead of
      // desyncing a kept-alive connection.
      res.strictContentLength = true;
      res.writeHead(upstream.statusCode, relayed.headers);
      // The status reaches the client now, not when the redactor first releases
      // bytes (it holds back up to the longest needle's length − 1).
      res.flushHeaders();
      if (pass !== undefined) {
        journal(pass.caller, {
          method: req.method ?? "GET",
          target: target.url.origin,
          status: upstream.statusCode,
        });
      }
      const cutByUpstream = watchCut(upstream.body, res);
      let cut: { error: unknown } | null = null;
      try {
        if (transform === null) await pipeline(upstream.body, res);
        else await pipeline(upstream.body, transform, res);
      } catch {
        cut = cutByUpstream();
        res.destroy();
      }
      const status = upstream.statusCode;
      const sanitized = relayed.changed || transform?.changed === true;
      if (cut === null) return { status, sanitized };
      const failure = VaultError.proxyUpstreamFailed(target.url.origin, failureClass(cut.error));
      report(scrub(failure), failure.statusCode);
      return { status, error: ErrorCode.PROXY_UPSTREAM_FAILED, sanitized };
    } finally {
      await upstream.release();
    }
  }

  async function broker(
    req: IncomingMessage,
    res: ServerResponse,
    target: ParsedTarget,
    match: PlaceholderMatch,
    auth: Authenticated,
  ): Promise<void> {
    const { placeholder } = match;
    const { project, name } = parseHandle(placeholder.handle);
    const judged: ProxyTarget = {
      method: req.method ?? "GET",
      origin: target.url.origin,
      path: target.url.pathname,
      ...(target.plain === undefined ? {} : { plainOrigin: target.plain.origin }),
    };
    let lease: ProxyLease;
    try {
      // Token scope is the interface's (the per-secret name scope stays
      // checkTokenScope's); the refusal's access.denied row first.
      const refused = (reason: ScopeRefusalReason): void => {
        engine.auditScopeRefusal(
          auth.caller,
          `${judged.method} ${judged.origin}${judged.path}`,
          reason,
        );
        charge(auth.caller);
      };
      if (auth.token !== undefined) {
        checkTokenScope(auth.token, "use", project, name, refused);
      } else {
        const reason = tokenScopeRefusal(auth.caller, project, name);
        if (reason !== undefined) {
          refused(reason);
          throw VaultError.accessDenied("The trusted socket does not serve this secret");
        }
      }
      limiter.checkSecret(placeholder.handle, true);
      lease = await engine
        .resolveForProxy(placeholder.handle, auth.caller, judged)
        .catch((err: unknown) => {
          if (refusesConsumer(err)) charge(auth.caller);
          throw err;
        });
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      refuse(res, { status: statusOf(err), error: err, ...retryAfter(err) });
      return;
    }

    let completed = false;
    const complete = (outcome: ProxyOutcome): void => {
      if (completed) return;
      completed = true;
      lease.complete(outcome);
    };
    let needles: Uint8Array[] = [];
    try {
      let served = target;
      if (lease.plainHttp === true) {
        if (target.plain === undefined) {
          throw VaultError.internalError(
            "the lease names a plain reading the request does not have",
          );
        }
        if (lease.caPem !== undefined) {
          throw VaultError.internalError("the lease names a plain reading beside a pinned CA");
        }
        served = { url: target.plain, form: target.form };
      }
      const swapped = swapCredential(
        { headers: req.headers, url: served.url },
        match.placement,
        lease.value,
      );
      needles = swapped.needles;
      lease.value.fill(0);
      const headers = upstreamRequestHeaders(swapped.headers);
      headers["accept-encoding"] = "identity";
      const outcome = await exchange(req, res, served, headers, {
        url: swapped.url,
        ...(lease.caPem === undefined ? {} : { caPem: lease.caPem }),
        needles,
      });
      complete(outcome);
      if ("status" in outcome) {
        journal(auth.caller, {
          method: judged.method,
          target: served.url.origin,
          status: outcome.status,
          handle: placeholder.handle,
        });
      }
    } catch (err) {
      if (!(err instanceof VaultError)) {
        complete({ error: ErrorCode.INTERNAL_ERROR });
        throw err;
      }
      // Its code reaches the row and onError; the client gets the generic 500 —
      // a descriptive code would disclose a property of the secret.
      complete({ error: err.code });
      const secret = needles.length > 0 ? needles : [lease.value];
      refuse(res, {
        status: 500,
        error: internalProxyError(),
        reported: new VaultError(err.code, redactText(err.message, secret, "utf8").text),
      });
    } finally {
      lease.value.fill(0);
      for (const needle of needles) needle.fill(0);
    }
  }

  async function serve(
    req: IncomingMessage,
    res: ServerResponse,
    trusted?: TrustedConsumer,
  ): Promise<void> {
    const tunnel = tunnels.tunnelOf(req);
    // Inside a tunnel the CONNECT's token is verified again for every request:
    // an expiry or a revocation mid-tunnel answers this request and ends the tunnel.
    const auth = tunnel === undefined ? await admit(req, trusted) : tunnelled(tunnel);
    if ("error" in auth) {
      if (tunnel !== undefined) res.shouldKeepAlive = false;
      return refuse(res, auth);
    }
    const key = refusalBudgetKey(auth.caller);
    if (budget.spent(key)) return refuse(res, budgetExceeded(budget.remainingMs(key)));

    const parsed =
      tunnel === undefined ? parseTarget(req.url ?? "") : tunnelTarget(req.url ?? "", tunnel);
    if (!parsed.ok) {
      return refuse(res, { status: 400, error: VaultError.invalidInput(parsed.message) });
    }
    const operation = `${req.method ?? "GET"} ${parsed.target.url.origin}`;
    if (auth.token === undefined) {
      const refusal = gate(auth.caller, operation);
      if (refusal !== undefined) return refuse(res, refusal);
    }
    // The placeholder scan reads node's req.headers (never headersDistinct) and skips
    // the fields that never go upstream.
    const scan = findPlaceholder(req.headers, parsed.target.url);
    if (scan.outcome === "multiple") {
      const refusal = VaultError.proxyMultiplePlaceholders(parsed.target.url.origin);
      return refuse(
        res,
        audited(auth.caller, operation, { status: refusal.statusCode, error: refusal }),
      );
    }
    if (scan.outcome === "none") {
      // No placeholder: pass-through — no lease, the client's own
      // Accept-Encoding, the principal's pass bucket, the SSRF floor still
      // underneath, then its one row.
      const limited = passLimited(auth.caller);
      if (limited !== undefined) return refuse(res, limited);
      await exchange(req, res, parsed.target, upstreamRequestHeaders(req.headers), null, {
        caller: auth.caller,
        operation,
      });
      return;
    }
    await broker(req, res, parsed.target, scan.match, auth);
  }

  function track(req: IncomingMessage, res: ServerResponse, trusted?: TrustedConsumer): void {
    const handled = serve(req, res, trusted).catch(() => {
      refuse(res, { status: 500, error: internalProxyError() });
    });
    inFlight.add(handled);
    const settled = (): void => {
      inFlight.delete(handled);
    };
    void handled.then(settled, settled);
  }

  function refuseConnect(socket: Socket, refusal: Refusal): void {
    if (refusal.silent !== true) {
      report(refusal.reported ?? refusal.error, refusal.status, refusal.target);
    }
    const headers = Object.entries(refusal.headers ?? {}).flatMap(([name, value]) =>
      (Array.isArray(value) ? value : [value]).map((entry): [string, string] => [name, entry]),
    );
    if (!socket.destroyed) {
      refusedConnects.add(socket);
      socket.once("close", () => refusedConnects.delete(socket));
    }
    socket.end(connectReply(refusal.status, refusal.error, headers));
  }

  /**
   * `CONNECT <host>:<port>`: the admission (`admit`; on the TCP listener a
   * CONNECT without `Proxy-Authorization` by its peer's trusted uid) → the
   * refusal budget → the target → for a tokenless caller the engine's gate →
   * the CA's hosts → the host's leaf → `200` and the TLS tunnel, whose
   * requests the ladder serves with the target fixed to the tunnel's origin;
   * a host outside the CA's names that the caller's spec admits is a blind
   * tunnel instead (`blindTunnel`). Without a CA and without a spec CONNECT
   * answers 501 before authentication. While it is admitted the client's
   * bytes are held (`holdConnect`) and handed to the tunnel first; a client
   * that reset or half-closed meanwhile gets no tunnel, and one that sent the
   * hold's mark is closed there unanswered. Every refusal precedes the 200 and
   * ends the proxy's side of the connection; `close()` destroys one whose
   * client keeps its own end open.
   */
  function onConnect(
    req: IncomingMessage,
    socket: Socket,
    head: Buffer,
    trusted: TrustedConsumer | undefined,
    tcp: boolean,
  ): void {
    // The CONNECT socket is detached from the HTTP server: an unhandled reset would end the process.
    socket.on("error", () => socket.destroy());
    if (closed) {
      socket.destroy();
      return;
    }
    const ca = caHosts === undefined || leaves === null ? undefined : { hosts: caHosts, leaves };
    if (ca === undefined && passSpecs.length === 0) {
      return refuseConnect(socket, {
        status: 501,
        error: VaultError.invalidInput(NO_CA_MESSAGE),
      });
    }
    const held = holdConnect(socket, head);
    admitting.add(socket);
    void tunnelAdmitted(req, socket, held, { trusted, tcp, ca }).finally(() =>
      admitting.delete(socket),
    );
  }

  async function tunnelAdmitted(
    req: IncomingMessage,
    socket: Socket,
    held: HeldConnect,
    listener: {
      trusted: TrustedConsumer | undefined;
      tcp: boolean;
      ca: { hosts: readonly string[]; leaves: LeafCache } | undefined;
    },
  ): Promise<void> {
    const refused = (refusal: Refusal): void => {
      held.drop();
      refuseConnect(socket, refusal);
    };
    try {
      const auth = await admit(req, listener.trusted, listener.tcp ? socket : undefined);
      if (closed || socket.destroyed) {
        socket.destroy();
        return;
      }
      if ("error" in auth) return refused(auth);
      const key = refusalBudgetKey(auth.caller);
      if (budget.spent(key)) return refused(budgetExceeded(budget.remainingMs(key)));
      const target = parseConnectTarget(req.url ?? "");
      if (!target.ok) {
        return refused({ status: 400, error: VaultError.invalidInput(target.message) });
      }
      if (auth.token === undefined) {
        const refusal = gate(auth.caller, `CONNECT ${target.authority}`);
        if (refusal !== undefined) return refused(refusal);
      }
      const tunnel: Tunnel = {
        authority: target.authority,
        host: target.host,
        port: target.port,
        peer: socket.remoteAddress ? normalizeSocketPeer(socket.remoteAddress) : undefined,
        ...(auth.token === undefined ? { trusted: auth.trusted } : { token: auth.raw }),
      };
      if (listener.ca === undefined || !hostPermitted({ hosts: listener.ca.hosts }, target.host)) {
        const url = passConnectTarget(passSpecs, auth.caller, target.authority, target.port);
        if (url !== undefined) {
          await blindTunnel(socket, held, auth.caller, tunnel, url);
          return;
        }
        const error = VaultError.proxyConnectDenied(target.host, target.port);
        const refusal: Refusal = {
          status: error.statusCode,
          error,
          target: target.authority.slice(0, MAX_PROXY_REFUSAL_OPERATION_CHARS),
        };
        if (budget.refused(key, target.authority)) return refused({ ...refusal, silent: true });
        const answer = audited(auth.caller, `CONNECT ${target.authority}`, refusal);
        if (answer === refusal) budget.remember(key, target.authority);
        return refused(answer);
      }
      const context = listener.ca.leaves.contextFor(target.host);
      if (socket.readableEnded) {
        socket.destroy();
        return;
      }
      tunnels.open(socket, held.release(), tunnel, context);
    } catch (err) {
      // An expired CA refuses every leaf: the admitted caller gets CERT_EXPIRED and its status.
      if (err instanceof VaultError) return refused({ status: statusOf(err), error: err });
      return refused({ status: 500, error: internalProxyError() });
    }
  }

  /**
   * A blind tunnel to a host outside the CA's names that the caller's spec
   * admits: the principal's pass bucket → its cap of open blind tunnels → the
   * floor → the `proxy.pass` row → one TCP connection, to the address the
   * floor validated, within `timeoutMs` (else 502) → `200`, served to
   * `onServed`, and bytes both ways, the held ones first. A client that reset
   * or half-closed while the floor or the connection was pending gets no
   * tunnel and no row after it was seen; the pending connection is destroyed.
   * Once `close()` began the floor's outcome writes no row either.
   */
  async function blindTunnel(
    socket: Socket,
    held: HeldConnect,
    caller: CallerContext,
    tunnel: Tunnel,
    url: URL,
  ): Promise<void> {
    const admittedAt = performance.now();
    const refused = (refusal: Refusal): void => {
      held.drop();
      refuseConnect(socket, refusal);
    };
    const gone = (): boolean => closed || socket.destroyed || socket.readableEnded;
    const limited = passLimited(caller);
    if (limited !== undefined) return refused(limited);
    const slot = passTunnels.reserve(refusalBudgetKey(caller));
    if (slot === undefined) {
      const error = passTunnelLimit();
      return refused({ status: error.statusCode, error, ...retryAfter(error) });
    }
    let opened = false;
    try {
      const pass: Pass = { caller, operation: `CONNECT ${tunnel.authority}` };
      let address: string | VaultError;
      try {
        address = await passFloor(url);
      } catch (err) {
        if (!(err instanceof VaultError)) throw err;
        address = err;
      }
      if (closed) {
        socket.destroy();
        return;
      }
      if (address instanceof VaultError) {
        return refused(passRefused(pass, { status: statusOf(address), error: address }));
      }
      if (gone()) {
        socket.destroy();
        return;
      }
      const unrecorded = passRecorded(pass);
      if (unrecorded !== undefined) return refused(unrecorded);
      const dial = await dialPass(address, tunnel.port, timeoutMs, socket);
      if ("failed" in dial) {
        const failure = VaultError.proxyUpstreamFailed(url.origin, dial.failed);
        return refused({ status: failure.statusCode, error: failure });
      }
      if ("gone" in dial || gone()) {
        if ("upstream" in dial) dial.upstream.destroy();
        socket.destroy();
        return;
      }
      passTunnels.open(socket, held.release(), dial.upstream, slot, admittedAt, () =>
        readmitted(tunnel),
      );
      opened = true;
      // `open` destroys the client instead of its 200 where the admission fails its re-check.
      if (!socket.destroyed) {
        journal(caller, { method: "CONNECT", target: tunnel.authority, status: 200 });
      }
    } finally {
      if (!opened) slot.free();
    }
  }

  /** A blind tunnel's admission checked again: its token verified, or its consumer through the engine's gate, with no row; any throw refuses. */
  function readmitted(tunnel: Tunnel): boolean {
    try {
      const auth = tunnelled(tunnel);
      if ("error" in auth) return false;
      if (auth.token === undefined) engine.assertProxyConsumer(auth.caller);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * A trusted server, and the TCP listener once a uid is trusted, read every
   * request field (no `maxHeadersCount` cap), so a `Proxy-Authorization` past
   * node's default cap is judged, never dropped and the request taken for a
   * header-less one.
   */
  function newServer(trusted?: TrustedConsumer, tcp = false): Server {
    const server = createServer((req, res) => track(req, res, trusted));
    if (trusted !== undefined || (tcp && trustedUids.size > 0)) server.maxHeadersCount = 0;
    server.on("connect", (req: IncomingMessage, socket: Socket, head: Buffer) =>
      onConnect(req, socket, head, trusted, tcp),
    );
    servers.add(server);
    return server;
  }

  async function startListener(
    server: Server,
    target: ListenTarget,
    consumer?: string,
  ): Promise<void> {
    let boundPort = "port" in target ? target.port : 0;
    const failed = (err: unknown): void => {
      if (onListenerError === undefined) return;
      const errno = errnoOf(err);
      const where =
        "path" in target
          ? `${SOCKET_LABEL}: the listener on ${target.path}`
          : `${TCP_LABEL}: the listener on ${tcpAddress(target.host, boundPort)}`;
      const failure = new VaultError(
        ErrorCode.INTERNAL_ERROR,
        `${where} failed (${errno ?? "unknown error"})`,
        errno === undefined ? undefined : { errno },
      );
      onListenerError(failure);
    };
    try {
      await listen(server, target, failed);
    } catch (err) {
      servers.delete(server);
      throw "path" in target ? err : tcpRefusal(err, target.host, target.port);
    }
    try {
      if ("path" in target) {
        if (consumer !== undefined && closed) throw closedRefusal(target.path);
        chmodSync(target.path, 0o660);
        // A proxy.sock rides the TCP listener's row pair, with no row of its own;
        // a trusted socket has a pair of its own, naming its consumer.
        if (consumer === undefined) return;
        engine.auditServerStart({ transport: "proxy", tokenless: true, consumer });
        return;
      }
      boundPort = (server.address() as AddressInfo).port;
      // The proxy's one server.start row, after the bind (rest-api server.ts);
      // an unwritable row undoes the bind — no record, no listener.
      engine.auditServerStart({
        transport: "proxy",
        tokenless: false,
        port: boundPort,
        host: target.host,
      });
    } catch (err) {
      servers.delete(server);
      await closeServer(server);
      if ("path" in target) rmSync(target.path, { force: true });
      throw err;
    }
  }

  async function listenUnixSocket(path: string, trusted?: TrustedConsumer): Promise<void> {
    if (process.platform === "win32") {
      throw VaultError.invalidInput(
        `${SOCKET_LABEL}: not supported on Windows (no socket directory mode to rely on): ${path}`,
      );
    }
    if (trusted !== undefined) {
      if (trusted.secrets.length === 0) {
        throw VaultError.invalidInput(
          `${SOCKET_LABEL}: a trusted socket needs at least one secret-name pattern: ${path}`,
        );
      }
      if (closed) throw closedRefusal(path);
    }
    try {
      await prepareUnixSocketPath(path, SOCKET_LABEL);
      await startListener(newServer(trusted), { path }, trusted?.consumer);
    } catch (err) {
      throw socketRefusal(err, path);
    }
    socketPaths.add(path);
  }

  return {
    async listenTcp(port: number, host: string): Promise<{ port: number }> {
      const bindHost = host.trim().toLowerCase();
      if (!isLoopbackBindHost(bindHost)) {
        throw VaultError.invalidInput(
          `Egress proxy: the TCP listener binds loopback only (127.0.0.1, ::1 or localhost), not ${JSON.stringify(host)}`,
        );
      }
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw VaultError.invalidInput(`Egress proxy: port ${String(port)} is not 0-65535`);
      }
      const server = newServer(undefined, true);
      await startListener(server, { port, host: bindHost });
      const bound = (server.address() as AddressInfo).port;
      tcpListeners.push({ server, port: bound, host: bindHost });
      return { port: bound };
    },

    async listenSocket(path: string): Promise<void> {
      await listenUnixSocket(path);
    },

    async listenTrustedSocket(
      path: string,
      consumer: string,
      secrets: readonly string[],
    ): Promise<void> {
      await listenUnixSocket(path, { consumer, secrets: [...secrets] });
    },

    trustPeerUid(uid: number, consumer: string, secrets: readonly string[]): void {
      const named = `uid ${String(uid)}`;
      if (process.platform !== "linux") {
        throw VaultError.invalidInput(
          `${TCP_LABEL}: a trusted uid is not supported on ${process.platform} (the peer's uid is read from Linux's /proc/net/tcp): ${named}`,
        );
      }
      if (secrets.length === 0) {
        throw VaultError.invalidInput(
          `${TCP_LABEL}: a trusted uid needs at least one secret-name pattern: ${named}`,
        );
      }
      if (closed) throw VaultError.invalidInput(`${TCP_LABEL}: the proxy is closed: ${named}`);
      const tcp = tcpListeners[0];
      if (tcp === undefined) {
        throw VaultError.invalidInput(
          `${TCP_LABEL}: a trusted uid needs the TCP listener: ${named}`,
        );
      }
      if (trustedUids.has(uid)) {
        throw VaultError.invalidInput(`${TCP_LABEL}: ${named} is already trusted`);
      }
      engine.auditServerStart({
        transport: "proxy",
        tokenless: true,
        consumer,
        uid,
        port: tcp.port,
        host: tcp.host,
      });
      for (const listener of tcpListeners) listener.server.maxHeadersCount = 0;
      trustedUids.set(uid, { consumer, secrets: [...secrets] });
    },

    async close(): Promise<void> {
      closed = true;
      // The tunnels first: their in-flight requests then settle with the rest.
      tunnels.close();
      passTunnels.close();
      for (const socket of admitting) socket.destroy();
      for (const socket of refusedConnects) socket.destroy();
      leaves?.clear();
      const destroying = [...dispatchers].map((dispatcher) => dispatcher.destroy());
      dispatchers.clear();
      const closing = [...servers].map((server) => closeServer(server));
      servers.clear();
      // Every in-flight request settles — its lease completed — before close()
      // resolves: the CLI destroys the engine right after (RA).
      await Promise.all([...destroying, ...closing, ...inFlight]);
      for (const path of socketPaths) rmSync(path, { force: true });
      socketPaths.clear();
    },
  };
}
