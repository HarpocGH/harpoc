import { chmodSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { TlsWitness, loopbackBindAddress, prepareUnixSocketPath, validateUrl } from "@harpoc/core";
import type { LoopbackBind, ProxyLease, ProxyOutcome } from "@harpoc/core";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  ErrorCode,
  PROXY_REFUSED_CONNECT_LINGER_MS,
  RATE_LIMIT_PROXY_REFUSALS,
  RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS,
  RateLimiter,
  TokenPrincipalType,
  VaultError,
  checkTokenScope,
  errnoOf,
  isLoopbackBindHost,
  parseHandle,
  pickKeptResponseHeaders,
  tokenScopeRefusal,
} from "@harpoc/shared";
import type { CallerContext, ScopeRefusalReason } from "@harpoc/shared";
import type { Agent } from "undici";
import { TOKEN_ENDS, createAdmission } from "./admission.js";
import type { Authenticated } from "./admission.js";
import { assertClassicalAgents, assertClassicalPrimary, createLeafCache } from "./ca.js";
import type { LeafCache, ProxyCaOptions, ProxyClassicalOptions } from "./ca.js";
import {
  connectReply,
  createTunnelHost,
  holdConnect,
  isConnectHost,
  tunnelTarget,
} from "./connect.js";
import type { TrustedConsumer } from "./connect.js";
import { createConnectPath } from "./connect-path.js";
import { createConnectSlots } from "./connect-slots.js";
import {
  assertOneSpecPerAgent,
  assertPassConnectDeny,
  assertPassConnectLimits,
  assertPassConnectPq,
  passConnectDenies,
  passConnectEntryText,
  passConnectSpec,
  withoutTrailingDots,
} from "./pass-connect.js";
import type { PassConnectSpec } from "./pass-connect.js";
import { createPassTunnels } from "./pass-tunnel.js";
import { createPeerUidLookup } from "./peer-uid.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { findPlaceholder } from "./placeholder.js";
import type { PlaceholderMatch } from "./placeholder.js";
import { OWN_OPERATION, checkTarget, isOwnRequestLine, parseOwnRequest } from "./proxy-own.js";
import {
  BUDGET_EXCEEDED,
  PLAIN_HTTP_MODE,
  agentPrincipal,
  budgetExceeded,
  internalProxyError,
  limiterRefusal,
  reportedCaller,
  reportedText,
  reportedWay,
  reportedWith,
  retryAfter,
  statusOf,
} from "./proxy-refusal.js";
import type { Refusal } from "./proxy-refusal.js";
import type { Pass, ProxyEngine, ProxyReported, ProxyServed } from "./proxy-types.js";
import { createRedactingTransform } from "./redact.js";
import type { RedactingTransform } from "./redact.js";
import { RefusalBudget, refusalBudgetKey } from "./refusal-budget.js";
import { swapCredential } from "./swap.js";
import {
  failureClass,
  forwardUpstream,
  judgedTarget,
  parseTarget,
  redactText,
  relayResponseHeaders,
  upstreamRequestHeaders,
} from "./upstream.js";
import type { ParsedTarget, ProxyHeaders } from "./upstream.js";

export type { Pass, ProxyEngine, ProxyLimit, ProxyReported, ProxyServed } from "./proxy-types.js";

export interface EgressProxyOptions {
  engine: ProxyEngine;
  /** The per-handle bucket of brokered requests and the per-principal pass bucket — but for an agent whose `passConnect` spec gives `rate`, a limiter of that spec's own; `RATE_LIMIT_USE_SECRET` per minute each by default. The own requests' bucket of a principal and handle draws on it without the use flag: `RATE_LIMIT_PER_SECRET` per minute by default. */
  rateLimiter?: Pick<RateLimiter, "checkSecret">;
  /** The per-principal budget of refusals that leave a row; `RATE_LIMIT_PROXY_REFUSALS` per `RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS` by default. */
  refusalBudget?: RefusalBudget;
  /** Upstream connect budget and response-head budget, each — a blind tunnel's connect included; `DEFAULT_HTTP_TIMEOUT_MS` by default. */
  timeoutMs?: number;
  /** Upstream idle budget between response body chunks; `DEFAULT_HTTP_TIMEOUT_MS` by default. */
  bodyIdleTimeoutMs?: number;
  /** A tunnel's deadline before its first request, its TLS handshake included, and the number each kept-alive HTTP/1.1 response inside it advertises (`Keep-Alive: timeout=<seconds>`); after a response the tunnel is held `PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS` longer (`createTunnelHost`); `DEFAULT_HTTP_TIMEOUT_MS` by default. */
  tunnelTimeoutMs?: number;
  /**
   * Every refusal and failure but seven, value-free: a request that ended
   * `PROXY_CLIENT_DISCONNECTED`, its client's connection closed ahead of its
   * response's head (one that `close()` ends is reported), a spent budget's 429, a
   * repeated host refusal — a CONNECT's, or that of a request its spec denies —, a
   * peer lookup's fault after the first in `PROXY_PEER_LOOKUP_REPORT_MS`
   * (each still answered 503), a credential refused before its caller is
   * admitted — a malformed header, a token refused `INVALID_TOKEN`,
   * `TOKEN_REVOKED` or `TOKEN_EXPIRED`, inside a tunnel too —, or a token the
   * engine finds ended behind its admission, after the first of its code in
   * `PROXY_CREDENTIAL_REPORT_MS` (the missing credential's 407 is none), a
   * CONNECT that ends unanswered while it is admitted — its client reset,
   * half-closed before its tunnel opened or sent
   * the hold's mark (`holdConnect`), or the proxy closed; but a client that
   * left while a blind tunnel's floor was pending has that floor's refusal or
   * unresolved name reported —, and a blind tunnel whose admission fails its
   * re-check (`readmitted`): before its 200 the CONNECT ends unanswered, after
   * it the tunnel ends. `err` is the error the client was answered with, or —
   * for a refusal after the lease behind the generic 500 — the refusal's own
   * code. `status` is the HTTP status the refusal answers, or would have
   * answered once the response head was sent — never a relayed one.
   * `reported` names what the proxy knows of the refusal (`ProxyReported`); a
   * refusal before a caller is admitted, and the generic 500, have none —
   * except a CONNECT's `407` from a uid no spec names, which carries that uid,
   * and its target where it parses, where due (at most once in
   * `PROXY_UNTRUSTED_UID_REPORT_MS` per uid, for at most
   * `MAX_PROXY_UNTRUSTED_UID_REPORTS` uids), and a refused credential's,
   * which carries how many of its code went unreported since that code's last
   * report (`unreported`) where any did. The budget's trip is reported
   * once, with its own error, the 429 the principal gets from then on, its
   * caller and its limit. A hook that throws changes no answer.
   */
  onError?: (err: VaultError, status: number, reported?: ProxyReported) => void;
  /** Every request served, once: a brokered one when its lease completes with the status its response began with, a pass-through at its response's head, a blind tunnel at its 200 — never a refusal, never a request of the proxy's own, which sends nothing upstream, and never an intercepted CONNECT, whose tunnel's requests are served each. A hook that throws changes no answer. */
  onServed?: (served: ProxyServed) => void;
  /** A listener's error after its bind (an accept failure), value-free: `INTERNAL_ERROR` naming the address and the errno; without it the error is ignored. */
  onListenerError?: (err: VaultError) => void;
  /** The CA a CONNECT tunnel's TLS is terminated with (`secret://harpoc-ca`); without one, and without `passConnect`, CONNECT answers 501. */
  ca?: ProxyCaOptions;
  /**
   * The agents whose tunnels present a classical chain in `ca`'s place, on
   * node's own TLS settings; every other principal's present `ca`'s, held to
   * TLS 1.3 and the hybrid groups where that CA's key is post-quantum. Without
   * a `ca`, beside one that is no ML-DSA-65 CA, with a chain that is no EC
   * P-384 CA's or ends after `ca`, with no agent and with one agent named
   * twice the creation is refused `INVALID_INPUT`; a chain the signer does
   * not take refuses it with the signer's own error.
   */
  classical?: ProxyClassicalOptions;
  /** An agent's first TLS handshake on `ca`'s chain that failed after the client's first byte behind its CONNECT, whichever side ended it: once an agent for this proxy, with the agent's name and the label of the CA's key alone. Never a handshake whose client's bytes, first or later, behind a real hello too, the TLS layer answers with `ERR_SSL_HTTP_REQUEST`, `ERR_SSL_HTTPS_PROXY_REQUEST` or `ERR_SSL_WRONG_VERSION_NUMBER` (an HTTP or a proxy request as the first bytes, a record refused for the version in its header), though that of a client that left before its bytes drew a code is told; never a handshake that completed, though the client rejects the certificate after it; never an agent's of `classical`, nor a `tool`'s or a `user`'s, which cannot be named there. A hook that throws, or returns a promise that rejects, changes no answer. */
  onHandshakeFailed?: (info: { agent: string; keyAlgorithm: string }) => void;
  /**
   * One spec per agent: the hosts outside the CA's names its agent's CONNECT
   * may reach, as blind TCP tunnels — recorded, bounded by the spec's
   * `tunnels` and `rate`, refused where a secret the caller may use through
   * the proxy is allowed for the host (`proxyBrokersAuthority`), floored
   * against loopback, private and other non-global addresses and the vault
   * host's own (`passFloor`), and ended when the admission ends. A name its
   * `deny` covers is carried for the agent neither as a blind tunnel nor as a
   * request without a placeholder, outside a tunnel or inside an intercepted
   * one: `403` on the host refusal's path (`hostRefused`), before the cap, the
   * bucket and the engine's question. Its `pq: "require"` holds the upstream
   * connection of each of the agent's requests without a placeholder, wherever
   * it comes in, to a post-quantum key exchange, else `502`
   * `PQ_KEY_EXCHANGE_REQUIRED`, and judges no blind tunnel. A `tunnels` or
   * `rate` that is no whole number of at least 1, a deny entry its reader would
   * not have given, a `hosts` entry its deny leaves nothing of, a `pq` that is
   * not `require`, and a second spec for one agent refuse the creation
   * `INVALID_INPUT`.
   */
  passConnect?: readonly PassConnectSpec[];
  /** The uid owning a TCP client's end of its connection, asked only for a CONNECT without `Proxy-Authorization` once a uid is trusted (`trustPeerUid`) — a test's seam; `createPeerUidLookup()` by default. */
  peerUid?: PeerUidLookup;
}

export interface EgressProxy {
  /** Listen on loopback TCP; `host` must be 127.0.0.1, ::1 or localhost; every request field is read. One `server.start` row after the bind, naming each `passConnect` spec; a row that cannot be written undoes the bind. Refused on a closed proxy, before the bind and again after it, before the row (nothing listens, no row). Resolves with the bound port. */
  listenTcp(port: number, host: string): Promise<{ port: number }>;
  /** Listen on a Unix socket (`<runtime-dir>/<consumer>/proxy.sock`), mode 0660, no row of its own; refused on Windows and on a closed proxy — before the ladder, before the bind and again after it (no file). */
  listenSocket(path: string): Promise<void>;
  /** Listen on a consumer's trusted Unix socket (`<runtime-dir>/<consumer>/proxy-trusted.sock`), mode 0660, then one `server.start` row naming the consumer; a request or a CONNECT outside a tunnel without `Proxy-Authorization` is served as `consumer`, limited to the `secrets` patterns. Refused on Windows, for an empty `secrets` and on a closed proxy — before the ladder, before the bind and again after it, before the row (no file, no row); a `close()` before the listening tick refuses the call as closed; one after the start row leaves the row and resolves the call, the file removed either way. */
  listenTrustedSocket(path: string, consumer: string, secrets: readonly string[]): Promise<void>;
  /** Serve a CONNECT without `Proxy-Authorization` on the TCP listener as `consumer`, limited to the `secrets` patterns, where the client's end of the connection is `uid`'s. One `server.start` row naming the consumer, the uid and the TCP listener first; refused off Linux, for an empty `secrets`, on a closed proxy, without a TCP listener and for a uid already trusted (no row). */
  trustPeerUid(uid: number, consumer: string, secrets: readonly string[]): void;
  /** Close every listener and tunnel, destroy every CONNECT still admitted and every refused one its client keeps open, end every in-flight request (its lease completed), remove the socket files. */
  close(): Promise<void>;
}

const NO_CA_MESSAGE = `CONNECT is not enabled: no proxy CA is enrolled (harpoc proxy ca init, then restart server start --proxy); ${PLAIN_HTTP_MODE}`;

const BUDGET_OPERATION = "proxy refusal budget";
const PASS_LIMITED = "Rate limit exceeded for traffic without a secret";

/** A handle outside a tokenless consumer's patterns, in the words of the way it came in. */
const NOT_SERVED: Record<TrustedConsumer["by"], string> = {
  socket: "The trusted socket does not serve this secret",
  uid: "The trusted uid does not serve this secret",
};

/** Whether a refusal of `code` is the consumer's and charges its budget — a thrown refusal's and a refusing check's verdict alike: its status as the proxy answers it below 500, no `INVALID_INPUT`, and no token's end: an ended token must not spend what its principal's live token draws on. */
function refusesConsumer(code: ErrorCode): boolean {
  return (
    statusOf(new VaultError(code, "")) < 500 &&
    code !== ErrorCode.INVALID_INPUT &&
    !TOKEN_ENDS.has(code)
  );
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

function closedTcpRefusal(host: string, port: number): VaultError {
  return VaultError.invalidInput(`${TCP_LABEL}: the proxy is closed: ${tcpAddress(host, port)}`);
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

function bindRefusal(
  bind: Exclude<LoopbackBind, { ok: true }>,
  host: string,
  port: number,
): VaultError {
  return bind.reason === "not_loopback"
    ? VaultError.invalidInput(`${TCP_LABEL}: localhost resolves to an address that is not loopback`)
    : tcpRefusal(bind.failure, host, port);
}

function unrecordedStart(err: unknown, subject: string): VaultError {
  if (err instanceof VaultError) return err;
  const errno = errnoOf(err);
  return new VaultError(
    ErrorCode.INTERNAL_ERROR,
    `${subject} could not be recorded (${errno ?? "unknown error"})`,
    errno === undefined ? undefined : { errno },
  );
}

function hasBody(req: IncomingMessage): boolean {
  return (
    req.headers["content-length"] !== undefined || req.headers["transfer-encoding"] !== undefined
  );
}

/** How an exchange ended and, once its response's head was written, the fields the client got. */
interface Exchanged {
  outcome: ProxyOutcome;
  relayed?: ProxyHeaders;
}

/** A lease's `keptHeaders`: a copy where it is a list of texts, `undefined` where it is absent, `null` where it is anything else. */
function keptEntries(field: unknown): string[] | undefined | null {
  if (field === undefined) return undefined;
  if (!Array.isArray(field)) return null;
  const entries: unknown[] = [...field];
  return entries.every((entry) => typeof entry === "string") ? (entries as string[]) : null;
}

/**
 * The outcome with the relayed fields the lease's entries keep
 * (`pickKeptResponseHeaders`), each picked value through the exact-value
 * redactor again — the join of a name's lines can assemble a needle no line
 * holds —, on an outcome with a status and only where they keep any: never
 * `headers: {}`. A pick that throws keeps nothing, the outcome the client's
 * answer.
 */
function withKeptHeaders(
  outcome: ProxyOutcome,
  entries: readonly string[] | undefined,
  relayed: ProxyHeaders | undefined,
  needles: readonly Uint8Array[],
): ProxyOutcome {
  if (entries === undefined || relayed === undefined || !("status" in outcome)) return outcome;
  let headers: Record<string, string>;
  try {
    headers = Object.fromEntries(
      Object.entries(pickKeptResponseHeaders(entries, relayed)).map(([name, value]) => [
        name,
        redactText(value, needles, "latin1").text,
      ]),
    );
  } catch {
    return outcome;
  }
  return Object.keys(headers).length === 0 ? outcome : { ...outcome, headers };
}

type BindTarget = { port: number; host: string } | { path: string };

/** A TCP target's `host` as given, which its rows and texts name, beside the `address` it binds. */
type ListenTarget = { port: number; host: string; address: string } | { path: string };

function listen(server: Server, target: BindTarget, onFailure: (err: unknown) => void) {
  return new Promise<void>((resolve, reject) => {
    const closed = (): void => reject();
    const refuse = (err: unknown): void => {
      server.removeListener("close", closed);
      reject(err);
    };
    server.once("error", refuse);
    server.once("close", closed);
    server.listen(target, () => {
      server.removeListener("error", refuse);
      server.removeListener("close", closed);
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
  const { engine, onError, onServed, onListenerError, onHandshakeFailed } = options;
  /**
   * The specs as handed, copied: what is checked and recorded here is what is enforced, whatever
   * their caller does with its objects afterwards. Each field is read by name, once, those of its
   * entries too: a spread leaves out an accessor of an object's class, and a requirement so lost
   * would fail open.
   */
  const passSpecs: readonly PassConnectSpec[] = (options.passConnect ?? []).map(
    ({ agent, entries, deny, tunnels, rate, pq }) => ({
      agent,
      entries: entries.map(({ host, port }) => ({ host, port })),
      ...(deny === undefined ? {} : { deny: deny.map(({ host, port }) => ({ host, port })) }),
      tunnels,
      rate,
      pq,
    }),
  );
  for (const spec of passSpecs) {
    assertPassConnectLimits(spec);
    assertPassConnectDeny(spec);
    assertPassConnectPq(spec);
  }
  assertOneSpecPerAgent(passSpecs);
  const givenClassical = options.classical;
  /** The classical agents as handed, copied: who is recorded here is who is served the classical chain. A spread would copy own properties alone and lose an accessor of the object's class. */
  const classical: ProxyClassicalOptions | undefined =
    givenClassical === undefined
      ? undefined
      : {
          agents: [...givenClassical.agents],
          chain: givenClassical.chain,
          keyAlgorithm: givenClassical.keyAlgorithm,
        };
  if (classical !== undefined) assertClassicalAgents(classical, options.ca);
  const limiter = options.rateLimiter ?? new RateLimiter();
  /** The pass bucket of each spec that gives `rate`: a limiter of its own, under the key the handles' limiter would use. */
  const passLimiters = new Map(
    passSpecs.flatMap((spec) =>
      spec.rate === undefined
        ? []
        : [[spec, new RateLimiter(undefined, undefined, spec.rate)] as const],
    ),
  );
  /** Each spec as the TCP listener's start row records it (`passConnect`). */
  const recordedSpecs = passSpecs.map((spec) => ({
    agent: spec.agent,
    hosts: spec.entries.map((entry) => passConnectEntryText(entry)),
    ...(spec.deny === undefined
      ? {}
      : { deny: spec.deny.map((entry) => passConnectEntryText(entry)) }),
    ...(spec.tunnels === undefined ? {} : { tunnels: spec.tunnels }),
    ...(spec.rate === undefined ? {} : { rate: spec.rate }),
    ...(spec.pq === undefined ? {} : { pq: spec.pq }),
  }));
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
    options.ca === undefined
      ? null
      : createLeafCache({ ca: options.ca, classical: classical?.chain });
  if (classical !== undefined && leaves !== null) {
    assertClassicalPrimary(leaves.keyAlgorithms.primary);
  }
  /** The CAs as the TCP listener's start row records them (`proxyCa`). */
  const recordedCa =
    leaves === null
      ? undefined
      : {
          algorithm: leaves.keyAlgorithms.primary,
          ...(classical === undefined
            ? {}
            : {
                classical: {
                  algorithm: leaves.keyAlgorithms.classical ?? classical.keyAlgorithm,
                  agents: classical.agents,
                  ...(classical.chain === undefined ? { expired: true as const } : {}),
                },
              }),
        };
  /** The agents `onHandshakeFailed` has been told of. */
  const toldHandshakes = new Set<string>();
  const tunnels = createTunnelHost((req, res) => track(req, res), tunnelTimeoutMs);
  const passTunnels = createPassTunnels();
  const interceptSlots = createConnectSlots();
  const peerUid = options.peerUid ?? createPeerUidLookup();
  const trustedUids = new Map<number, TrustedConsumer>();
  const tcpListeners: { server: Server; port: number; host: string }[] = [];
  /** CONNECT sockets whose admission is pending: `close()` destroys them. */
  const admitting = new Set<Socket>();
  /** Refused CONNECT sockets until they close, each destroyed `PROXY_REFUSED_CONNECT_LINGER_MS` after its refusal at the latest: `close()` destroys them. */
  const refusedConnects = new Set<Socket>();
  /** What each request has given its refusal's report: its caller once admitted, its operation once its target parsed, its handle once one placeholder was read. */
  const requestReports = new WeakMap<ServerResponse, ProxyReported>();
  let closed = false;
  const admission = createAdmission({ engine, peerUid, trustedUids, report });
  const { admit, tunnelled, ended, bounded } = admission;
  const { tunnelAdmitted } = createConnectPath({
    engine,
    admission,
    budget,
    passSpecs,
    classical:
      classical === undefined
        ? undefined
        : { agents: new Set(classical.agents), expired: classical.chain === undefined },
    passTunnels,
    interceptSlots,
    tunnels,
    timeoutMs,
    closed: () => closed,
    gate,
    hostRefused,
    passLimited,
    passRecorded,
    passRefused,
    refuseConnect,
    handshakeFailed,
    journal,
  });

  function report(err: VaultError, status: number, reported?: ProxyReported): void {
    try {
      onError?.(err, status, reported);
    } catch {
      /* a throwing hook changes no answer */
    }
  }

  /** A served request to `onServed`, its principal, tokenless mark and way the caller's. */
  function journal(
    caller: CallerContext,
    served: Pick<ProxyServed, "method" | "target" | "status" | "handle">,
  ): void {
    if (onServed === undefined) return;
    try {
      onServed({
        ...served,
        principal: agentPrincipal(caller),
        ...reportedWay(caller),
      });
    } catch {
      /* a throwing hook changes no answer */
    }
  }

  function handshakeFailed(caller: CallerContext): void {
    if (onHandshakeFailed === undefined || leaves === null) return;
    if (caller.principal_type !== TokenPrincipalType.AGENT) return;
    const agent = agentPrincipal(caller);
    if (agent === undefined || toldHandshakes.has(agent)) return;
    toldHandshakes.add(agent);
    try {
      const returned: unknown = onHandshakeFailed({
        agent,
        keyAlgorithm: leaves.keyAlgorithms.primary,
      });
      Promise.resolve(returned).catch(() => undefined);
    } catch {
      /* a throwing hook changes no answer */
    }
  }

  function note(res: ServerResponse, fields: ProxyReported): void {
    requestReports.set(res, { ...requestReports.get(res), ...fields });
  }

  function refuse(res: ServerResponse, refusal: Refusal): void {
    if (refusal.silent !== true) {
      const fields = reportedWith(requestReports.get(res), refusal.fields);
      report(refusal.reported ?? refusal.error, refusal.status, fields);
    }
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
    report(trip, trip.statusCode, { ...reportedCaller(caller), limit: "refusals" });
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
   * A refused host, on the path a CONNECT's refused host and a denied request
   * without a placeholder share: the first refusal of `authority` in the
   * principal's window writes its `access.denied` row under `operation` and
   * charges, and is remembered where both went through; a remembered one is
   * answered marked silent, with no row and no charge; a row or trip row that
   * cannot be written answers its error in the refusal's place.
   */
  function hostRefused(
    caller: CallerContext,
    authority: string,
    operation: string,
    refusal: Refusal,
  ): Refusal {
    const key = refusalBudgetKey(caller);
    if (budget.refused(key, authority)) return { ...refusal, silent: true };
    const answer = audited(caller, operation, refusal);
    if (answer === refusal) budget.remember(key, authority);
    return answer;
  }

  /**
   * A request without a placeholder whose host the caller's spec denies: its
   * host without its trailing dots, its port the one the vault would dial,
   * refused on the host refusal's path under `<host>:<port>`, its row under
   * `<METHOD> https://<host>[:<port>]`, the port as the URL holds it; its
   * report names that operation only where `isConnectHost` takes the host as
   * judged.
   */
  function passDenied(caller: CallerContext, method: string, url: URL): Refusal | undefined {
    const spec = passConnectSpec(passSpecs, caller);
    if (spec === undefined) return undefined;
    const host = withoutTrailingDots(url.hostname);
    const port = url.port === "" ? 443 : Number(url.port);
    if (!passConnectDenies(spec, host, port)) return undefined;
    const error = VaultError.proxyPassDenied(host, port);
    const operation = `${method} https://${host}${url.port === "" ? "" : `:${url.port}`}`;
    const named = isConnectHost(host) ? { operation: reportedText(operation) } : {};
    return hostRefused(caller, `${host}:${String(port)}`, operation, {
      status: error.statusCode,
      error,
      fields: { ...named, reason: "deny" },
    });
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
   * The principal's pass bucket — its spec's own limiter where the spec gives
   * `rate`, else the handles' limiter — under a key no handle can spell: a
   * refusal is its reported `429` with `retry-after`, no row and no charge, in
   * the proxy's own words — the limiter's speak of a secret.
   */
  function passLimited(caller: CallerContext): Refusal | undefined {
    const spec = passConnectSpec(passSpecs, caller);
    const bucket = (spec === undefined ? undefined : passLimiters.get(spec)) ?? limiter;
    try {
      bucket.checkSecret(`pass ${refusalBudgetKey(caller)}`, true);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      const error =
        err.code === ErrorCode.RATE_LIMIT_EXCEEDED
          ? new VaultError(err.code, PASS_LIMITED, err.details)
          : err;
      return limiterRefusal(error, "pass");
    }
    return undefined;
  }

  /** The handle's bucket: a refusal is its reported `429` with `retry-after`, in the limiter's words. */
  function secretLimited(handle: string): Refusal | undefined {
    try {
      limiter.checkSecret(handle, true);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return limiterRefusal(err, "secret");
    }
    return undefined;
  }

  /**
   * An own request's bucket, of its principal and handle, at the handles'
   * limiter's per-secret rate (no use flag), under a key no handle spells, so
   * a looping reader never spends the handle's bucket every principal shares:
   * a refusal is its reported `429` with `retry-after`, `limit: "secret"`.
   */
  function ownLimited(caller: CallerContext, handle: string): Refusal | undefined {
    try {
      limiter.checkSecret(`own ${refusalBudgetKey(caller)} ${handle}`);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return limiterRefusal(err, "secret");
    }
    return undefined;
  }

  /**
   * The scope of a request for `handle`: a token's `use` permission, project
   * and name patterns (`checkTokenScope`; per-secret grants stay the engine's),
   * a tokenless consumer's patterns (`tokenScopeRefusal`, in the words of the
   * way it came in). A refusal throws after its `access.denied` row under
   * `operation` and its charge.
   */
  function assertScope(auth: Authenticated, handle: string, operation: string): void {
    const { project, name } = parseHandle(handle);
    const refused = (reason: ScopeRefusalReason): void => {
      engine.auditScopeRefusal(auth.caller, operation, reason);
      charge(auth.caller);
    };
    if (auth.token !== undefined) {
      checkTokenScope(auth.token, "use", project, name, refused);
      return;
    }
    const reason = tokenScopeRefusal(auth.caller, project, name);
    if (reason !== undefined) {
      refused(reason);
      throw VaultError.accessDenied(NOT_SERVED[auth.trusted.by]);
    }
  }

  /** A refusal behind the admission of `req`: one of a token that ended since is the admission's own (`ended`), and ends its tunnel as the next request in it would. */
  function refuseAdmitted(req: IncomingMessage, res: ServerResponse, err: VaultError): void {
    const tunnel = tunnels.tunnelOf(req);
    const refusal = ended(err, tunnel);
    if (refusal === undefined) {
      return refuse(res, { status: statusOf(err), error: err, ...retryAfter(err) });
    }
    if (tunnel !== undefined) tunnels.closing(res);
    refuse(res, bounded(refusal));
  }

  /** The engine's answer, its refusal charged where it is the consumer's (`refusesConsumer`). */
  function charged<T>(caller: CallerContext, answer: Promise<T>): Promise<T> {
    return answer.catch((err: unknown) => {
      if (err instanceof VaultError && refusesConsumer(err.code)) charge(caller);
      throw err;
    });
  }

  /** The `proxy.pass` row, failed with `error`; a row that cannot be written answers in its place. */
  function passRecorded(pass: Pass, error?: ErrorCode): Refusal | undefined {
    const { caller, operation, pqKeyExchange } = pass;
    try {
      if (pqKeyExchange === undefined) engine.auditProxyPass(caller, operation, error);
      else engine.auditProxyPass(caller, operation, error, { pqKeyExchange });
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
   * No code tells apart what closes a client's connection ahead of its response's
   * head: the client left or half-closed it, node answered what the client sent
   * with an error of its own (`400`, `408`, `413` or `431`) and closed it, or the
   * proxy cut an earlier response on it. A response that has closed already
   * counts, since the engine can resolve a request for longer than its client
   * waits; one that closes once `close()` began does not, that end being the
   * proxy's own. Behind the head a close is `watchCut`'s to judge.
   *
   * The limit: node tells of the close only while it reads the client's socket,
   * and it stops once the request's body backs up behind an upstream that takes
   * no more of it. A client that leaves then is not seen, and the request can
   * last to the head limit, where it ends as `PROXY_UPSTREAM_FAILED`.
   */
  function watchHangUp(res: ServerResponse): { signal: AbortSignal; release(): void } {
    const hungUp = new AbortController();
    const end = (): void => {
      if (!closed) hungUp.abort();
    };
    if (res.destroyed) end();
    else res.once("close", end);
    return {
      signal: hungUp.signal,
      release() {
        res.off("close", end);
      },
    };
  }

  /**
   * Which party ended a relayed body, read once the relay has failed: the
   * first of the upstream body's `error`, the redactor's `error` and the
   * response's `close` before it finished decides — a fault reaches the other
   * streams after it, so the order, not the error, tells whose it was. The
   * upstream's error is answered only when it came first and the proxy was not
   * closing, the redactor's as `"fault"`; a client's hang-up, `close()` and a
   * relay no event ended answer `null`.
   */
  function watchCut(
    body: Readable,
    transform: RedactingTransform | null,
    res: ServerResponse,
  ): () => { error: unknown } | "fault" | null {
    let first: { error: unknown } | "fault" | null | undefined;
    body.once("error", (error: unknown) => {
      if (first === undefined) first = closed ? null : { error };
    });
    transform?.once("error", () => {
      if (first === undefined) first = "fault";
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
   * `Location` is mapped against `target`, the client's own URL. It answers the
   * outcome the lease's `complete` records and, once the response's head was
   * written, the fields the client got (`relayed`, behind the redactor), which
   * `broker` picks the kept headers from; a pass-through ignores both and hands
   * `pass`: its `proxy.pass` row is written between the validation and the
   * upstream call, a refused validation is answered through `passRefused`, and
   * its response's head is served to `onServed`. Once `close()` began nothing
   * goes upstream and a pass writes no row; a brokered request's refused
   * validation keeps its code for the lease's row, and so does an upstream that
   * cannot meet the `pqKeyExchange` of the lease, or of the pass, answered in the
   * vault's fixed text, unscanned. A client's connection that closes ahead of
   * the head (`watchHangUp`) ends the upstream request, or keeps it from being
   * sent; nothing is answered or reported here, the outcome carries
   * `PROXY_CLIENT_DISCONNECTED`, and a pass whose row was not written yet writes
   * it failed with that code. A body the upstream cuts after
   * the head (`watchCut`) is reported once, a 502 `PROXY_UPSTREAM_FAILED`, and
   * its outcome carries that code beside the relayed status; a redactor fault
   * after it, its flush's included, is reported once, `INTERNAL_ERROR` with 500,
   * and its outcome carries that code.
   */
  async function exchange(
    req: IncomingMessage,
    res: ServerResponse,
    target: ParsedTarget,
    headers: ProxyHeaders,
    brokered: {
      url: URL;
      caPem?: string;
      pqKeyExchange?: boolean;
      witness: TlsWitness;
      needles: Uint8Array[];
    } | null,
    pass?: Pass,
  ): Promise<Exchanged> {
    const needles = brokered?.needles ?? null;
    const scrub = (err: VaultError): VaultError =>
      needles === null
        ? err
        : new VaultError(err.code, redactText(err.message, needles, "utf8").text);

    const hangUp = watchHangUp(res);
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
      return { outcome: { error: ErrorCode.PROXY_UPSTREAM_FAILED } };
    }
    if (invalid !== undefined) {
      const refusal: Refusal = { status: statusOf(invalid), error: scrub(invalid) };
      refuse(res, pass === undefined ? refusal : passRefused(pass, refusal));
      return { outcome: { error: invalid.code } };
    }
    const left = hangUp.signal.aborted ? ErrorCode.PROXY_CLIENT_DISCONNECTED : undefined;
    const unrecorded = pass === undefined ? undefined : passRecorded(pass, left);
    if (unrecorded !== undefined) {
      refuse(res, unrecorded);
      return { outcome: { error: unrecorded.error.code } };
    }
    if (left !== undefined) return { outcome: { error: left } };

    const witness = brokered?.witness ?? new TlsWitness();
    let upstream: Awaited<ReturnType<typeof forwardUpstream>>;
    try {
      upstream = await forwardUpstream({
        url: brokered?.url ?? target.url,
        method: req.method ?? "GET",
        headers,
        body: hasBody(req) ? req : null,
        ...(resolvedAddresses === undefined ? {} : { resolvedAddresses }),
        ...(brokered?.caPem === undefined ? {} : { caPem: brokered.caPem }),
        pqKeyExchange: (brokered === null ? pass : brokered)?.pqKeyExchange ?? false,
        witness,
        timeoutMs,
        bodyIdleTimeoutMs,
        dispatchers,
        signal: hangUp.signal,
      });
    } catch (err) {
      if (err === hangUp.signal.reason) {
        return { outcome: { error: ErrorCode.PROXY_CLIENT_DISCONNECTED } };
      }
      // The connector has judged every handshake and told the witness: an alert can also come
      // over an agreed exchange, so the shape of `err` tells no refusal.
      const refused = witness.refusal() ?? err;
      if (refused instanceof VaultError && refused.code === ErrorCode.PQ_KEY_EXCHANGE_REQUIRED) {
        refuse(res, { status: statusOf(refused), error: refused });
        return { outcome: { error: refused.code } };
      }
      // undici's own text never leaves: the factory names the origin and a fixed
      // class keyed on the error's code.
      const failure = VaultError.proxyUpstreamFailed(target.url.origin, failureClass(err));
      refuse(res, { status: failure.statusCode, error: scrub(failure) });
      return { outcome: { error: ErrorCode.PROXY_UPSTREAM_FAILED } };
    }

    hangUp.release();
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
      const endedBy = watchCut(upstream.body, transform, res);
      let cut: { error: unknown } | "fault" | null = null;
      try {
        if (transform === null) await pipeline(upstream.body, res);
        else await pipeline(upstream.body, transform, res);
      } catch {
        cut = endedBy();
        res.destroy();
      }
      const status = upstream.statusCode;
      const sanitized = relayed.changed || transform?.changed === true;
      if (cut === null) return { outcome: { status, sanitized }, relayed: relayed.headers };
      if (cut === "fault") {
        const fault = VaultError.internalError("the response's redaction failed unexpectedly");
        report(fault, fault.statusCode, requestReports.get(res));
        return {
          outcome: { status, error: ErrorCode.INTERNAL_ERROR, sanitized },
          relayed: relayed.headers,
        };
      }
      const failure = VaultError.proxyUpstreamFailed(target.url.origin, failureClass(cut.error));
      report(scrub(failure), failure.statusCode, requestReports.get(res));
      return {
        outcome: { status, error: ErrorCode.PROXY_UPSTREAM_FAILED, sanitized },
        relayed: relayed.headers,
      };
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
    const { placeholder, placement } = match;
    note(res, { handle: reportedText(placeholder.handle) });
    const judged = judgedTarget(req.method ?? "GET", target, placement);
    let lease: ProxyLease;
    try {
      assertScope(auth, placeholder.handle, `${judged.method} ${judged.origin}${judged.path}`);
      const limited = secretLimited(placeholder.handle);
      if (limited !== undefined) return refuse(res, limited);
      lease = await charged(
        auth.caller,
        engine.resolveForProxy(placeholder.handle, auth.caller, judged),
      );
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return refuseAdmitted(req, res, err);
    }

    const witness = new TlsWitness();
    let completed = false;
    const complete = (outcome: ProxyOutcome): void => {
      if (completed) return;
      completed = true;
      const tls = witness.facts();
      lease.complete(tls.tls_version === undefined ? outcome : { ...outcome, tls });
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
      if (placement.type === "path") {
        if (lease.pathPrefix !== placement.prefix) {
          throw VaultError.internalError(
            "the lease does not name the path prefix the request sent",
          );
        }
      } else if (lease.pathPrefix !== undefined) {
        throw VaultError.internalError("the lease names a path prefix the request does not have");
      }
      const keptHeaders = keptEntries(lease.keptHeaders);
      if (keptHeaders === null) {
        throw VaultError.internalError("the lease names kept headers that are no list of texts");
      }
      const swapped = swapCredential(
        { headers: req.headers, url: served.url },
        placement,
        lease.value,
      );
      needles = swapped.needles;
      lease.value.fill(0);
      const headers = upstreamRequestHeaders(swapped.headers);
      headers["accept-encoding"] = "identity";
      const exchanged = await exchange(req, res, served, headers, {
        url: swapped.url,
        ...(lease.caPem === undefined ? {} : { caPem: lease.caPem }),
        pqKeyExchange: lease.pqKeyExchange,
        witness,
        needles,
      });
      const outcome = withKeptHeaders(exchanged.outcome, keptHeaders, exchanged.relayed, needles);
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
      // a descriptive code would disclose a property of the secret. The report
      // is scrubbed before `complete`, which zero-fills the lease's value.
      const secret = needles.length > 0 ? needles : [lease.value];
      const refusal: Refusal = {
        status: 500,
        error: internalProxyError(),
        reported: new VaultError(err.code, redactText(err.message, secret, "utf8").text),
      };
      complete({ error: err.code });
      refuse(res, refusal);
    } finally {
      lease.value.fill(0);
      for (const needle of needles) needle.fill(0);
    }
  }

  /**
   * A request of the proxy's own (`isOwnRequestLine`), answered here with
   * nothing sent upstream, past the admission and the spent budget: its shape
   * (`parseOwnRequest`, `400` with no row), for a caller without a token the
   * gate, the scope, its own bucket, then the engine — the read's record, the
   * check's verdict, `200` JSON. Every answer from here on, a fault's generic
   * `500` included, carries `cache-control: no-store`, set before anything
   * else; the admission's and the spent budget's do not. A row and a report
   * name it by `OWN_OPERATION`'s string; an engine's refusal is answered and
   * charged as a brokered request's, and a refusing verdict charged as a
   * refused use of its code; `onServed` hears neither.
   */
  async function own(
    req: IncomingMessage,
    res: ServerResponse,
    auth: Authenticated,
  ): Promise<void> {
    res.setHeader("cache-control", "no-store");
    const request = parseOwnRequest(req.method ?? "GET", req.url ?? "");
    if ("refused" in request) {
      if (request.kind !== undefined) note(res, { operation: OWN_OPERATION[request.kind] });
      return refuse(res, { status: 400, error: VaultError.invalidInput(request.refused) });
    }
    const operation = OWN_OPERATION[request.kind];
    note(res, { operation });
    if (auth.token === undefined) {
      const refusal = gate(auth.caller, operation);
      if (refusal !== undefined) return refuse(res, refusal);
    }
    let answer: Record<string, unknown>;
    try {
      assertScope(auth, request.handle, operation);
      const limited = ownLimited(auth.caller, request.handle);
      if (limited !== undefined) return refuse(res, limited);
      if (request.kind === "response-headers") {
        const kept = await charged(
          auth.caller,
          engine.keptResponseHeaders(request.handle, auth.caller),
        );
        answer = { headers: kept.headers, omitted: kept.omitted };
      } else {
        const verdict = await charged(
          auth.caller,
          engine.checkForProxy(request.handle, auth.caller, checkTarget(request)),
        );
        if (!verdict.allowed && refusesConsumer(verdict.error)) charge(auth.caller);
        answer = {
          allowed: verdict.allowed,
          ...(verdict.allowed ? {} : { error: verdict.error }),
          ...(verdict.policy_updated_at === undefined
            ? {}
            : { policy_updated_at: verdict.policy_updated_at }),
        };
      }
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return refuseAdmitted(req, res, err);
    }
    const body = JSON.stringify(answer);
    res.writeHead(200, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
    });
    res.end(body);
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
      if (tunnel !== undefined) tunnels.closing(res);
      return refuse(res, bounded(auth));
    }
    const key = refusalBudgetKey(auth.caller);
    if (budget.spent(key)) return refuse(res, budgetExceeded(budget.remainingMs(key)));
    note(res, reportedCaller(auth.caller));
    if (tunnel === undefined && isOwnRequestLine(req.url ?? "")) return own(req, res, auth);

    const parsed =
      tunnel === undefined ? parseTarget(req.url ?? "") : tunnelTarget(req.url ?? "", tunnel);
    if (!parsed.ok) {
      return refuse(res, { status: 400, error: VaultError.invalidInput(parsed.message) });
    }
    const method = req.method ?? "GET";
    const operation = `${method} ${parsed.target.url.origin}`;
    if (isConnectHost(parsed.target.url.hostname)) {
      note(res, { operation: reportedText(operation) });
    }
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
      // Accept-Encoding, the deny of the caller's spec, the principal's pass
      // bucket, the SSRF floor still underneath, then its one row; the spec's
      // `pq` holds its upstream connection.
      const denied = passDenied(auth.caller, method, parsed.target.url);
      if (denied !== undefined) return refuse(res, denied);
      const limited = passLimited(auth.caller);
      if (limited !== undefined) return refuse(res, limited);
      const required = passConnectSpec(passSpecs, auth.caller)?.pq === "require";
      await exchange(req, res, parsed.target, upstreamRequestHeaders(req.headers), null, {
        caller: auth.caller,
        operation,
        ...(required ? { pqKeyExchange: true } : {}),
      });
      return;
    }
    await broker(req, res, parsed.target, scan.match, auth);
  }

  function track(req: IncomingMessage, res: ServerResponse, trusted?: TrustedConsumer): void {
    const handled = serve(req, res, trusted).catch(() => {
      // The generic 500 names nothing of what the request gave before the fault.
      requestReports.delete(res);
      refuse(res, { status: 500, error: internalProxyError() });
    });
    inFlight.add(handled);
    const settled = (): void => {
      inFlight.delete(handled);
    };
    void handled.then(settled, settled);
  }

  function refuseConnect(socket: Socket, refusal: Refusal, given?: ProxyReported): void {
    if (refusal.silent !== true) {
      const fields = reportedWith(given, refusal.fields);
      report(refusal.reported ?? refusal.error, refusal.status, fields);
    }
    const headers = Object.entries(refusal.headers ?? {}).flatMap(([name, value]) =>
      (Array.isArray(value) ? value : [value]).map((entry): [string, string] => [name, entry]),
    );
    if (!socket.destroyed) {
      refusedConnects.add(socket);
      const linger = setTimeout(() => socket.destroy(), PROXY_REFUSED_CONNECT_LINGER_MS);
      linger.unref();
      socket.once("close", () => {
        clearTimeout(linger);
        refusedConnects.delete(socket);
      });
    }
    socket.end(connectReply(refusal.status, refusal.error, headers));
  }

  /**
   * `CONNECT <host>:<port>`: the admission (`admit`; on the TCP listener a
   * CONNECT without `Proxy-Authorization` by its peer's trusted uid) → the
   * refusal budget → the target → for a tokenless caller the engine's gate →
   * the CA's hosts → a place under `MAX_PROXY_INTERCEPT_TUNNELS` open
   * intercepted tunnels per principal (`429` at the cap) → the host's leaf on
   * the chain of the caller's principal → `200` and the TLS tunnel, whose
   * requests the ladder serves with the target fixed to the tunnel's origin; a
   * host outside the CA's names that the caller's spec admits and does not
   * deny is a blind tunnel instead (`blindTunnel`). Without a CA and without a
   * spec CONNECT answers 501 before authentication; an agent whose classical
   * chain has expired is answered by a spec of its own as without a CA, else
   * 501 for a host among the CA's names, behind its gate, and as beside a live
   * chain for any other.
   * While it is admitted the client's bytes are held (`holdConnect`) and
   * handed to the tunnel first; a client that reset or half-closed meanwhile
   * gets no tunnel, and one that sent the hold's mark is closed there
   * unanswered. Every refusal precedes the 200 and ends the proxy's side of
   * the connection; one whose client keeps its own end open is destroyed
   * `PROXY_REFUSED_CONNECT_LINGER_MS` after its refusal, or by `close()`
   * before.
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

  /**
   * A trusted server, and every TCP listener from its creation, read every
   * request field (no `maxHeadersCount` cap), so a `Proxy-Authorization` past
   * node's default cap is judged, never dropped and the request taken for a
   * header-less one; node fixes the cap per connection when it accepts it, so
   * a TCP listener lifted only at `trustPeerUid` would leave the connections
   * it accepted before under the cap. A `proxy.sock` never serves without a
   * token and keeps node's cap.
   */
  function newServer(trusted?: TrustedConsumer, tcp = false): Server {
    const server = createServer((req, res) => track(req, res, trusted));
    if (trusted !== undefined || tcp) server.maxHeadersCount = 0;
    server.on("connect", (req: IncomingMessage, socket: Socket, head: Buffer) =>
      onConnect(req, socket, head, trusted, tcp),
    );
    servers.add(server);
    return server;
  }

  function recordStart(row: Parameters<ProxyEngine["auditServerStart"]>[0], subject: string): void {
    try {
      engine.auditServerStart(row);
    } catch (err) {
      throw unrecordedStart(err, subject);
    }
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
    const closedBind = (): VaultError =>
      "path" in target ? closedRefusal(target.path) : closedTcpRefusal(target.host, target.port);
    try {
      await listen(
        server,
        "path" in target ? target : { port: target.port, host: target.address },
        failed,
      );
    } catch (err) {
      servers.delete(server);
      if (closed) throw closedBind();
      throw "path" in target ? err : tcpRefusal(err, target.host, target.port);
    }
    try {
      if (closed) throw closedBind();
      if ("path" in target) {
        chmodSync(target.path, 0o660);
        // A proxy.sock rides the TCP listener's row pair, with no row of its own;
        // a trusted socket has a pair of its own, naming its consumer.
        if (consumer !== undefined) {
          recordStart(
            { transport: "proxy", tokenless: true, consumer },
            `${SOCKET_LABEL}: the start on ${target.path}`,
          );
        }
        return;
      }
      boundPort = (server.address() as AddressInfo).port;
      // The proxy's one server.start row, after the bind (rest-api server.ts);
      // an unwritable row undoes the bind — no record, no listener.
      recordStart(
        {
          transport: "proxy",
          tokenless: false,
          port: boundPort,
          host: target.host,
          ...(recordedSpecs.length === 0 ? {} : { passConnect: recordedSpecs }),
          ...(recordedCa === undefined ? {} : { proxyCa: recordedCa }),
        },
        `${TCP_LABEL}: the start on ${tcpAddress(target.host, boundPort)}`,
      );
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
    if (trusted !== undefined && trusted.secrets.length === 0) {
      throw VaultError.invalidInput(
        `${SOCKET_LABEL}: a trusted socket needs at least one secret-name pattern: ${path}`,
      );
    }
    if (closed) throw closedRefusal(path);
    try {
      await prepareUnixSocketPath(path, SOCKET_LABEL);
      if (closed) throw closedRefusal(path);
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
      if (closed) throw closedTcpRefusal(bindHost, port);
      const bind = await loopbackBindAddress(bindHost);
      if (!bind.ok) throw bindRefusal(bind, bindHost, port);
      if (closed) throw closedTcpRefusal(bindHost, port);
      const server = newServer(undefined, true);
      await startListener(server, { port, host: bindHost, address: bind.address });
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
      await listenUnixSocket(path, { consumer, secrets: [...secrets], by: "socket" });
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
      recordStart(
        { transport: "proxy", tokenless: true, consumer, uid, port: tcp.port, host: tcp.host },
        `${TCP_LABEL}: the start for ${named}`,
      );
      trustedUids.set(uid, { consumer, secrets: [...secrets], by: "uid" });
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
