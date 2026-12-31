import type { IncomingMessage } from "node:http";
import type { Socket } from "node:net";
import {
  ErrorCode,
  MAX_PROXY_INTERCEPT_TUNNELS,
  MAX_PROXY_PASS_TUNNELS,
  TokenPrincipalType,
  VaultError,
  normalizeSocketPeer,
} from "@harpoc/shared";
import type { CallerContext, ProxyConnectDenial } from "@harpoc/shared";
import type { Admission } from "./admission.js";
import { hostPermitted } from "./ca.js";
import type { CaChain, LeafCache } from "./ca.js";
import { connectOperation, parseConnectTarget } from "./connect.js";
import type { HeldConnect, TrustedConsumer, Tunnel, TunnelHost } from "./connect.js";
import type { ConnectSlots } from "./connect-slots.js";
import { passConnectAdmits, passConnectDenies, passConnectSpec } from "./pass-connect.js";
import type { PassConnectSpec } from "./pass-connect.js";
import { dialPass, passFloor } from "./pass-tunnel.js";
import type { PassTunnels } from "./pass-tunnel.js";
import {
  PLAIN_HTTP_MODE,
  budgetExceeded,
  internalProxyError,
  limiterRefusal,
  reportedCaller,
  reportedText,
  statusOf,
} from "./proxy-refusal.js";
import type { Refusal } from "./proxy-refusal.js";
import type { Pass, ProxyEngine, ProxyReported, ProxyServed } from "./proxy-types.js";
import { refusalBudgetKey } from "./refusal-budget.js";
import type { RefusalBudget } from "./refusal-budget.js";

interface ConnectListener {
  trusted: TrustedConsumer | undefined;
  tcp: boolean;
  ca: { hosts: readonly string[]; leaves: LeafCache } | undefined;
}

export interface ConnectPathState {
  engine: Pick<ProxyEngine, "assertProxyConsumer" | "proxyBrokersAuthority">;
  admission: Admission;
  budget: RefusalBudget;
  passSpecs: readonly PassConnectSpec[];
  /** The agents the classical chain is for, and whether it has expired: the proxy then holds none. */
  classical: { agents: ReadonlySet<string>; expired: boolean } | undefined;
  passTunnels: PassTunnels;
  /** The places of the intercepted tunnels, `MAX_PROXY_INTERCEPT_TUNNELS` per principal: a count of their own, apart from the blind tunnels'. */
  interceptSlots: ConnectSlots;
  tunnels: TunnelHost;
  timeoutMs: number;
  /** Whether `close()` began, read at each step. */
  closed: () => boolean;
  gate: (caller: CallerContext, operation: string) => Refusal | undefined;
  hostRefused: (
    caller: CallerContext,
    authority: string,
    operation: string,
    refusal: Refusal,
  ) => Refusal;
  passLimited: (caller: CallerContext) => Refusal | undefined;
  passRecorded: (pass: Pass, error?: ErrorCode) => Refusal | undefined;
  passRefused: (pass: Pass, refusal: Refusal) => Refusal;
  refuseConnect: (socket: Socket, refusal: Refusal, given?: ProxyReported) => void;
  /** A handshake on the primary chain that failed, its caller's. */
  handshakeFailed: (caller: CallerContext) => void;
  journal: (
    caller: CallerContext,
    served: Pick<ProxyServed, "method" | "target" | "status">,
  ) => void;
}

export interface ConnectPath {
  tunnelAdmitted: (
    req: IncomingMessage,
    socket: Socket,
    held: HeldConnect,
    listener: ConnectListener,
  ) => Promise<void>;
}

/** A CONNECT's authority as the URL parser spells it — the spelling a spec's `deny` and `hosts` are judged on; `undefined` where it does not parse. */
function authorityUrl(authority: string): URL | undefined {
  try {
    return new URL(`https://${authority}`);
  } catch {
    return undefined;
  }
}

const CLASSICAL_EXPIRED_MESSAGE = `CONNECT is not enabled for this agent: the classical proxy CA has expired (harpoc proxy ca init --classical --force, then restart server start --proxy); ${PLAIN_HTTP_MODE}`;

function tunnelLimit(kind: "Intercepted" | "Blind", cap: number): VaultError {
  return new VaultError(
    ErrorCode.RATE_LIMIT_EXCEEDED,
    `${kind} tunnel limit exceeded: ${cap} open tunnels per principal`,
    { retry_after_ms: 1_000 },
  );
}

export function createConnectPath(state: ConnectPathState): ConnectPath {
  const { engine, budget, passSpecs, classical, passTunnels, interceptSlots, tunnels } = state;
  const { timeoutMs, closed } = state;
  const { admit, tunnelled, bounded } = state.admission;
  const { gate, hostRefused, passLimited, passRecorded, passRefused, refuseConnect, journal } =
    state;

  /** The classical chain for an agent it is for — type `agent` and that id, as `passConnectSpec` reads a spec's —, by a token or without one; the primary one for every other principal. */
  function chainOf(caller: CallerContext): CaChain {
    if (caller.principal_type !== TokenPrincipalType.AGENT) return "primary";
    return classical?.agents.has(caller.principal_id) === true ? "classical" : "primary";
  }

  async function tunnelAdmitted(
    req: IncomingMessage,
    socket: Socket,
    held: HeldConnect,
    listener: ConnectListener,
  ): Promise<void> {
    /** What this CONNECT has given its refusal's report: its caller once admitted, its operation once its target parsed. */
    let given: ProxyReported | undefined;
    const refused = (refusal: Refusal): void => {
      held.drop();
      refuseConnect(socket, refusal, given);
    };
    try {
      const auth = await admit(req, listener.trusted, listener.tcp ? socket : undefined);
      if (closed() || socket.destroyed) {
        socket.destroy();
        return;
      }
      if ("error" in auth) return refused(bounded(auth));
      const key = refusalBudgetKey(auth.caller);
      if (budget.spent(key)) return refused(budgetExceeded(budget.remainingMs(key)));
      given = reportedCaller(auth.caller);
      const target = parseConnectTarget(req.url ?? "");
      if (!target.ok) {
        return refused({ status: 400, error: VaultError.invalidInput(target.message) });
      }
      const operation = connectOperation(target.authority);
      given = { ...given, operation: reportedText(operation) };
      if (auth.token === undefined) {
        const refusal = gate(auth.caller, operation);
        if (refusal !== undefined) return refused(refusal);
      }
      const tunnel: Tunnel = {
        authority: target.authority,
        host: target.host,
        port: target.port,
        peer: socket.remoteAddress ? normalizeSocketPeer(socket.remoteAddress) : undefined,
        ...(auth.token === undefined ? { trusted: auth.trusted } : { token: auth.raw }),
      };
      const chain = chainOf(auth.caller);
      const chainExpired = chain === "classical" && classical?.expired === true;
      const { ca } = listener;
      const named = ca !== undefined && hostPermitted({ hosts: ca.hosts }, target.host);
      if (!named || chainExpired) {
        const spec = passConnectSpec(passSpecs, auth.caller);
        if (spec === undefined) {
          if (named) {
            return refused({
              status: 501,
              error: VaultError.invalidInput(CLASSICAL_EXPIRED_MESSAGE),
            });
          }
          return denied(auth.caller, tunnel, ca === undefined ? "no_ca" : "ca", refused);
        }
        const url = authorityUrl(target.authority);
        if (url === undefined) return denied(auth.caller, tunnel, "spec", refused);
        if (passConnectDenies(spec, url.hostname, target.port)) {
          return denied(auth.caller, tunnel, "deny", refused);
        }
        if (!passConnectAdmits(spec.entries, url.hostname, target.port)) {
          return denied(auth.caller, tunnel, "spec", refused);
        }
        await blindTunnel(socket, held, refused, auth.caller, spec, tunnel, url);
        return;
      }
      intercepted(socket, held, refused, auth.caller, tunnel, ca.leaves, chain);
    } catch (err) {
      // An expired CA refuses every leaf: the admitted caller gets CERT_EXPIRED and its status.
      if (err instanceof VaultError) return refused({ status: statusOf(err), error: err });
      // The generic 500 names nothing of what the CONNECT gave before the fault.
      given = undefined;
      return refused({ status: 500, error: internalProxyError() });
    }
  }

  /**
   * An intercepted tunnel to a host among the CA's names: a place under
   * `MAX_PROXY_INTERCEPT_TUNNELS` open intercepted tunnels of the caller's
   * principal (else `429`, no row and no charge) → the host's leaf on `chain` →
   * `200` and the TLS tunnel. The place is taken before the leaf is chosen, so a
   * CONNECT refused at the cap has asked for no leaf and holds no place; it is
   * given back when the raw socket closes, and by every way out before the
   * tunnel opens — a leaf that cannot be made, a client that half-closed.
   */
  function intercepted(
    socket: Socket,
    held: HeldConnect,
    refused: (refusal: Refusal) => void,
    caller: CallerContext,
    tunnel: Tunnel,
    leaves: LeafCache,
    chain: CaChain,
  ): void {
    const slot = interceptSlots.reserve(refusalBudgetKey(caller), MAX_PROXY_INTERCEPT_TUNNELS);
    if (slot === undefined) {
      return refused(
        limiterRefusal(tunnelLimit("Intercepted", MAX_PROXY_INTERCEPT_TUNNELS), "intercepted"),
      );
    }
    let opened = false;
    try {
      const context = leaves.contextFor(tunnel.host, chain);
      if (socket.readableEnded) {
        socket.destroy();
        return;
      }
      socket.once("close", () => slot.free());
      const failed = chain === "primary" ? () => state.handshakeFailed(caller) : undefined;
      tunnels.open(socket, held.release(), tunnel, context, failed);
      opened = true;
    } finally {
      if (!opened) slot.free();
    }
  }

  /** A denied CONNECT, on the host refusal's path (`hostRefused`) under its authority and `CONNECT <host>:<port>`. */
  function denied(
    caller: CallerContext,
    tunnel: Tunnel,
    reason: ProxyConnectDenial,
    refused: (refusal: Refusal) => void,
  ): void {
    const error = VaultError.proxyConnectDenied(tunnel.host, tunnel.port, reason);
    const refusal: Refusal = { status: error.statusCode, error, fields: { reason } };
    return refused(
      hostRefused(caller, tunnel.authority, connectOperation(tunnel.authority), refusal),
    );
  }

  /**
   * A blind tunnel to a host outside the CA's names that the caller's spec
   * admits: a place under the spec's cap of open blind tunnels → the
   * principal's pass bucket → the engine's word that no secret the caller may
   * use through the proxy is allowed for the host, asked each time (else
   * `denied`, `brokered`) → the floor → the `proxy.pass` row → one TCP
   * connection, to the first of the addresses the floor validated that
   * connects (`dialPass`), within `timeoutMs` (else 502, the last attempt's
   * class) → `200`, served to `onServed`, and bytes both ways, the held ones
   * first. The place is freed by every way out before the tunnel opens. A
   * client that reset or half-closed while the floor or the connection was
   * pending gets no tunnel and no row after it was seen; every pending attempt
   * is destroyed. Once `close()` began the floor's outcome writes no row
   * either.
   */
  async function blindTunnel(
    socket: Socket,
    held: HeldConnect,
    refused: (refusal: Refusal) => void,
    caller: CallerContext,
    spec: PassConnectSpec,
    tunnel: Tunnel,
    url: URL,
  ): Promise<void> {
    const admittedAt = performance.now();
    const gone = (): boolean => closed() || socket.destroyed || socket.readableEnded;
    const cap = spec.tunnels ?? MAX_PROXY_PASS_TUNNELS;
    const slot = passTunnels.reserve(refusalBudgetKey(caller), cap);
    if (slot === undefined) {
      return refused(limiterRefusal(tunnelLimit("Blind", cap), "tunnels"));
    }
    let opened = false;
    try {
      const limited = passLimited(caller);
      if (limited !== undefined) return refused(limited);
      let brokered: boolean;
      try {
        brokered = engine.proxyBrokersAuthority(caller, url.origin);
      } catch (err) {
        if (!(err instanceof VaultError)) throw err;
        return refused({ status: statusOf(err), error: err });
      }
      if (brokered) return denied(caller, tunnel, "brokered", refused);
      const pass: Pass = { caller, operation: connectOperation(tunnel.authority) };
      let addresses: string[] | VaultError;
      try {
        addresses = await passFloor(url);
      } catch (err) {
        if (!(err instanceof VaultError)) throw err;
        addresses = err;
      }
      if (closed()) {
        socket.destroy();
        return;
      }
      if (addresses instanceof VaultError) {
        return refused(passRefused(pass, { status: statusOf(addresses), error: addresses }));
      }
      if (gone()) {
        socket.destroy();
        return;
      }
      const unrecorded = passRecorded(pass);
      if (unrecorded !== undefined) return refused(unrecorded);
      const dial = await dialPass(addresses, tunnel.port, timeoutMs, socket);
      if ("failed" in dial) {
        const failure = VaultError.proxyUpstreamFailed(url.origin, dial.failed);
        return refused({ status: failure.statusCode, error: failure });
      }
      if ("gone" in dial || gone()) {
        if ("upstream" in dial) dial.upstream.destroy();
        socket.destroy();
        return;
      }
      const established = passTunnels.open(
        socket,
        held.release(),
        dial.upstream,
        slot,
        admittedAt,
        () => readmitted(tunnel),
      );
      opened = true;
      if (established) {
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

  return { tunnelAdmitted };
}
