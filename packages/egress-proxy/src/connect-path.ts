import type { IncomingMessage } from "node:http";
import type { Socket } from "node:net";
import { MAX_PROXY_PASS_TUNNELS, VaultError, normalizeSocketPeer } from "@harpoc/shared";
import type { CallerContext, ErrorCode, ProxyConnectDenial } from "@harpoc/shared";
import {
  budgetExceeded,
  internalProxyError,
  reportedCaller,
  reportedText,
  reportedWith,
  retryAfter,
  statusOf,
} from "./admission.js";
import type { Admission, Refusal } from "./admission.js";
import { hostPermitted } from "./ca.js";
import type { LeafCache } from "./ca.js";
import { parseConnectTarget } from "./connect.js";
import type { HeldConnect, TrustedConsumer, Tunnel, TunnelHost } from "./connect.js";
import { passConnectSpec, passConnectTarget } from "./pass-connect.js";
import type { PassConnectSpec } from "./pass-connect.js";
import { dialPass, passFloor, passTunnelLimit } from "./pass-tunnel.js";
import type { PassTunnels } from "./pass-tunnel.js";
import type { Pass, ProxyEngine, ProxyReported, ProxyServed } from "./proxy.js";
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
  passTunnels: PassTunnels;
  tunnels: TunnelHost;
  timeoutMs: number;
  /** Whether `close()` began, read at each step. */
  closed: () => boolean;
  gate: (caller: CallerContext, operation: string) => Refusal | undefined;
  audited: (caller: CallerContext, operation: string, refusal: Refusal) => Refusal;
  passLimited: (caller: CallerContext) => Refusal | undefined;
  passRecorded: (pass: Pass, error?: ErrorCode) => Refusal | undefined;
  passRefused: (pass: Pass, refusal: Refusal) => Refusal;
  refuseConnect: (socket: Socket, refusal: Refusal) => void;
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

export function createConnectPath(state: ConnectPathState): ConnectPath {
  const { engine, budget, passSpecs, passTunnels, tunnels, timeoutMs, closed } = state;
  const { admit, tunnelled } = state.admission;
  const { gate, audited, passLimited, passRecorded, passRefused, refuseConnect, journal } = state;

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
      refuseConnect(socket, { ...refusal, fields: reportedWith(given, refusal.fields) });
    };
    try {
      const auth = await admit(req, listener.trusted, listener.tcp ? socket : undefined);
      if (closed() || socket.destroyed) {
        socket.destroy();
        return;
      }
      if ("error" in auth) return refused(auth);
      const key = refusalBudgetKey(auth.caller);
      if (budget.spent(key)) return refused(budgetExceeded(budget.remainingMs(key)));
      given = reportedCaller(auth.caller);
      const target = parseConnectTarget(req.url ?? "");
      if (!target.ok) {
        return refused({ status: 400, error: VaultError.invalidInput(target.message) });
      }
      const operation = `CONNECT ${target.authority}`;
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
      if (listener.ca === undefined || !hostPermitted({ hosts: listener.ca.hosts }, target.host)) {
        const spec = passConnectSpec(passSpecs, auth.caller);
        if (spec === undefined) {
          return denied(auth.caller, tunnel, listener.ca === undefined ? "no_ca" : "ca", refused);
        }
        const url = passConnectTarget(spec, target.authority, target.port);
        if (url === undefined) return denied(auth.caller, tunnel, "spec", refused);
        await blindTunnel(socket, held, refused, auth.caller, spec, tunnel, url);
        return;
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
      // The generic 500 names nothing of what the CONNECT gave before the fault.
      given = undefined;
      return refused({ status: 500, error: internalProxyError() });
    }
  }

  /**
   * A denied CONNECT, on the host refusal's path: the first refusal of its
   * authority in the principal's window writes one `access.denied` row
   * `CONNECT <host>:<port>`, charges and is remembered; a repeat is answered
   * with neither, unreported.
   */
  function denied(
    caller: CallerContext,
    tunnel: Tunnel,
    reason: ProxyConnectDenial,
    refused: (refusal: Refusal) => void,
  ): void {
    const key = refusalBudgetKey(caller);
    const error = VaultError.proxyConnectDenied(tunnel.host, tunnel.port, reason);
    const refusal: Refusal = { status: error.statusCode, error, fields: { reason } };
    if (budget.refused(key, tunnel.authority)) return refused({ ...refusal, silent: true });
    const answer = audited(caller, `CONNECT ${tunnel.authority}`, refusal);
    if (answer === refusal) budget.remember(key, tunnel.authority);
    return refused(answer);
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
      const error = passTunnelLimit(cap);
      return refused({
        status: error.statusCode,
        error,
        ...retryAfter(error),
        fields: { limit: "tunnels" },
      });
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
      const pass: Pass = { caller, operation: `CONNECT ${tunnel.authority}` };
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
