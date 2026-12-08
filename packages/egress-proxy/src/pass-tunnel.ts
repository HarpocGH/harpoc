import { createConnection, isIP } from "node:net";
import type { Socket } from "node:net";
import { isPrivateIp, validateUrl } from "@harpoc/core";
import {
  ErrorCode,
  MAX_PROXY_PASS_DIAL_ADDRESSES,
  PROXY_PASS_DIAL_STAGGER_MS,
  PROXY_PASS_TUNNEL_IDLE_MS,
  PROXY_PASS_TUNNEL_RECHECK_MS,
  VaultError,
} from "@harpoc/shared";
import type { ProxyUpstreamFailureReason } from "@harpoc/shared";
import { CONNECT_ESTABLISHED } from "./connect.js";
import { hostAddresses, refusedAddress } from "./pass-floor.js";
import { failureClass } from "./upstream.js";

/** `localhost` and every name under it, with or without the root's dot: a resolver may answer them from its own table. */
const LOOPBACK_NAME = /(?:^|\.)localhost\.?$/;

function blocked(hostname: string, why: string): VaultError {
  return new VaultError(ErrorCode.SSRF_BLOCKED, `SSRF blocked: ${hostname} ${why}`);
}

/**
 * A blind tunnel's floor: `validateUrl` over the target, and beside it the
 * tunnel's own rule, since that floor admits loopback — no loopback name, and
 * every address the validation returned public (no loopback, private,
 * link-local or unspecified one, in any spelling `URL` reads as one), none of
 * the vault host's own interface addresses, read now, and none in a non-global
 * range (`refusedAddress`). Resolves with the addresses to dial: the first
 * `MAX_PROXY_PASS_DIAL_ADDRESSES` the validation's lookup returned, in its
 * order, or the literal as `URL` spells it — never the CONNECT's text, never a
 * second lookup.
 */
export async function passFloor(url: URL): Promise<string[]> {
  if (LOOPBACK_NAME.test(url.hostname)) throw blocked(url.hostname, "is a loopback name");
  const validated = await validateUrl(url.origin);
  const literal = validated.url.hostname.replace(/^\[|\]$/g, "");
  const addresses = validated.resolvedAddresses ?? (isIP(literal) === 0 ? [] : [literal]);
  if (addresses.length === 0 || addresses.some((each) => isPrivateIp(each))) {
    throw blocked(
      url.hostname,
      "resolves to a loopback, private, link-local or unspecified address",
    );
  }
  const own = hostAddresses();
  if (addresses.some((each) => refusedAddress(each, own))) {
    throw blocked(
      url.hostname,
      "resolves to one of the vault host's own addresses or a non-global one",
    );
  }
  return addresses.slice(0, MAX_PROXY_PASS_DIAL_ADDRESSES);
}

/** How a dial ended: connected, failed (the last attempt's class, never its text), or the client left first. */
export type PassDial =
  { upstream: Socket } | { failed: ProxyUpstreamFailureReason | undefined } | { gone: true };

function connectPass(address: string, port: number): Socket {
  return createConnection({ host: address, port, allowHalfOpen: true });
}

/**
 * One TCP connection to the first of `addresses` that connects, within
 * `timeoutMs`: at most `MAX_PROXY_PASS_DIAL_ADDRESSES` of them, tried in turn —
 * the next starts when the one before failed, or after
 * `PROXY_PASS_DIAL_STAGGER_MS` without a connection. The first to connect is
 * kept and every other attempt destroyed; where all fail, the dial fails with
 * the class of the last address's failure. A client that closes or half-closes
 * meanwhile ends every attempt.
 */
export function dialPass(
  addresses: readonly string[],
  port: number,
  timeoutMs: number,
  client: Socket,
  connect: (address: string, port: number) => Socket = connectPass,
): Promise<PassDial> {
  const candidates = addresses.slice(0, MAX_PROXY_PASS_DIAL_ADDRESSES);
  return new Promise((resolve) => {
    const attempts: Socket[] = [];
    let failures = 0;
    let last: ProxyUpstreamFailureReason | undefined;
    let settled = false;
    let stagger: ReturnType<typeof setTimeout> | undefined;
    const settle = (dial: PassDial): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(stagger);
      client.off("close", left);
      client.off("end", left);
      for (const attempt of attempts) {
        if (!("upstream" in dial) || attempt !== dial.upstream) attempt.destroy();
      }
      resolve(dial);
    };
    const start = (): void => {
      const index = attempts.length;
      const address = candidates[index];
      if (address === undefined) return;
      const attempt = connect(address, port);
      attempts.push(attempt);
      attempt.on("error", () => attempt.destroy());
      attempt.once("connect", () => settle({ upstream: attempt }));
      attempt.once("error", (err: unknown) => {
        if (settled) return;
        failures += 1;
        if (index === candidates.length - 1) last = failureClass(err);
        if (failures === candidates.length) return settle({ failed: last });
        if (index === attempts.length - 1) start();
      });
      clearTimeout(stagger);
      if (attempts.length < candidates.length) {
        stagger = setTimeout(start, PROXY_PASS_DIAL_STAGGER_MS);
      }
    };
    const left = (): void => settle({ gone: true });
    const timer = setTimeout(() => settle({ failed: "timeout" }), timeoutMs);
    client.once("close", left);
    client.once("end", left);
    start();
  });
}

/** The refusal at a cap of `cap` open tunnels: `retry-after: 1`. */
export function passTunnelLimit(cap: number): VaultError {
  return new VaultError(
    ErrorCode.RATE_LIMIT_EXCEEDED,
    `Blind tunnel limit exceeded: ${cap} open tunnels per principal`,
    { retry_after_ms: 1_000 },
  );
}

/** A principal's place under the cap, held from the cap's check until its tunnel closes or the attempt ends. */
export interface PassSlot {
  free(): void;
}

export interface PassTunnels {
  /** A place under `cap` open tunnels for the principal keyed `principal`; `undefined` at the cap. */
  reserve(principal: string, cap: number): PassSlot | undefined;
  /**
   * Answer the CONNECT `200` and carry bytes both ways, `head` — every byte
   * the client sent behind the CONNECT — upstream first. Once
   * `PROXY_PASS_TUNNEL_RECHECK_MS` have passed since the admission was last
   * checked (`admittedAt`, `performance.now()`), `readmitted` checks it again
   * before the `200` and before a byte is carried; a refusal destroys both
   * ends. The slot is freed when either end closes. `false` where the check
   * before the `200` refused: the client is destroyed in its place.
   */
  open(
    client: Socket,
    head: Buffer,
    upstream: Socket,
    slot: PassSlot,
    admittedAt: number,
    readmitted: () => boolean,
  ): boolean;
  /** Destroy every open blind tunnel. */
  close(): void;
}

/**
 * The blind tunnels: no TLS is ended and nothing is read. A tunnel silent in
 * both directions for `PROXY_PASS_TUNNEL_IDLE_MS` is destroyed; a half-close
 * is passed on to the other end, and a side that cannot take more pauses the
 * other until it drains.
 */
export function createPassTunnels(): PassTunnels {
  const held = new Map<string, number>();
  const live = new Set<() => void>();

  return {
    reserve(principal, cap) {
      const count = held.get(principal) ?? 0;
      if (count >= cap) return undefined;
      held.set(principal, count + 1);
      let freed = false;
      return {
        free() {
          if (freed) return;
          freed = true;
          const left = (held.get(principal) ?? 1) - 1;
          if (left === 0) held.delete(principal);
          else held.set(principal, left);
        },
      };
    },

    open(client, head, upstream, slot, admittedAt, readmitted) {
      let checkedAt = admittedAt;
      let lastByteAt = performance.now();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const end = (): void => {
        client.destroy();
        upstream.destroy();
      };
      const closed = (): void => {
        if (!live.delete(end)) return;
        clearTimeout(timer);
        slot.free();
        end();
      };
      live.add(end);
      client.once("close", closed);
      upstream.once("close", closed);
      const fresh = (): boolean => {
        const now = performance.now();
        lastByteAt = now;
        if (now - checkedAt <= PROXY_PASS_TUNNEL_RECHECK_MS) return true;
        if (!readmitted()) return false;
        checkedAt = now;
        return true;
      };
      const idle = (): void => {
        const silentMs = performance.now() - lastByteAt;
        if (silentMs >= PROXY_PASS_TUNNEL_IDLE_MS) return end();
        timer = setTimeout(idle, PROXY_PASS_TUNNEL_IDLE_MS - silentMs);
      };
      const carry =
        (from: Socket, to: Socket) =>
        (chunk: Buffer): void => {
          if (!fresh()) return end();
          if (!to.write(chunk)) from.pause();
        };
      if (!fresh()) {
        end();
        return false;
      }
      timer = setTimeout(idle, PROXY_PASS_TUNNEL_IDLE_MS);
      client.write(CONNECT_ESTABLISHED);
      if (head.length > 0) upstream.write(head);
      client.on("data", carry(client, upstream));
      upstream.on("data", carry(upstream, client));
      upstream.on("drain", () => client.resume());
      client.on("drain", () => upstream.resume());
      client.on("end", () => upstream.end());
      upstream.on("end", () => client.end());
      if (!upstream.writableNeedDrain) client.resume();
      return true;
    },

    close() {
      for (const end of [...live]) end();
    },
  };
}
