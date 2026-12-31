import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { loopbackBindAddress } from "@harpoc/core";
import type { LoopbackBind, VaultEngine } from "@harpoc/core";
import type { CertManager } from "@harpoc/cert-manager";
import type { OAuthManager } from "@harpoc/oauth-proxy";
import {
  assertBindAllowed,
  buildAllowedHostSet,
  errnoOf,
  ErrorCode,
  VaultError,
  VaultState,
} from "@harpoc/shared";
import { createApp } from "./app.js";

export interface ServerOptions {
  engine: VaultEngine;
  port?: number;
  /** Bind address. Loopback by default (thesis §4.1); override for shared/team deployments. */
  hostname?: string;
  /**
   * Host names clients reach this listener by. Required for a
   * non-loopback bind; additive on loopback, where 127.0.0.1, ::1 and
   * localhost are always allowed, and under the name localhost the address
   * bound for it.
   */
  allowedHosts?: readonly string[];
  /** Optional managers; `createApp` constructs REST-appropriate defaults otherwise. */
  oauthManager?: OAuthManager;
  certManager?: CertManager;
  /** Absolute path to the built Web UI; served at /ui when set. */
  uiDir?: string;
  /** A listener's error after its bind (an accept failure), value-free: `INTERNAL_ERROR` naming the address and the errno; without it the error is ignored. */
  onListenerError?: (err: VaultError) => void;
}

const LABEL = "REST API";

function tcpAddress(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${String(port)}` : `${host}:${String(port)}`;
}

function listenRefusal(err: unknown, host: string, port: number): VaultError {
  const errno = errnoOf(err);
  const address = tcpAddress(host, port);
  const message =
    errno === "EADDRINUSE"
      ? `${LABEL}: another process is listening on ${address} (EADDRINUSE)`
      : `${LABEL}: cannot listen on ${address} (${errno ?? "unknown error"})`;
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
    ? VaultError.invalidInput(`${LABEL}: localhost resolves to an address that is not loopback`)
    : listenRefusal(bind.failure, host, port);
}

function listenerFailure(err: unknown, host: string, port: number): VaultError {
  const errno = errnoOf(err);
  return new VaultError(
    ErrorCode.INTERNAL_ERROR,
    `${LABEL}: the listener on ${tcpAddress(host, port)} failed (${errno ?? "unknown error"})`,
    errno === undefined ? undefined : { errno },
  );
}

export async function startServer(options: ServerOptions): Promise<ReturnType<typeof serve>> {
  const { engine, port = 3000, hostname = "127.0.0.1", onListenerError } = options;

  if (engine.getState() === VaultState.SEALED) {
    throw VaultError.vaultLocked();
  }

  // A non-loopback bind is refused without an allowed host — the
  // former warning was the only notice, and a launcher's log pipe swallowed it.
  assertBindAllowed(hostname, options.allowedHosts ?? []);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw VaultError.invalidInput(`${LABEL}: port ${String(port)} is not 0-65535`);
  }
  const bind = await loopbackBindAddress(hostname);
  if (!bind.ok) throw bindRefusal(bind, hostname, port);
  const allowedHostSet = buildAllowedHostSet(hostname, options.allowedHosts ?? [], bind.address);

  const app = createApp(engine, { ...options, allowedHostSet });

  const server = serve({ fetch: app.fetch, port, hostname: bind.address });
  // `serve` returns before the socket is listening and reports a failed bind
  // only as an `error` event on the server it already handed back.
  // Without this the process died on an unhandled EADDRINUSE — and the start
  // row had already been written for a listener that never came up.
  const boundPort = await new Promise<number>((resolve, reject) => {
    const closed = (): void => reject(listenRefusal(undefined, hostname, port));
    const refuse = (err: Error): void => {
      server.removeListener("close", closed);
      reject(listenRefusal(err, hostname, port));
    };
    server.once("error", refuse);
    server.once("close", closed);
    server.once("listening", () => {
      server.removeListener("error", refuse);
      server.removeListener("close", closed);
      const bound = (server.address() as AddressInfo).port;
      server.on("error", (err: Error) => onListenerError?.(listenerFailure(err, hostname, bound)));
      resolve(bound);
    });
  });

  try {
    // One row per listener start, after the bind so it carries the
    // bound port — `port: 0` records the port the kernel gave. An unwritable
    // row undoes the bind: no record, no listener.
    engine.auditServerStart({
      transport: "rest",
      tokenless: false,
      port: boundPort,
      host: hostname,
    });
  } catch (err) {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
    throw err;
  }

  console.log(`[harpoc] REST API listening on ${hostname}:${boundPort}`);

  return server;
}
