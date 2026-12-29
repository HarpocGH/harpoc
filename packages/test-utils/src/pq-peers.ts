import { randomBytes } from "node:crypto";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import type { EventEmitter } from "node:events";
import { createServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import type { SecureContextOptions } from "node:tls";
import { ErrorCode, PQ_TLS_GROUPS, PQ_TLS_MIN_VERSION, VaultError } from "@harpoc/shared";
import { expect, it } from "vitest";
import { expectVaultError } from "./expect-vault-error.js";
import { listenOnLoopback } from "./listen-on-loopback.js";
import type { LoopbackListener } from "./listen-on-loopback.js";

/**
 * The three servers a site that requires a post-quantum key exchange is held against: one with
 * TLS 1.3 and X25519 alone, one with TLS 1.2 at most, and one with the hybrid groups alone.
 */
export type PqPeer = "classical-tls13" | "tls12" | "hybrid-only";

export function pqPeerOptions(peer: PqPeer): SecureContextOptions {
  switch (peer) {
    case "classical-tls13":
      return { ecdhCurve: "X25519", minVersion: "TLSv1.3" };
    case "tls12":
      return { maxVersion: "TLSv1.2" };
    case "hybrid-only":
      return { ecdhCurve: PQ_TLS_GROUPS, minVersion: PQ_TLS_MIN_VERSION };
  }
}

/**
 * What `getEphemeralKeyInfo` may answer of a TLS 1.3 socket, and whether the exchange counts as an
 * agreed one. Core's judgement and the SDK's, which imports nothing of core, are two: a row of each
 * suite runs this table, so that neither takes what the other refuses.
 */
export const KEY_INFO_ANSWERS: readonly { what: string; info: unknown; agreed: boolean }[] = [
  { what: "an empty object", info: {}, agreed: false },
  { what: "null", info: null, agreed: false },
  {
    what: "a hybrid name in another case",
    info: { type: "TLSGroup", name: "x25519mlkem768" },
    agreed: false,
  },
  {
    what: "a classical name",
    info: { type: "ECDH", name: "X25519", size: 253 },
    agreed: false,
  },
  ...["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"].map((name) => ({
    what: name,
    info: { type: "TLSGroup", name },
    agreed: true,
  })),
];

/**
 * Calls `agreed` once for each connection whose key exchange `from`, a TLS server or a server-side
 * `TLSSocket`, agreed to. `secureConnection` is no substitute: of a client that judges its socket
 * and drops it at once it sees a full TLS 1.2 handshake (100 of 100, measured) and none of TLS 1.3
 * nor a resumed one of TLS 1.2 (0), where it waits for the client's last flight. The keys exist
 * before that.
 */
export function onKeyExchange(from: EventEmitter, agreed: () => void): void {
  const seen = new WeakSet<object>();
  from.on("keylog", (_line: Buffer, socket: object = from) => {
    if (seen.has(socket)) return;
    seen.add(socket);
    agreed();
  });
}

export interface PqHttpsServer {
  port: number;
  /** Requests answered, each `200` and `{}`. */
  requests: number;
  /** Connections whose key exchange the server agreed to, a client's that then left among them. */
  agreed: number;
  close(): Promise<void>;
}

export async function startPqHttpsServer(
  peer: PqPeer,
  pair: { cert: string; key: string },
): Promise<PqHttpsServer> {
  const sockets = new Set<Socket>();
  const server = createServer({ ...pair, ...pqPeerOptions(peer) }, (_req, res) => {
    state.requests += 1;
    res.setHeader("content-type", "application/json");
    res.end("{}");
  });
  const state: PqHttpsServer = {
    port: 0,
    requests: 0,
    agreed: 0,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
  onKeyExchange(server, () => (state.agreed += 1));
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  state.port = (server.address() as AddressInfo).port;
  return state;
}

export interface ServerWithoutTls13 {
  port: number;
  /** Hellos answered. */
  hellos: number;
  /** For each connection, once it is closed, what its client sent behind the hello. */
  afterHello: Promise<Buffer>[];
  close(): Promise<void>;
}

const RECORD_HEADER_BYTES = 5;
const SESSION_ID_AT = 43;
const ECDHE_RSA_AES128_GCM_SHA256 = [0xc0, 0x2f];
const RENEGOTIATION_INFO = [0xff, 0x01, 0, 1, 0];

function serverHello(hello: Buffer, minor: number): Buffer {
  const sessionId = hello.subarray(
    SESSION_ID_AT,
    SESSION_ID_AT + 1 + hello.readUInt8(SESSION_ID_AT),
  );
  const extensions = [0, RENEGOTIATION_INFO.length, ...RENEGOTIATION_INFO];
  const body = Buffer.concat([
    Buffer.from([3, minor]),
    randomBytes(32),
    sessionId,
    Buffer.from([...ECDHE_RSA_AES128_GCM_SHA256, 0, ...extensions]),
  ]);
  const record = [0x16, 3, minor, 0, body.length + 4];
  return Buffer.concat([Buffer.from([...record, 2, 0, 0, body.length]), body]);
}

/**
 * A server whose TLS library knows no TLS 1.3. It reads no `supported_versions`, so it answers a
 * hello in its own version without an alert, and the client has to end the handshake (RFC 9846,
 * E.1); node's OpenSSL held to TLS 1.2, the peer `tls12`, sends one. Its hello is all it says: it
 * closes behind it, which a client that takes the version meets as a cut connection.
 */
export async function startServerWithoutTls13(
  answers: "TLSv1.2" | "TLSv1.1" = "TLSv1.2",
): Promise<ServerWithoutTls13> {
  const sockets = new Set<Socket>();
  const server = createTcpServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    let received = Buffer.alloc(0);
    let answeredAt: number | undefined;
    socket.on("data", (chunk: Buffer) => {
      received = Buffer.concat([received, chunk]);
      if (answeredAt !== undefined || received.length < RECORD_HEADER_BYTES) return;
      const end = RECORD_HEADER_BYTES + received.readUInt16BE(3);
      if (received.length < end) return;
      answeredAt = end;
      state.hellos += 1;
      socket.end(serverHello(received, answers === "TLSv1.2" ? 3 : 2));
    });
    state.afterHello.push(
      new Promise((resolve) => {
        socket.on("close", () => {
          sockets.delete(socket);
          resolve(received.subarray(answeredAt));
        });
      }),
    );
  });
  const state: ServerWithoutTls13 = {
    port: 0,
    hellos: 0,
    afterHello: [],
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  state.port = (server.address() as AddressInfo).port;
  return state;
}

export interface LateAlertServer extends LoopbackListener {
  /** The error each request's connection ends with. */
  alert: Error;
  /** Connections taken. */
  connections: number;
}

/**
 * A server of the hybrid groups at which the connection of each request ends with an alert 40 behind
 * the agreed handshake. node's TLS server has no way to send an alert of its choice, so the socket of
 * undici's client, which must run in this process, is given the error once its request has arrived.
 */
export async function startLateAlertServer(pair: {
  cert: string;
  key: string;
}): Promise<LateAlertServer> {
  const alert = Object.assign(
    new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40"),
    { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
  );
  const clients: Socket[] = [];
  const onConnected = (message: unknown): void => {
    clients.push((message as { socket: Socket }).socket);
  };
  subscribe("undici:client:connected", onConnected);
  const server = createServer({ ...pair, ...pqPeerOptions("hybrid-only") }, (req) => {
    clients.find((client) => client.localPort === req.socket.remotePort)?.destroy(alert);
  });
  const { port, close } = await listenOnLoopback(server);
  const state: LateAlertServer = {
    port,
    alert,
    connections: 0,
    close: () => {
      unsubscribe("undici:client:connected", onConnected);
      return close();
    },
  };
  server.on("connection", () => (state.connections += 1));
  return state;
}

/**
 * Registers the three rows of a site under the requirement: `use` makes one call to the server
 * `start` made for the peer, `reached` counts what of it arrived there, `agreed` the key exchanges
 * the server agreed to (`onKeyExchange`). A site that judges its socket refuses a classical
 * exchange itself, so a dropped option leaves `use` and `reached` as they were and shows in
 * `agreed` alone; the served row holds that count above 0, since one that counts nothing would
 * leave the refused rows green whatever the site does.
 */
export function pqPeerRows<S>(site: {
  start(peer: PqPeer): Promise<S>;
  use(server: S): Promise<unknown>;
  reached(server: S): number;
  agreed(server: S): number;
  stop(server: S): Promise<void>;
}): void {
  for (const peer of ["classical-tls13", "tls12"] as const) {
    it(`${peer} is refused, nothing reached the server`, async () => {
      const server = await site.start(peer);
      try {
        await expectVaultError(() => site.use(server), ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
        expect(site.reached(server), "what reached the server").toBe(0);
        expect(site.agreed(server), "key exchanges the server agreed to").toBe(0);
      } finally {
        await site.stop(server);
      }
    });
  }

  it("hybrid-only is served", async () => {
    const server = await site.start("hybrid-only");
    try {
      let thrown: unknown;
      try {
        await site.use(server);
      } catch (err) {
        thrown = err;
      }
      const code = thrown instanceof VaultError ? thrown.code : undefined;
      expect(code).not.toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(site.reached(server), "what reached the server").toBeGreaterThan(0);
      expect(site.agreed(server), "key exchanges the server agreed to").toBeGreaterThan(0);
    } finally {
      await site.stop(server);
    }
  });
}
