import { connect } from "node:net";
import type { Socket } from "node:net";
import { Duplex } from "node:stream";
import { connect as tlsConnect } from "node:tls";
import type { ConnectionOptions, SecureVersion, TLSSocket } from "node:tls";
import type { MockInstance } from "vitest";
import { TOKENS } from "./engine-double.js";
import { PROXY_CLIENT_TIMEOUT_MS } from "./proxy-client.js";

/** The status line of the proxy's `200` to a CONNECT. */
export const ESTABLISHED = "HTTP/1.1 200 Connection Established";

export interface TunnelOpen {
  /** The proxy's answer to the CONNECT: its status line and fields, up to the blank line. */
  established: string;
  /** The TLS socket over the tunnel, verified against `ca` — absent when the CONNECT was refused. */
  socket?: TLSSocket;
  /** The refusal's body when the CONNECT was refused. */
  body?: string;
}

export type TunnelCall = {
  /** The CONNECT target, `<host>:<port>`. */
  authority: string;
  /** The raw CONNECT fields after the request line (each `Name: value`); `Host` is added. */
  fields: string[];
  /** The CA the client trusts for the tunnel's leaf. */
  ca: string;
  /** The ALPN protocols the client offers; none by default. */
  alpn?: string[];
  /** The key-exchange groups the client offers; node's default list unless given. */
  ecdhCurve?: string;
  /** The newest TLS version the client speaks; node's default unless given. */
  maxVersion?: SecureVersion;
} & (
  | { port: number }
  | { /** The proxy's Unix socket, in place of its TCP port. */ socketPath: string }
);

function readHead(socket: Socket): Promise<{ head: string; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    let buffered = Buffer.alloc(0);
    const onData = (chunk: Buffer): void => {
      buffered = Buffer.concat([buffered, chunk]);
      const end = buffered.indexOf("\r\n\r\n");
      if (end === -1) return;
      socket.removeListener("data", onData);
      socket.pause();
      resolve({
        head: buffered.subarray(0, end).toString("latin1"),
        rest: buffered.subarray(end + 4),
      });
    };
    socket.on("data", onData);
    socket.once("error", reject);
    socket.once("close", () => reject(new Error("the proxy closed before answering the CONNECT")));
  });
}

function connectRequest(call: TunnelCall): string {
  return [
    `CONNECT ${call.authority} HTTP/1.1`,
    `Host: ${call.authority}`,
    ...call.fields,
    "",
    "",
  ].join("\r\n");
}

function rawConnection(call: TunnelCall): Socket {
  const raw = "socketPath" in call ? connect(call.socketPath) : connect(call.port, "127.0.0.1");
  raw.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => raw.destroy(new Error("CONNECT timed out")));
  return raw;
}

/** The refusal's body: every byte after the head until the proxy closes. */
async function refusalBody(raw: Socket, rest: Buffer): Promise<string> {
  const chunks: Buffer[] = [rest];
  raw.on("data", (chunk: Buffer) => chunks.push(chunk));
  raw.resume();
  await new Promise<void>((resolve) => raw.once("close", () => resolve()));
  return Buffer.concat(chunks).toString("utf8");
}

function tlsOptions(call: TunnelCall, socket: Duplex): ConnectionOptions {
  const host = call.authority.slice(0, call.authority.lastIndexOf(":")).replace(/^\[|\]$/g, "");
  return {
    socket,
    ca: call.ca,
    ...(/^[\d.]+$|:/.test(host) ? {} : { servername: host }),
    host,
    ...(call.alpn === undefined ? {} : { ALPNProtocols: call.alpn }),
    ...(call.ecdhCurve === undefined ? {} : { ecdhCurve: call.ecdhCurve }),
    ...(call.maxVersion === undefined ? {} : { maxVersion: call.maxVersion }),
  };
}

/** A CONNECT written by hand, then TLS over the tunnel when the proxy answers 200. */
export async function openTunnel(call: TunnelCall): Promise<TunnelOpen> {
  const raw = rawConnection(call);
  raw.write(connectRequest(call));
  const { head, rest } = await readHead(raw);
  if (!head.startsWith("HTTP/1.1 200 ")) {
    return { established: head, body: await refusalBody(raw, rest) };
  }
  const socket = await new Promise<TLSSocket>((resolve, reject) => {
    const tls = tlsConnect(tlsOptions(call, raw), () => resolve(tls));
    tls.once("error", reject);
  });
  return { established: head, socket };
}

export type EagerTunnelCall = TunnelCall & {
  /** Until it settles only the CONNECT is written, then the TLS hello; without it the hello rides the CONNECT's own write. */
  helloAfter?: Promise<unknown>;
};

/**
 * A client that starts TLS without waiting for the proxy's answer: its TLS
 * hello is written in the CONNECT's own write, or after it once `helloAfter`
 * settles; the answer is read off the connection before TLS sees a byte.
 */
export async function openEagerTunnel(call: EagerTunnelCall): Promise<TunnelOpen> {
  const raw = rawConnection(call);
  const request = Buffer.from(connectRequest(call), "latin1");
  let first = true;
  // A write the proxy's close refuses (EPIPE on a Unix socket) ends nothing here: the
  // closed connection reaches TLS as its end, and a handshake it cuts fails there.
  const sent = (callback: () => void) => (): void => callback();
  // The TLS socket takes its half-open mode from its transport: closed, as a net.Socket's.
  const wire = new Duplex({
    allowHalfOpen: false,
    read() {},
    write(chunk: Buffer, _encoding, callback) {
      if (!first) {
        raw.write(chunk, sent(callback));
        return;
      }
      first = false;
      if (call.helloAfter === undefined) {
        raw.write(Buffer.concat([request, chunk]), sent(callback));
        return;
      }
      raw.write(request);
      void call.helloAfter.then(() => raw.write(chunk, sent(callback)));
    },
    final(callback) {
      raw.end();
      callback();
    },
  });
  const tls = tlsConnect(tlsOptions(call, wire));
  const secured = new Promise<void>((resolve, reject) => {
    tls.once("secureConnect", () => resolve());
    tls.once("error", reject);
    tls.once("close", () => reject(new Error("the tunnel closed before its TLS handshake")));
  });
  secured.catch(() => undefined);
  const { head, rest } = await readHead(raw);
  if (!head.startsWith("HTTP/1.1 200 ")) {
    tls.destroy();
    return { established: head, body: await refusalBody(raw, rest) };
  }
  raw.on("error", () => undefined);
  if (rest.length > 0) wire.push(rest);
  raw.on("data", (chunk: Buffer) => wire.push(chunk));
  raw.once("end", () => wire.push(null));
  raw.once("close", () => wire.destroy());
  raw.resume();
  await secured;
  return { established: head, socket: tls };
}

/** Write `text` into an open tunnel and resolve with every byte until the server ends the connection. */
export function exchangeInTunnel(socket: TLSSocket, text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () =>
      socket.destroy(new Error("tunnel exchange timed out")),
    );
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("error", reject);
    socket.once("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
    socket.write(text);
  });
}

/** Write `text` into an open tunnel and resolve with the one response it answers — its head and `content-length` bytes of body —, the tunnel left open. */
export function answerInTunnel(socket: TLSSocket, text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let answer = Buffer.alloc(0);
    const done = (): void => {
      clearTimeout(deadline);
      socket.off("data", read);
      socket.off("close", closed);
    };
    const read = (chunk: Buffer): void => {
      answer = Buffer.concat([answer, chunk]);
      const end = answer.indexOf("\r\n\r\n");
      if (end === -1) return;
      const length = /\r\ncontent-length: (\d+)\r\n/i.exec(
        `${answer.subarray(0, end).toString("latin1")}\r\n`,
      );
      if (length === null || answer.length < end + 4 + Number(length[1])) return;
      done();
      resolve(answer.toString("latin1"));
    };
    const closed = (): void => {
      done();
      reject(new Error("the tunnel closed before its response ended"));
    };
    const deadline = setTimeout(() => {
      done();
      reject(new Error("the response did not end in time"));
    }, PROXY_CLIENT_TIMEOUT_MS);
    socket.on("data", read);
    socket.once("close", closed);
    socket.write(text);
  });
}

/** A CONNECT's `Proxy-Authorization` field for `token`, `TOKENS.use` unless given. */
export const fields = (token: string = TOKENS.use): string[] => [
  `Proxy-Authorization: Bearer ${token}`,
];

/** A CONNECT to `authority` written by hand, `lines` its fields after `Host`. */
export const connectText = (authority: string, lines: string[] = fields()): string =>
  `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${lines.map((line) => `${line}\r\n`).join("")}\r\n`;

export interface Blind {
  /** The proxy's answer to the CONNECT: its status line and fields, up to the blank line. */
  head: string;
  socket: Socket;
  /** Every byte the proxy sent after the head, so far, as latin1. */
  read(): string;
  closed: Promise<void>;
}

/** A refused CONNECT as `refusedConnect` reads it. */
export interface RefusedConnect {
  lines: string[];
  body: { error: string; message: string };
}

/** A suite's proxy for its raw CONNECT clients: its TCP port, read at each CONNECT, and the list its teardown destroys, each client socket pushed to it as it opens. */
export interface ConnectTarget {
  port: () => number;
  clients: Socket[];
}

export interface ConnectClients {
  connectBlind(authority: string, options?: { fields?: string[]; early?: string }): Promise<Blind>;
  refusedConnect(authority: string, lines?: string[]): Promise<RefusedConnect>;
}

/** The raw CONNECT clients of the suite whose proxy `target` names. */
export function connectClients(target: ConnectTarget): ConnectClients {
  /** A CONNECT written by hand, `early` in its own write; resolves with the answer's head and the raw socket, which stays open. */
  function connectBlind(
    authority: string,
    options: { fields?: string[]; early?: string } = {},
  ): Promise<Blind> {
    return new Promise((resolve, reject) => {
      const socket = connect(target.port(), "127.0.0.1");
      target.clients.push(socket);
      socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => socket.destroy());
      socket.on("error", () => undefined);
      const closed = new Promise<void>((done) => socket.once("close", () => done()));
      let buffered = Buffer.alloc(0);
      let head: string | undefined;
      socket.on("data", (chunk: Buffer) => {
        buffered = Buffer.concat([buffered, chunk]);
        if (head !== undefined) return;
        const end = buffered.indexOf("\r\n\r\n");
        if (end === -1) return;
        head = buffered.subarray(0, end).toString("latin1");
        buffered = buffered.subarray(end + 4);
        resolve({ head, socket, read: () => buffered.toString("latin1"), closed });
      });
      socket.once("close", () => {
        if (head === undefined) reject(new Error("the proxy closed before answering the CONNECT"));
      });
      socket.write(connectText(authority, options.fields ?? fields()) + (options.early ?? ""));
    });
  }

  /** A refused CONNECT: its status line, its fields and its JSON body, once the proxy closed; a tunnel opened instead is closed at once, its body empty. */
  async function refusedConnect(
    authority: string,
    lines: string[] = fields(),
  ): Promise<RefusedConnect> {
    const blind = await connectBlind(authority, { fields: lines });
    if (blind.head === ESTABLISHED) {
      blind.socket.destroy();
      return { lines: [blind.head], body: { error: "", message: "" } };
    }
    await blind.closed;
    return {
      lines: blind.head.split("\r\n"),
      body: JSON.parse(Buffer.from(blind.read(), "latin1").toString("utf8")) as {
        error: string;
        message: string;
      },
    };
  }

  return { connectBlind, refusedConnect };
}

/**
 * A raw CONNECT whose client, once the proxy has answered and ended its side, keeps its own end
 * open; resolves with the answer's status line and the client's socket.
 */
export function refusedHeldOpen(
  target: number,
  text: string,
): Promise<{ status: string; socket: Socket }> {
  return new Promise((resolve, reject) => {
    const socket = connect({ port: target, host: "127.0.0.1", allowHalfOpen: true });
    const chunks: Buffer[] = [];
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () =>
      socket.destroy(new Error("the refusal never arrived")),
    );
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("error", reject);
    socket.once("end", () => {
      socket.setTimeout(0);
      const answer = Buffer.concat(chunks).toString("latin1");
      resolve({ status: answer.slice(0, answer.indexOf("\r\n")), socket });
    });
    socket.write(text);
  });
}

/** The proxy's side of each CONNECT refused while `ended` watched `Socket.prototype.end`: the socket its answer was written to. */
export function refusedSides(ended: MockInstance): Socket[] {
  return ended.mock.calls.flatMap((call, index) =>
    typeof call[0] === "string" && call[0].startsWith("HTTP/1.1 ")
      ? [ended.mock.contexts[index] as Socket]
      : [],
  );
}

/** Settles once `socket` emits `close` — asked before the act that closes it: `socket.closed` turns true before net emits the event. */
export function closeOf(socket: Socket): Promise<void> {
  return new Promise((resolve) => socket.once("close", () => resolve()));
}

/** Settles once `socket` has emitted `event`, at once where it already has. */
export function emitted(socket: Socket, event: "end" | "close"): Promise<void> {
  if (event === "end" ? socket.readableEnded : socket.destroyed) return Promise.resolve();
  return new Promise((resolve) => socket.once(event, () => resolve()));
}
