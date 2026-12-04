import { connect } from "node:net";
import type { Socket } from "node:net";
import { Duplex } from "node:stream";
import { connect as tlsConnect } from "node:tls";
import type { ConnectionOptions, TLSSocket } from "node:tls";
import { PROXY_CLIENT_TIMEOUT_MS } from "./proxy-client.js";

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
