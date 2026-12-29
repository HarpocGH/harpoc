import { STATUS_CODES, createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { isIP } from "node:net";
import type { Socket } from "node:net";
import { TLSSocket } from "node:tls";
import type { SecureContext } from "node:tls";
import {
  PROXY_CONNECT_HOLD_BYTES,
  PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS,
  VaultError,
} from "@harpoc/shared";
import type { ProxyTrustedBy } from "@harpoc/shared";
import type { ParsedTarget, TargetParse } from "./upstream.js";

/** The consumer a request without `Proxy-Authorization` is served as — a trusted socket's or a trusted uid's —, its secret-name patterns and the way it came in. */
export interface TrustedConsumer {
  consumer: string;
  secrets: readonly string[];
  by: ProxyTrustedBy;
}

/** One CONNECT tunnel: where it leads and who opened it — a token or a consumer, exactly one. */
export type Tunnel = {
  /** `<host>:<port>` as the CONNECT line named it — the host lower-cased, an IPv6 literal bracketed. */
  authority: string;
  /** The host without brackets. */
  host: string;
  port: number;
  /** The client's address, read from the raw socket before the TLS wrap. */
  peer: string | undefined;
} & (
  | {
      /** The raw token the CONNECT carried: every request inside the tunnel is re-verified with it. */
      token: string;
      trusted?: undefined;
    }
  | {
      token?: undefined;
      /** The consumer a tokenless CONNECT was admitted as: every request inside the tunnel is its, gated again. */
      trusted: TrustedConsumer;
    }
);

export type ConnectTargetParse =
  { ok: true; host: string; port: number; authority: string } | { ok: false; message: string };

const CONNECT_TARGET_REFUSAL = "Not a CONNECT target: send CONNECT <host>:<port>";
const TUNNEL_TARGET_REFUSAL =
  "Not a request inside the tunnel: send an origin-form target (/<path>) or the tunnel's own https:// authority";

/** A DNS name or IPv4 literal, or a bracketed IPv6 literal. */
const HOST = String.raw`(?:([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)|\[([0-9A-Fa-f:.]+)\])`;
/** `host:port` (RFC 9110 § 9.3.6), the port required. */
const AUTHORITY = new RegExp(String.raw`^${HOST}:(\d{1,5})$`);
const HOST_ALONE = new RegExp(`^${HOST}$`);

/** Whether a CONNECT line could name `host`, as `URL.hostname` spells it — an IPv6 literal bracketed. */
export function isConnectHost(host: string): boolean {
  return HOST_ALONE.test(host);
}

/** The 200 a tunnel opens with; every client measured accepts the reason phrase (and `OK`). */
export const CONNECT_ESTABLISHED = "HTTP/1.1 200 Connection Established\r\n\r\n";

export function parseConnectTarget(requestUrl: string): ConnectTargetParse {
  const match = AUTHORITY.exec(requestUrl);
  if (!match) return { ok: false, message: CONNECT_TARGET_REFUSAL };
  const name = match[1];
  const v6 = match[2];
  const port = Number(match[3]);
  if (port < 1 || port > 65535) return { ok: false, message: CONNECT_TARGET_REFUSAL };
  if (v6 !== undefined) {
    if (isIP(v6) !== 6) return { ok: false, message: CONNECT_TARGET_REFUSAL };
    const host = v6.toLowerCase();
    return { ok: true, host, port, authority: `[${host}]:${port}` };
  }
  const host = (name as string).toLowerCase();
  return { ok: true, host, port, authority: `${host}:${port}` };
}

export function connectOperation(authority: string): string {
  return `CONNECT ${authority}`;
}

/**
 * The upstream target of a request inside a tunnel: the tunnel's authority
 * and the request's origin-form path, appended as a string (never resolved
 * as a reference). An absolute-form `https://` line naming the tunnel's own
 * authority is read the same way; any other form is refused. The form is
 * `absolute-https`, so a `Location` passes as sent — the client believes it
 * talks to the origin, and a cross-origin follow-up opens its own CONNECT.
 */
export function tunnelTarget(requestUrl: string, tunnel: Tunnel): TargetParse {
  const refused: TargetParse = { ok: false, message: TUNNEL_TARGET_REFUSAL };
  let path = requestUrl;
  if (!requestUrl.startsWith("/")) {
    if (!/^https:\/\//i.test(requestUrl)) return refused;
    let given: URL;
    try {
      given = new URL(requestUrl);
    } catch {
      return refused;
    }
    const tunnelled = new URL(`https://${tunnel.authority}/`);
    if (given.username !== "" || given.password !== "" || given.host !== tunnelled.host) {
      return refused;
    }
    path = `${given.pathname}${given.search}`;
  }
  let url: URL;
  try {
    url = new URL(`https://${tunnel.authority}${path}`);
  } catch {
    return refused;
  }
  url.hash = "";
  const target: ParsedTarget = { url, form: "absolute-https" };
  return { ok: true, target };
}

/** A refusal on the CONNECT's own socket — the status, the JSON body, `connection: close` — before any 200. */
export function connectReply(
  status: number,
  error: VaultError,
  headers: readonly [string, string][] = [],
): string {
  const body = JSON.stringify({ error: error.code, message: error.message });
  const lines = headers.map(([name, value]) => `${name}: ${value}\r\n`).join("");
  return (
    `HTTP/1.1 ${status} ${STATUS_CODES[status] ?? ""}\r\n${lines}` +
    `content-type: application/json\r\ncontent-length: ${Buffer.byteLength(body)}\r\n` +
    `connection: close\r\n\r\n${body}`
  );
}

export interface HeldConnect {
  /** Stop reading: the CONNECT's `head` and every byte read behind it, in order — what the tunnel reads first. */
  release(): Buffer;
  /** Stop holding: the bytes are dropped and the socket is read on, so it closes once the refused client ends its side; one whose client keeps it open stays until `PROXY_REFUSED_CONNECT_LINGER_MS` after its refusal, or the proxy's `close()`, destroys it. */
  drop(): void;
}

/**
 * A CONNECT's bytes while it is admitted — a TLS hello sent before the 200
 * among them — are read into a buffer of its own: a stream that nobody reads
 * never emits `end`, and a half-close must be seen. Once they reach
 * `PROXY_CONNECT_HOLD_BYTES`, its `head` counted, the socket is destroyed: the
 * admission then ends as a reset client's does, unanswered.
 */
export function holdConnect(socket: Socket, head: Buffer): HeldConnect {
  const chunks: Buffer[] = [];
  let held = 0;
  const read = (chunk: Buffer): void => {
    chunks.push(chunk);
    held += chunk.length;
    if (held >= PROXY_CONNECT_HOLD_BYTES) socket.destroy();
  };
  read(head);
  socket.on("data", read);
  return {
    release() {
      socket.pause();
      socket.off("data", read);
      return Buffer.concat(chunks);
    },
    drop() {
      socket.off("data", read);
    },
  };
}

/** The codes the TLS layer answers a client with whose first bytes are an HTTP or a proxy request, or one of whose records, the first or a later one, behind a real hello too, it refuses for the version in the record's header; a handshake that ends unfinished with any other code, or with none, is a failed one. */
const NO_TLS_CODES: ReadonlySet<string | undefined> = new Set([
  "ERR_SSL_HTTP_REQUEST",
  "ERR_SSL_HTTPS_PROXY_REQUEST",
  "ERR_SSL_WRONG_VERSION_NUMBER",
]);

export interface TunnelHost {
  /** Answer the CONNECT 200, wrap the socket in TLS with `context` and serve its requests; `head` is every byte the client sent behind the CONNECT, in order. `handshakeFailed` hears, once the socket has closed, a TLS handshake that ended unfinished after the client's first byte behind the CONNECT, whichever side ended it, `close()` aside; not one whose client's bytes, first or later, behind a real hello too, the TLS layer answered with a code of `NO_TLS_CODES`. */
  open(
    socket: Socket,
    head: Buffer,
    tunnel: Tunnel,
    context: SecureContext,
    handshakeFailed?: () => void,
  ): void;
  /** The tunnel a request arrived on (keyed on `req.socket`, the TLS socket). */
  tunnelOf(req: IncomingMessage): Tunnel | undefined;
  /** Make `res` end its tunnel: not kept alive, and without the `Keep-Alive` header the host set. */
  closing(res: ServerResponse): void;
  /** Destroy every tunnel; in-flight requests are the proxy's to await. */
  close(): void;
}

/**
 * The tunnels' HTTP side: one non-listening `http.Server` that every
 * tunnel's TLS socket is handed to (`emit("connection")`), so keep-alive,
 * framing and the request parser are node's own. ALPN offers `http/1.1`
 * alone — the handler is HTTP/1.1; a client that offers only `h2` fails the
 * handshake with `no_application_protocol`. Until its first request a
 * tunnel is destroyed once `tunnelTimeoutMs` passes without a byte of a
 * request: the deadline runs from the `200`, the bytes of the TLS handshake
 * do not restart it, and node's `headersTimeout` does not apply (this server
 * never listens). Each kept-alive HTTP/1.1 response tells the client
 * `Keep-Alive: timeout=<tunnelTimeoutMs in seconds>`, and after each response
 * the tunnel is held longer than that, `tunnelTimeoutMs +
 * PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS`, so a client that comes back on the
 * second it was told finds it open. The raw socket's deadline is the one
 * timer: node's keep-alive timer, which runs a second longer than its own
 * header names, is off (`keepAliveTimeout = 0`), and the host writes the
 * header itself, for an HTTP/1.1 request node will keep alive — below 1.1 node
 * decides only at the response's head, so none is written. The deadline is
 * suspended while a request is in flight, whose upstream budgets bound it
 * instead.
 */
export function createTunnelHost(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
  tunnelTimeoutMs: number,
): TunnelHost {
  const tunnels = new WeakMap<Socket, Tunnel>();
  const raws = new WeakMap<Socket, { raw: Socket; inFlight: number }>();
  const open = new Set<Socket>();
  const keepAlive = `timeout=${Math.floor(tunnelTimeoutMs / 1000)}`;
  const server = createServer((req, res) => {
    const held = raws.get(req.socket);
    if (held !== undefined) {
      if (held.inFlight === 0) held.raw.setTimeout(0);
      held.inFlight += 1;
      res.once("close", () => {
        held.inFlight -= 1;
        if (held.inFlight === 0 && !held.raw.destroyed) {
          held.raw.setTimeout(tunnelTimeoutMs + PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS);
        }
      });
    }
    if (req.httpVersion === "1.1" && res.shouldKeepAlive) res.setHeader("Keep-Alive", keepAlive);
    handler(req, res);
  });
  server.keepAliveTimeout = 0;
  let closed = false;

  return {
    open(socket, head, tunnel, context, handshakeFailed) {
      if (closed) {
        socket.destroy();
        return;
      }
      open.add(socket);
      socket.once("close", () => open.delete(socket));
      socket.setTimeout(tunnelTimeoutMs);
      socket.on("timeout", () => socket.destroy());
      if (head.length > 0) socket.unshift(head);
      // The TLS wrap reads the socket's handle: no `data` event tells the client's first byte.
      const connectBytes = socket.bytesRead - socket.readableLength;
      let secured = false;
      let spokeNoTls = false;
      socket.once("close", () => {
        if (secured || spokeNoTls || closed) return;
        if (socket.bytesRead > connectBytes) handshakeFailed?.();
      });
      socket.write(CONNECT_ESTABLISHED);
      const tlsSocket = new TLSSocket(socket, {
        isServer: true,
        secureContext: context,
        ALPNProtocols: ["http/1.1"],
      });
      // A client that rejects the leaf or resets mid-handshake ends its own tunnel only.
      tlsSocket.on("error", (err: NodeJS.ErrnoException) => {
        if (NO_TLS_CODES.has(err.code)) spokeNoTls = true;
        tlsSocket.destroy();
      });
      tlsSocket.once("secure", () => {
        secured = true;
      });
      tunnels.set(tlsSocket, tunnel);
      raws.set(tlsSocket, { raw: socket, inFlight: 0 });
      open.add(tlsSocket);
      tlsSocket.once("close", () => open.delete(tlsSocket));
      server.emit("connection", tlsSocket);
    },
    tunnelOf: (req) => tunnels.get(req.socket),
    closing(res) {
      res.shouldKeepAlive = false;
      res.removeHeader("Keep-Alive");
    },
    close() {
      closed = true;
      for (const socket of open) socket.destroy();
      open.clear();
    },
  };
}
