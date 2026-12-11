import { request } from "node:http";
import type { IncomingHttpHeaders, OutgoingHttpHeaders } from "node:http";
import { connect } from "node:net";
import type { Socket } from "node:net";

/** Every request a suite sends has a socket deadline (testing.md: `rawGet` takes one). */
export const PROXY_CLIENT_TIMEOUT_MS = 10_000;

/** undici's fast timer ticks every 499 ms and dates a timer's start back to the tick before: its idle limit can fire up to a tick early, counted from the request's start. */
export const UNDICI_TICK_MS = 499;

/** `settled` once it settles within `PROXY_CLIENT_TIMEOUT_MS`, else a rejection naming `what`. */
export async function inTime(settled: Promise<void>, what: string): Promise<void> {
  let deadline: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      settled,
      new Promise<never>((_, reject) => {
        deadline = setTimeout(() => reject(new Error(what)), PROXY_CLIENT_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(deadline);
  }
}

/** A missing credential's 407 as its client reads it, byte for byte: a CONNECT's on every listener, and a uid's that names no trusted consumer. */
export const MISSING_ANSWER =
  "HTTP/1.1 407 Proxy Authentication Required\r\n" +
  'proxy-authenticate: Basic realm="harpoc"\r\n' +
  'proxy-authenticate: Bearer realm="harpoc"\r\n' +
  "content-type: application/json\r\ncontent-length: 72\r\nconnection: close\r\n\r\n" +
  '{"error":"INVALID_TOKEN","message":"Missing Proxy-Authorization header"}';

export interface ProxyReply {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
  /** Status line, every raw header line and the body — the needle sweep's input. */
  raw: string;
}

export interface ProxyCall {
  /** The request target as the client writes it: `/<host>/<path>` or an absolute URI. */
  path: string;
  port?: number;
  socketPath?: string;
  method?: string;
  headers?: OutgoingHttpHeaders;
  body?: string;
}

/** One request to the proxy over `node:http` (keep-alive off), resolved with the whole reply. */
export function proxyRequest(call: ProxyCall): Promise<ProxyReply> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        ...(call.socketPath === undefined
          ? { host: "127.0.0.1", port: call.port }
          : { socketPath: call.socketPath }),
        path: call.path,
        method: call.method ?? "GET",
        headers: call.headers,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("error", reject);
        res.on("end", () => {
          const body = Buffer.concat(chunks).toString("utf8");
          const lines: string[] = [];
          for (let i = 0; i < res.rawHeaders.length; i += 2) {
            lines.push(`${res.rawHeaders[i] ?? ""}: ${res.rawHeaders[i + 1] ?? ""}`);
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body,
            raw: `${res.statusCode ?? 0} ${res.statusMessage ?? ""}\n${lines.join("\n")}\n\n${body}`,
          });
        });
      },
    );
    req.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () =>
      req.destroy(new Error("proxy request timed out")),
    );
    req.on("error", reject);
    req.end(call.body);
  });
}

export interface ProxyStreamReply {
  status: number;
  headers: IncomingHttpHeaders;
  /** Every body byte that arrived, decoded as UTF-8. */
  body: string;
  /** Node's `IncomingMessage.complete`: the response's terminating chunk arrived. */
  complete: boolean;
  /** From the request's start to the response's close. */
  elapsedMs: number;
}

/**
 * `proxyRequest` for a streamed reply: `onData` runs with each body chunk as
 * it arrives, and the promise resolves when the response closes, whole or cut.
 * It rejects once `deadlineMs` has passed since the request's start.
 */
export function proxyStream(
  call: ProxyCall,
  onData: (chunk: string) => void,
  deadlineMs: number = PROXY_CLIENT_TIMEOUT_MS,
): Promise<ProxyStreamReply> {
  return new Promise((resolve, reject) => {
    const started = performance.now();
    let body = "";
    const req = request({
      ...(call.socketPath === undefined
        ? { host: "127.0.0.1", port: call.port }
        : { socketPath: call.socketPath }),
      path: call.path,
      method: call.method ?? "GET",
      headers: call.headers,
      agent: false,
    });
    const deadline = setTimeout(() => {
      reject(
        new Error(
          `the streamed request outlived its ${deadlineMs} ms deadline, ${body.length} body characters in`,
        ),
      );
      req.destroy();
    }, deadlineMs);
    req.on("response", (res) => {
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        body += chunk;
        onData(chunk);
      });
      res.on("error", () => undefined);
      res.on("close", () => {
        clearTimeout(deadline);
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body,
          complete: res.complete,
          elapsedMs: performance.now() - started,
        });
      });
    });
    req.on("error", (err) => {
      if ((err as NodeJS.ErrnoException).code === "ECONNRESET") return;
      clearTimeout(deadline);
      reject(err);
    });
    req.end(call.body);
  });
}

/** Whether a connect to the Unix socket at `path` is accepted. */
export function socketAccepts(path: string): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = connect(path);
    probe.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => probe.destroy());
    probe.on("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.on("error", () => resolve(false));
    probe.on("close", () => resolve(false));
  });
}

/** The proxy's TCP port on 127.0.0.1, or its Unix socket's path. */
function rawConnect(target: number | string): Socket {
  return typeof target === "number" ? connect(target, "127.0.0.1") : connect(target);
}

/** A raw request written to the proxy (a TCP port or a socket path); resolves with every byte the proxy sent back until the connection closes. */
export function rawProxyExchange(target: number | string, text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = rawConnect(target);
    const chunks: Buffer[] = [];
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () =>
      socket.destroy(new Error("raw exchange timed out")),
    );
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("error", reject);
    socket.on("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
    socket.write(text);
  });
}

/**
 * `rawProxyExchange` whose client, once `after` settles, writes `late` and
 * then half-closes its side (`end`), resets a TCP connection (RST) or closes a
 * socket path's abruptly (`destroy`, a Unix socket has no RST); resolves with
 * every byte the proxy sent back until the connection closed — for an abrupt
 * end, those before it.
 */
export function rawProxyExchangeEnding(
  target: number | string,
  text: string,
  after: Promise<unknown>,
  ending: "end" | "reset" | "destroy",
  late = "",
): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = rawConnect(target);
    const chunks: Buffer[] = [];
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () =>
      socket.destroy(new Error("raw exchange timed out")),
    );
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("error", reject);
    socket.on("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
    socket.write(text);
    const close = (): void => {
      if (late !== "") socket.write(late);
      if (ending === "end") socket.end();
      else if (ending === "reset") socket.resetAndDestroy();
      else socket.destroy();
    };
    void after.then(close, close);
  });
}

/** Bytes far past the hold's mark (`PROXY_CONNECT_HOLD_BYTES`, 64 KiB on every platform) that a CONNECT's client sends before its answer. */
export const OVERFLOW_BYTES = 1024 * 1024;

/**
 * A raw connection to the proxy's TCP port that its row writes and ends itself; `answer` resolves
 * with every byte the proxy sent back once the connection closed, whatever closed it — the
 * proxy's own reset included.
 */
export function rawProxyConnection(port: number): { socket: Socket; answer: Promise<string> } {
  const socket = connect(port, "127.0.0.1");
  const chunks: Buffer[] = [];
  socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => socket.destroy());
  socket.on("data", (chunk: Buffer) => chunks.push(chunk));
  socket.on("error", () => undefined);
  const answer = new Promise<string>((resolve) =>
    socket.once("close", () => resolve(Buffer.concat(chunks).toString("latin1"))),
  );
  return { socket, answer };
}

/**
 * `OVERFLOW_BYTES` sent on `client` behind its CONNECT; once the proxy's side of the connection
 * (`proxySide`) is destroyed or has stopped reading, the client half-closes (`end`) or resets (RST).
 */
export async function overflowThenEnd(
  client: Socket,
  proxySide: Socket,
  ending: "end" | "reset",
): Promise<void> {
  client.write(Buffer.alloc(OVERFLOW_BYTES, 0x61));
  const deadline = Date.now() + PROXY_CLIENT_TIMEOUT_MS;
  while (!proxySide.destroyed && !proxySide.isPaused()) {
    if (Date.now() > deadline) throw new Error("the proxy neither closed nor stopped reading");
    await new Promise((resolve) => setImmediate(resolve));
  }
  if (ending === "end") client.end();
  else client.resetAndDestroy();
}

/** `rawProxyExchange`, but the client resets the connection (RST) on the first answer bytes, as curl does. */
export function rawProxyExchangeThenReset(port: number, text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1");
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () =>
      socket.destroy(new Error("raw exchange timed out")),
    );
    socket.on("error", reject);
    socket.on("close", () => reject(new Error("raw exchange closed before any answer byte")));
    socket.once("data", (chunk: Buffer) => {
      socket.resetAndDestroy();
      resolve(chunk.toString("latin1"));
    });
    socket.write(text);
  });
}
