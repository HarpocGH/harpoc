import { request } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import { RAW_GET_TIMEOUT_MS } from "./spawn-cli.js";

export interface ProxyAnswer {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

/**
 * A GET on one connection of its own to a listener's TCP port on 127.0.0.1 or to one of the
 * egress proxy's sockets, under a deadline: node:http, since fetch cannot observe the proxy's 407
 * (the Fetch standard turns it into a network error); a `Host` header may be given, which fetch
 * forbids.
 */
export function proxyGet(
  to: { port: number } | { socketPath: string },
  path: string,
  headers: Record<string, string>,
  timeoutMs = RAW_GET_TIMEOUT_MS,
): Promise<ProxyAnswer> {
  const where = "port" in to ? `port ${String(to.port)}` : to.socketPath;
  return new Promise((resolve, reject) => {
    const req = request(
      {
        ...("port" in to ? { host: "127.0.0.1", port: to.port } : { socketPath: to.socketPath }),
        path,
        method: "GET",
        headers,
        agent: false,
      },
      (res) => {
        let data = "";
        res.on("data", (chunk: Buffer) => (data += chunk.toString("utf8")));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: data }),
        );
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.setTimeout(timeoutMs, () => {
      req.destroy(
        new Error(`proxyGet ${path} on ${where} timed out after ${String(timeoutMs)} ms`),
      );
    });
    req.end();
  });
}
