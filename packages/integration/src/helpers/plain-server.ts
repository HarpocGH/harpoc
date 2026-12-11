import { createServer } from "node:http";
import type { IncomingHttpHeaders, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

/** One request the plain server received. */
export interface PlainRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
}

export interface PlainServer {
  port: number;
  requests: PlainRequest[];
  close(): Promise<void>;
}

/** A `node:http` server on 127.0.0.1 that records every request and lets `answer` write its response. */
export async function startPlainServer(
  answer: (url: string, res: ServerResponse) => void,
): Promise<PlainServer> {
  const requests: PlainRequest[] = [];
  const server = createServer((req, res) => {
    requests.push({ method: req.method ?? "GET", url: req.url ?? "/", headers: req.headers });
    answer(req.url ?? "/", res);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  return {
    port: (server.address() as AddressInfo).port,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
