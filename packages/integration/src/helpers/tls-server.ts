import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { SECOND_CA_CERT_PEM, SECOND_CA_KEY_PEM } from "./cert-fixtures.js";
import type { PlainRequest } from "./plain-server.js";

/** The certificate the TLS server presents, its own issuer: the CA a client pins to reach it. */
export const TLS_SERVER_CA_PEM = SECOND_CA_CERT_PEM;

export interface TlsServer {
  port: number;
  requests: PlainRequest[];
  close(): Promise<void>;
}

/**
 * A `node:https` server on 127.0.0.1 presenting core's `second-ca` pair (self-signed, SAN
 * `IP:127.0.0.1`) that records every request and lets `answer` write its response: the scripted
 * upstream of the egress proxy's suites where the upstream leg is TLS.
 */
export async function startTlsServer(
  answer: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<TlsServer> {
  const requests: PlainRequest[] = [];
  const server = createServer({ cert: SECOND_CA_CERT_PEM, key: SECOND_CA_KEY_PEM }, (req, res) => {
    requests.push({ method: req.method ?? "GET", url: req.url ?? "/", headers: req.headers });
    answer(req, res);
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
