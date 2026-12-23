import { readFileSync } from "node:fs";
import type {
  IncomingHttpHeaders,
  IncomingMessage,
  OutgoingHttpHeaders,
  ServerResponse,
} from "node:http";
import { createServer } from "node:https";
import { connect, createServer as createTcpServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import * as tls from "node:tls";

/**
 * Core's fixture CA — a declared dependency of this package, so the read
 * follows the dependency graph (integration's `helpers/cert-fixtures.ts`
 * precedent). `second-ca-cert.pem` is self-signed with SAN `IP:127.0.0.1`, so a
 * loopback upstream verifies under it as the lease's `caPem`, no DNS involved.
 */
const CORE_CERTS = new URL("../../../core/src/__fixtures__/certs/", import.meta.url);
export const FIXTURE_CA_PEM = readFileSync(new URL("second-ca-cert.pem", CORE_CERTS), "utf8");
const FIXTURE_KEY_PEM = readFileSync(new URL("second-ca-key.pem", CORE_CERTS), "utf8");
/** `rsa-cert.pem` names `fixture.example.com` only — a hostname target reaches it only through a pin. */
export const HOSTNAME_CERT_PEM = readFileSync(new URL("rsa-cert.pem", CORE_CERTS), "utf8");
export const HOSTNAME_KEY_PEM = readFileSync(new URL("rsa-key.pem", CORE_CERTS), "utf8");

/** `tls.setDefaultCACertificates` exists (Node >= 22.19 / 24.5) — the pass-through rows need it. */
export const CAN_SET_DEFAULT_CA = typeof tls.setDefaultCACertificates === "function";

/**
 * A pass-through carries no lease and so no CA pin: the fixture CA joins the
 * default store for those rows (http-injector.tls.test.ts's idiom). Returns
 * the restore, for the matching `afterAll`.
 */
export function trustFixtureCaByDefault(): () => void {
  const saved = tls.getCACertificates("default");
  tls.setDefaultCACertificates([...saved, FIXTURE_CA_PEM]);
  return () => tls.setDefaultCACertificates(saved);
}

export interface SeenRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

/** Answers one request; the default answers `200 text/plain "ok"`. */
export type UpstreamScript = (req: IncomingMessage, res: ServerResponse, body: string) => void;

export interface UpstreamFixture {
  /** `https://127.0.0.1:<port>` */
  origin: string;
  port: number;
  /** Every request the upstream saw, in order. */
  seen: SeenRequest[];
  script(answer: UpstreamScript): void;
  close(): Promise<void>;
}

const OK: UpstreamScript = (_req, res) => {
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("ok");
};

/** A loopback HTTPS upstream presenting the fixture CA's certificate, recording what it is sent. */
export async function startUpstream(): Promise<UpstreamFixture> {
  const seen: SeenRequest[] = [];
  let answer = OK;
  const server = createServer({ cert: FIXTURE_CA_PEM, key: FIXTURE_KEY_PEM }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body });
      answer(req, res, body);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    origin: `https://127.0.0.1:${port}`,
    port,
    seen,
    script(next) {
      answer = next;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

/** The open response {@link holdResponse} hands the test. */
export interface HeldResponse {
  /** Writes one more body chunk; dropped once the response has ended or closed. */
  write(chunk: string): void;
  /** Ends the response; nothing once it has ended or closed. */
  end(): void;
  /** Destroys the response's socket, the body unfinished. */
  cut(): void;
}

/**
 * Scripts the upstream to answer `200` with `headers` and the body chunk
 * `first(req)`, then hold the response open: every further chunk is the
 * test's, so a stream can be stepped chunk by chunk.
 */
export function holdResponse(
  upstream: UpstreamFixture,
  headers: OutgoingHttpHeaders,
  first: (req: IncomingMessage) => string,
): HeldResponse {
  let held: ServerResponse | undefined;
  const open = (): ServerResponse | undefined =>
    held === undefined || held.writableEnded || held.destroyed ? undefined : held;
  upstream.script((req, res) => {
    res.writeHead(200, headers);
    res.write(first(req));
    held = res;
  });
  return {
    write(chunk) {
      open()?.write(chunk);
    },
    end() {
      open()?.end();
    },
    cut() {
      held?.socket?.destroy();
    },
  };
}

/**
 * A loopback port nothing listens on and nothing is handed: the local port of a connection held
 * open until the worker ends. On macOS another listener can still take it (read in BSD's bind, not
 * run: a listener with `SO_REUSEADDR`, which libuv sets, conflicts with no connected socket).
 */
export async function deadPort(): Promise<number> {
  const server = createTcpServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const accepted = new Promise<Socket>((resolve) => server.once("connection", resolve));
  const held = connect((server.address() as AddressInfo).port, "127.0.0.1");
  await new Promise<void>((resolve, reject) => {
    held.once("connect", resolve);
    held.once("error", reject);
  });
  for (const socket of [held, await accepted]) {
    socket.on("error", () => undefined);
    socket.unref();
  }
  server.close();
  return held.localPort as number;
}
