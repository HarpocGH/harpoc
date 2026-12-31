import { subscribe, unsubscribe } from "node:diagnostics_channel";
import dns from "node:dns";
import { readFileSync } from "node:fs";
import type { ClientRequest } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { Socket, createServer as createTcpServer } from "node:net";
import * as tls from "node:tls";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { UseSecretAction } from "@harpoc/shared";
import {
  expectAbsent,
  expectVaultError,
  listenOnLoopback,
  onKeyExchange,
  pqPeerOptions,
  pqPeerRows,
  startPqHttpsServer,
  startServerWithoutTls13,
} from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { RestClient } from "./rest-client.js";

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

// Self-signed with SAN `IP:127.0.0.1`: RestClient takes no CA of its own, so the default store is
// given it for the file.
const CORE_CERTS = new URL("../../core/src/__fixtures__/certs/", import.meta.url);
const PAIR = {
  cert: readFileSync(new URL("second-ca-cert.pem", CORE_CERTS), "utf8"),
  key: readFileSync(new URL("second-ca-key.pem", CORE_CERTS), "utf8"),
};
/** Longer than all a handshake sends, so that the bytes on the wire tell whether it left. */
const BEARER = `pq-row-bearer.${"b".repeat(8_000)}`;
const HANDLE = "secret://k";
const ACTION: UseSecretAction = { type: "process", command: "gh", env_var: "GH_TOKEN" };
const NODE_TEXT = "Failed to set ECDH curve";
const BASE_PATH = "base-path-needle";
const BASE_QUERY = "base-query-needle";
const URL_PASSWORD = "base-url-password";

const REQUIRES = (base: string): string =>
  `The connection to the harpoc server at ${base} requires a post-quantum key exchange`;
const REFUSED = (base: string): string =>
  `${REQUIRES(base)}, and that server did not agree to one; no request was sent`;
const OVER_HTTP = (base: string): string =>
  `${REQUIRES(base)}, which a connection over http: cannot give; no request was sent`;
const NO_GROUPS = (base: string): string =>
  `${REQUIRES(base)}, and this Node.js offers none (it needs OpenSSL 3.5 or later); no request was sent`;
const USE_ENDED = (base: string): string =>
  `The connection to the harpoc server at ${base} ended before its answer; the server may have carried the use out, and the audit trail shows whether it did`;
const REQUEST_ENDED = (base: string): string =>
  `The connection to the harpoc server at ${base} ended before its answer; the server may have carried the request out, and the audit trail shows whether it did`;
const UNREACHABLE = (base: string, code?: string): string =>
  `Cannot reach the harpoc server at ${base}${code === undefined ? "" : ` (${code})`}`;

type Call = (client: RestClient) => Promise<unknown>;

const CALLS: { member: string; call: Call; endedLate: (base: string) => string }[] = [
  { member: "useSecret", call: (c) => c.useSecret(HANDLE, ACTION), endedLate: USE_ENDED },
  { member: "listSecrets", call: (c) => c.listSecrets(), endedLate: REQUEST_ENDED },
];

function httpsBase(port: number): string {
  return `https://127.0.0.1:${String(port)}`;
}

function requiring(baseUrl: string): RestClient {
  return new RestClient({ baseUrl, token: BEARER, pqKeyExchange: true });
}

let defaultStore: string[];

beforeAll(() => {
  defaultStore = tls.getCACertificates("default");
  tls.setDefaultCACertificates([...defaultStore, PAIR.cert]);
});

afterAll(() => {
  tls.setDefaultCACertificates(defaultStore);
});

const closers: (() => Promise<unknown>)[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const close of closers.splice(0).reverse()) await close();
});

interface ReadingServer {
  port: number;
  /** Key exchanges the server agreed to, and bytes it read of what the client wrote over them. */
  agreed: number;
  read: number;
  /** Once the connection is over, every byte that came from the client, the handshake's too. */
  wire: Promise<number>;
}

async function startReadingServer(): Promise<ReadingServer> {
  const server = createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, (_req, res) => {
    res.end("{}");
  });
  onKeyExchange(server, () => (state.agreed += 1));
  server.on("secureConnection", (socket: tls.TLSSocket) => {
    socket.on("data", (chunk: Buffer) => (state.read += chunk.length));
  });
  const wire = new Promise<number>((resolve) => {
    server.on("connection", (socket: Socket) => {
      socket.on("close", () => resolve(socket.bytesRead));
    });
  });
  const state: ReadingServer = { port: 0, agreed: 0, read: 0, wire };
  const { port, close } = await listenOnLoopback(server);
  closers.push(close);
  state.port = port;
  return state;
}

/**
 * A server of the hybrid groups at which each request's connection ends with an alert 40 behind the
 * agreed handshake. node's TLS server has no way to send an alert of its choice, so the client's
 * own socket is given the error once its request has arrived.
 */
async function startLateAlert(): Promise<{ port: number; requests: number }> {
  const alert = Object.assign(
    new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40"),
    { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
  );
  const clients: ClientRequest[] = [];
  const onRequest = (message: unknown): void => {
    clients.push((message as { request: ClientRequest }).request);
  };
  subscribe("http.client.request.start", onRequest);
  const state = { port: 0, requests: 0 };
  const server = createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, (req) => {
    state.requests += 1;
    clients.find(({ socket }) => socket?.localPort === req.socket.remotePort)?.destroy(alert);
  });
  const { port, close } = await listenOnLoopback(server);
  closers.push(async () => {
    unsubscribe("http.client.request.start", onRequest);
    await close();
  });
  state.port = port;
  return state;
}

const VAULT_REASONS = ["context", "ssh-client", "node", "refused"] as const;

async function startRelayingServer(): Promise<{ port: number; requests: number }> {
  const state = { port: 0, requests: 0 };
  const server = createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, (_req, res) => {
    const reason = VAULT_REASONS[state.requests % VAULT_REASONS.length] ?? "refused";
    const { code, message, statusCode } = VaultError.pqKeyExchangeRequired(reason);
    state.requests += 1;
    res.writeHead(statusCode, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: code, message }));
  });
  const { port, close } = await listenOnLoopback(server);
  closers.push(close);
  state.port = port;
  return state;
}

function socketsNameX25519(): void {
  vi.spyOn(tls.TLSSocket.prototype, "getEphemeralKeyInfo").mockReturnValue({
    type: "ECDH",
    name: "X25519",
    size: 253,
  });
}

function nodeWithoutGroupsOnce(): void {
  vi.mocked(tls.createSecureContext).mockImplementationOnce(() => {
    throw Object.assign(new Error(NODE_TEXT), { code: "ERR_CRYPTO_OPERATION_FAILED" });
  });
}

async function refusalText(use: () => Promise<unknown>): Promise<string> {
  return (await expectVaultError(use, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED)).message;
}

describe.each(CALLS)("RestClient's pqKeyExchange: $member", ({ call, endedLate }) => {
  pqPeerRows({
    start: (peer) => startPqHttpsServer(peer, PAIR),
    use: ({ port }) => call(requiring(httpsBase(port))),
    reached: (server) => server.requests,
    agreed: (server) => server.agreed,
    stop: (server) => server.close(),
  });

  it("a group off the list ends the request before the bearer is written", async () => {
    const server = await startReadingServer();
    socketsNameX25519();
    let thrown: unknown;
    try {
      await call(requiring(httpsBase(server.port)));
    } catch (err) {
      thrown = err;
    }
    const wire = await server.wire;
    expect({ agreed: server.agreed, read: server.read }).toEqual({ agreed: 1, read: 0 });
    expect(wire).toBeGreaterThan(0);
    expect(wire).toBeLessThan(BEARER.length);
    expect(thrown).toMatchObject({
      code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      message: REFUSED(httpsBase(server.port)),
    });
  });

  it("an http: base URL is refused before a lookup, as a connection without TLS", async () => {
    const lookup = vi.spyOn(dns, "lookup").mockImplementation(() => {
      throw new Error("the row looks no name up");
    });
    const connect = vi.spyOn(Socket.prototype, "connect").mockImplementation(() => {
      throw new Error("the row opens no connection");
    });
    const refusal = await expectVaultError(
      () => call(requiring("http://localhost:3000")),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expect(refusal.message).toBe(OVER_HTTP("http://localhost:3000"));
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(connect).toHaveBeenCalledTimes(0);
  });

  it("a Node without the groups is refused before a connection, in a text of its own", async () => {
    nodeWithoutGroupsOnce();
    const connect = vi.spyOn(Socket.prototype, "connect").mockImplementation(() => {
      throw new Error("the row opens no connection");
    });
    const refusal = await expectVaultError(
      () => call(requiring("https://127.0.0.1:3000")),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expectAbsent(refusal.message, NODE_TEXT);
    expect(refusal.message).toBe(NO_GROUPS("https://127.0.0.1:3000"));
    expect(connect).toHaveBeenCalledTimes(0);
  });

  it("a server that knows no TLS 1.3 is refused", async () => {
    const server = await startServerWithoutTls13();
    closers.push(server.close);
    const refusal = await expectVaultError(
      () => call(requiring(httpsBase(server.port))),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expect(refusal.message).toBe(REFUSED(httpsBase(server.port)));
    expect(server.hellos).toBe(1);
  });

  it("one client tells its own refusals from the vault's, which the server hands on under the same code: no text is both", async () => {
    const server = await startRelayingServer();
    const base = httpsBase(server.port);
    const client = requiring(base);
    const relayed: string[] = [];
    for (let i = 0; i < VAULT_REASONS.length; i += 1) {
      relayed.push(await refusalText(() => call(client)));
    }
    socketsNameX25519();
    const own = [await refusalText(() => call(client))];
    nodeWithoutGroupsOnce();
    own.push(await refusalText(() => call(client)));
    expect({ relayed, own, requests: server.requests }).toEqual({
      relayed: VAULT_REASONS.map((reason) => VaultError.pqKeyExchangeRequired(reason).message),
      own: [REFUSED(base), NO_GROUPS(base)],
      requests: VAULT_REASONS.length,
    });
    expect(own.filter((text) => relayed.includes(text))).toEqual([]);
  });

  it("each of its own refusals names the base URL's origin alone, neither its path, its query nor the token", async () => {
    const server = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(server.close);
    const refusing = httpsBase(server.port);
    const judged = httpsBase((await startReadingServer()).port);
    const plain = "http://localhost:3000";
    const texts: string[] = [];
    const refusedAt = async (base: string): Promise<void> => {
      const client = requiring(`${base}/${BASE_PATH}?${BASE_QUERY}`);
      texts.push(await refusalText(() => call(client)));
    };
    await refusedAt(refusing);
    socketsNameX25519();
    await refusedAt(judged);
    nodeWithoutGroupsOnce();
    await refusedAt(judged);
    await refusedAt(plain);
    for (const text of texts) {
      expectAbsent(text, BASE_PATH);
      expectAbsent(text, BASE_QUERY);
      expectAbsent(text, BEARER);
    }
    expect(texts).toEqual([
      REFUSED(refusing),
      REFUSED(judged),
      NO_GROUPS(judged),
      OVER_HTTP(plain),
    ]);
  });

  it("a base URL with credentials is refused ahead of the requirement, as unreachable and by its origin alone", async () => {
    const connect = vi.spyOn(Socket.prototype, "connect").mockImplementation(() => {
      throw new Error("the row opens no connection");
    });
    for (const base of ["https://127.0.0.1:3000", "http://localhost:3000"]) {
      const credentialed = requiring(base.replace("://", `://harpoc:${URL_PASSWORD}@`));
      const err = await expectVaultError(() => call(credentialed), ErrorCode.CONNECTION_REFUSED);
      expectAbsent(err.message, URL_PASSWORD);
      expect(err.message).toBe(UNREACHABLE(base));
    }
    expect(connect).toHaveBeenCalledTimes(0);
  });

  it("without the option a server that offers TLS 1.1 alone is CONNECTION_REFUSED, not the refusal", async () => {
    const server = await startServerWithoutTls13("TLSv1.1");
    closers.push(server.close);
    await expectVaultError(
      () => call(new RestClient({ baseUrl: httpsBase(server.port), token: BEARER })),
      ErrorCode.CONNECTION_REFUSED,
    );
    expect(server.hellos).toBe(1);
  });

  it("an alert 40 after the agreed handshake keeps the text of a connection that ended", async () => {
    const server = await startLateAlert();
    const base = httpsBase(server.port);
    const err = await expectVaultError(() => call(requiring(base)), ErrorCode.CONNECTION_REFUSED);
    expect(err.message).toBe(endedLate(base));
    expect(server.requests).toBe(1);
  });

  it("a dead port, a reset and a certificate no trusted CA signed keep the unreachable text and their codes", async () => {
    const dead = await deadPort();
    const resetting = await listenOnLoopback(
      createTcpServer((socket) => {
        socket.once("data", () => socket.resetAndDestroy());
      }),
    );
    closers.push(resetting.close);
    const untrusted = await startPqHttpsServer("hybrid-only", PAIR);
    closers.push(untrusted.close);

    const outcomes: string[] = [];
    for (const at of [dead, resetting.port]) {
      const err = await expectVaultError(
        () => call(requiring(httpsBase(at))),
        ErrorCode.CONNECTION_REFUSED,
      );
      outcomes.push(err.message);
    }
    tls.setDefaultCACertificates(defaultStore);
    try {
      const err = await expectVaultError(
        () => call(requiring(httpsBase(untrusted.port))),
        ErrorCode.CONNECTION_REFUSED,
      );
      outcomes.push(err.message);
    } finally {
      tls.setDefaultCACertificates([...defaultStore, PAIR.cert]);
    }
    expect(outcomes).toEqual([
      UNREACHABLE(httpsBase(dead), "ECONNREFUSED"),
      UNREACHABLE(httpsBase(resetting.port), "ECONNRESET"),
      UNREACHABLE(httpsBase(untrusted.port), "DEPTH_ZERO_SELF_SIGNED_CERT"),
    ]);
    expect(untrusted.requests).toBe(0);
  });

  it("a truthy value of an untyped caller is the requirement, false and an absent one are none", async () => {
    const server = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(server.close);
    const base = httpsBase(server.port);
    await expectVaultError(
      () =>
        call(
          new RestClient({ baseUrl: base, token: BEARER, pqKeyExchange: 1 as unknown as boolean }),
        ),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expect(server.requests).toBe(0);
    await call(new RestClient({ baseUrl: base, token: BEARER, pqKeyExchange: false }));
    await call(new RestClient({ baseUrl: base, token: BEARER }));
    expect(server.requests).toBe(2);
  });
});
