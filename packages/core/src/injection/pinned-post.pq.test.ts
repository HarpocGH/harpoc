import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { readFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { dirname, join } from "node:path";
import {
  createSecureContext,
  getCACertificates,
  setDefaultCACertificates,
  rootCertificates,
} from "node:tls";
import { fileURLToPath } from "node:url";
import { ErrorCode, VaultError } from "@harpoc/shared";
import {
  expectVaultError,
  pqPeerOptions,
  pqPeerRows,
  startPqHttpsServer,
} from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { pinnedPost } from "./pinned-post.js";
import { TlsWitness } from "./pq-tls.js";
import type { ValidatedUrl } from "./url-validator.js";

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
const pem = (name: string): string => readFileSync(join(CERTS, name), "utf8");
const PAIR = { cert: pem("second-ca-cert.pem"), key: pem("second-ca-key.pem") };

const DEADLINE_MS = 10_000;
const FORM = {
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: "grant_type=client_credentials",
};
const REQUIRED = { pqKeyExchange: true };
const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };

const trusted = getCACertificates("default");
beforeAll(() => setDefaultCACertificates([...trusted, PAIR.cert]));
afterAll(() => setDefaultCACertificates(trusted));

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.mocked(createSecureContext).mockReset();
});

async function listening(server: Server): Promise<number> {
  const sockets = new Set<Socket>();
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
  });
  closers.push(
    () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}

function endpoint(port: number, scheme = "https"): ValidatedUrl {
  return { url: new URL(`${scheme}://127.0.0.1:${port}/token`) };
}

async function plainServer(): Promise<{ port: number; requests: number; connections: number }> {
  const seen = { port: 0, requests: 0, connections: 0 };
  const server = createHttpServer((_req, res) => {
    seen.requests += 1;
    res.end("{}");
  });
  server.on("connection", () => (seen.connections += 1));
  seen.port = await listening(server);
  return seen;
}

async function failureOf(post: Promise<unknown>): Promise<unknown> {
  let thrown: unknown;
  try {
    await post;
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(Error);
  expect(thrown).not.toBeInstanceOf(VaultError);
  return thrown;
}

describe("pinnedPost under pqKeyExchange", () => {
  pqPeerRows({
    start: (peer) => startPqHttpsServer(peer, PAIR),
    use: ({ port }) => pinnedPost(endpoint(port), FORM, DEADLINE_MS, REQUIRED),
    reached: (server) => server.requests,
    agreed: (server) => server.agreed,
    stop: (server) => server.close(),
  });

  it("a plain `http:` endpoint is refused before a dial", async () => {
    const plain = await plainServer();

    const refusal = await expectVaultError(
      () => pinnedPost(endpoint(plain.port, "http"), FORM, DEADLINE_MS, REQUIRED),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
    expect(plain).toMatchObject({ requests: 0, connections: 0 });
  });

  it("a POST on a Node without the groups is refused before a dial", async () => {
    const plain = await plainServer();
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    const refusal = await expectVaultError(
      () => pinnedPost(endpoint(plain.port), FORM, DEADLINE_MS, REQUIRED),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("node").message);
    expect(plain).toMatchObject({ requests: 0, connections: 0 });
  });

  it("the witness a caller hands in holds the refusal and names nothing", async () => {
    const server = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(server.close);
    const witness = new TlsWitness();

    const refusal = await expectVaultError(
      () => pinnedPost(endpoint(server.port), FORM, DEADLINE_MS, { ...REQUIRED, witness }),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("refused").message);
    expect(witness.refusal()).toBe(refusal);
    expect(witness.facts()).toStrictEqual({});
  });

  it.each([
    ["a dead port", deadPort, "ECONNREFUSED"],
    [
      "a reset in the handshake",
      () =>
        listening(createTcpServer((socket) => socket.once("data", () => socket.resetAndDestroy()))),
      "ECONNRESET",
    ],
  ])("%s rejects as undici threw it", async (_what, port, code) => {
    const failure = await failureOf(
      pinnedPost(endpoint(await port()), FORM, DEADLINE_MS, REQUIRED),
    );
    expect((failure as { cause?: unknown }).cause).toMatchObject({ code });
  });

  it("a certificate no trusted CA signed rejects as undici threw it", async () => {
    const server = await startPqHttpsServer("hybrid-only", PAIR);
    closers.push(server.close);
    setDefaultCACertificates([...rootCertificates]);
    try {
      const failure = await failureOf(
        pinnedPost(endpoint(server.port), FORM, DEADLINE_MS, REQUIRED),
      );
      expect((failure as { cause?: unknown }).cause).toMatchObject({
        code: "DEPTH_ZERO_SELF_SIGNED_CERT",
      });
      expect(server.requests).toBe(0);
    } finally {
      setDefaultCACertificates([...trusted, PAIR.cert]);
    }
  });

  // node's TLS server has no way to send an alert of its choice, so the client's socket is given its error.
  it("an alert 40 after the agreed handshake rejects as undici threw it, the witness naming what was negotiated", async () => {
    const alert = Object.assign(
      new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40"),
      { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
    );
    const sockets: Socket[] = [];
    const onConnected = (message: unknown): void => {
      sockets.push((message as { socket: Socket }).socket);
    };
    subscribe("undici:client:connected", onConnected);
    closers.push(() => Promise.resolve(unsubscribe("undici:client:connected", onConnected)));
    const port = await listening(
      createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, () =>
        sockets[0]?.destroy(alert),
      ),
    );
    const witness = new TlsWitness();

    const failure = await failureOf(
      pinnedPost(endpoint(port), FORM, DEADLINE_MS, { ...REQUIRED, witness }),
    );

    expect(sockets).toHaveLength(1);
    expect((failure as { cause?: unknown }).cause).toBe(alert);
    expect(witness.refusal()).toBeUndefined();
    expect(witness.facts()).toStrictEqual(HYBRID);
  });
});

describe("pinnedPost without the requirement", () => {
  it("by its type a post is not made without the requirement, nor without the options that hold it", () => {
    const refusedByType = [
      // @ts-expect-error the member is required
      () => pinnedPost(endpoint(443), FORM, DEADLINE_MS, {}),
      // @ts-expect-error the argument is required
      () => pinnedPost(endpoint(443), FORM, DEADLINE_MS),
    ];
    expect(refusedByType).toHaveLength(2);
  });

  it.each([
    ["tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
    ["classical-tls13", { tls_version: "TLSv1.3", tls_group: "X25519" }],
    ["hybrid-only", HYBRID],
  ] as const)("%s is served, the witness naming what was negotiated", async (peer, facts) => {
    const server = await startPqHttpsServer(peer, PAIR);
    closers.push(server.close);
    const witness = new TlsWitness();

    const answer = await pinnedPost(endpoint(server.port), FORM, DEADLINE_MS, {
      pqKeyExchange: false,
      witness,
    });

    expect(answer).toStrictEqual({ status: 200, text: "{}" });
    expect(witness.facts()).toStrictEqual(facts);
  });

  it("a call that hands no witness is served by a classical server", async () => {
    const server = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(server.close);

    const answer = await pinnedPost(endpoint(server.port), FORM, DEADLINE_MS, {
      pqKeyExchange: false,
    });

    expect(answer).toStrictEqual({ status: 200, text: "{}" });
    expect(server.requests).toBe(1);
  });
});
