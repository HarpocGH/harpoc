import { randomBytes } from "node:crypto";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { RequestListener } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createSecureContext } from "node:tls";
import { fileURLToPath } from "node:url";
import type { FollowRedirects, UseSecretAction } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";
import {
  expectVaultError,
  pqPeerOptions,
  pqPeerRows,
  startPqHttpsServer,
} from "@harpoc/test-utils";
import type { PqHttpsServer, PqPeer } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { makeApiKey, useOutcomes } from "../__fixtures__/engine-seams.js";
import type { AuditLogger } from "../audit/audit-logger.js";
import { VaultEngine } from "../vault-engine.js";
import { HttpInjector } from "./http-injector.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
const pem = (name: string): string => readFileSync(join(CERTS, name), "utf8");
const PAIR = { cert: pem("second-ca-cert.pem"), key: pem("second-ca-key.pem") };
const CA = PAIR.cert;
const OTHER_CA = pem("rsa-cert.pem");

const HANDLE = "secret://k";
const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };
const REFUSED_TEXT = VaultError.pqKeyExchangeRequired("refused").message;
const CONTEXT_TEXT = VaultError.pqKeyExchangeRequired("context").message;

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.mocked(createSecureContext).mockReset();
});

async function peerAt(peer: PqPeer): Promise<PqHttpsServer & { origin: string }> {
  const server = await startPqHttpsServer(peer, PAIR);
  closers.push(server.close);
  return Object.assign(server, { origin: `https://127.0.0.1:${server.port}` });
}

/** Listens on loopback until the row ends; its sockets go with it. */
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

/** A server of the hybrid groups alone that answers every request with `answer`; its origin. */
async function hybridAnswering(answer: RequestListener): Promise<string> {
  const server = createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, answer);
  return `https://127.0.0.1:${await listening(server)}`;
}

const hybridRedirectingTo = (location: string): Promise<string> =>
  hybridAnswering((_req, res) => res.writeHead(302, { location }).end());

/** The port of a server that resets each connection at its client's hello. */
const resettingPort = (): Promise<number> =>
  listening(createTcpServer((socket) => socket.once("data", () => socket.resetAndDestroy())));

/** The client's socket of each connection undici makes, until the row ends. */
function clientSockets(): Socket[] {
  const sockets: Socket[] = [];
  const onConnected = (message: unknown): void => {
    sockets.push((message as { socket: Socket }).socket);
  };
  subscribe("undici:client:connected", onConnected);
  closers.push(() => Promise.resolve(unsubscribe("undici:client:connected", onConnected)));
  return sockets;
}

/** A server without TLS that counts what reaches it. */
async function plainServer(): Promise<{ origin: string; requests: number; connections: number }> {
  const seen = { origin: "", requests: 0, connections: 0 };
  const server = createHttpServer((_req, res) => {
    seen.requests += 1;
    res.end("{}");
  });
  server.on("connection", () => (seen.connections += 1));
  seen.origin = `http://127.0.0.1:${await listening(server)}`;
  return seen;
}

describe("HttpInjector under pqKeyExchange", () => {
  const VALUE = new TextEncoder().encode("tok");

  pqPeerRows({
    start: (peer) => startPqHttpsServer(peer, PAIR),
    use: ({ port }) =>
      new HttpInjector(null).executeWithSecret(
        { method: "GET", url: `https://127.0.0.1:${port}/`, caPem: CA, pqKeyExchange: true },
        VALUE,
        { type: "bearer" },
      ),
    reached: (server) => server.requests,
    agreed: (server) => server.agreed,
    stop: (server) => server.close(),
  });

  it.each([
    ["a caller's own http: url", "context"],
    ["a use on a Node without the groups", "node"],
  ] as const)(
    "%s is refused in the audited try: one failed row, nothing dialled",
    async (_what, reason) => {
      const plain = await plainServer();
      const log = vi.fn();
      if (reason === "node") {
        vi.mocked(createSecureContext).mockImplementationOnce(() => {
          throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
        });
      }

      const refusal = await expectVaultError(
        () =>
          new HttpInjector({ log } as unknown as AuditLogger).executeWithSecret(
            { method: "GET", url: plain.origin, pqKeyExchange: true },
            VALUE,
            { type: "bearer" },
          ),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired(reason).message);
      expect(log.mock.calls).toMatchObject([
        [{ success: false, detail: { context: "http", error: "PQ_KEY_EXCHANGE_REQUIRED" } }],
      ]);
      expect(plain).toMatchObject({ requests: 0, connections: 0 });
    },
  );
});

describe("HttpInjectorRequest", () => {
  it("by its type a request is not made without the requirement's member", () => {
    const unsaid = { method: "GET", url: "https://127.0.0.1/" } as const;
    const refusedByType = [
      // @ts-expect-error the member is required
      () => new HttpInjector(null).executeWithSecret(unsaid, new Uint8Array(), { type: "bearer" }),
    ];
    expect(refusedByType).toHaveLength(1);
  });
});

describe("useSecret (http), its secret.use row", () => {
  let tempDir: string;
  let engine: VaultEngine;

  beforeEach(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "harpoc-http-pq-"));
    engine = new VaultEngine({
      dbPath: join(tempDir, "test.vault.db"),
      sessionPath: join(tempDir, "session.json"),
    });
    await engine.initVault("password");
    await makeApiKey(engine, "k", randomBytes(18).toString("base64url"));
  });

  afterEach(async () => {
    await engine.destroy();
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  /** One use at the first of `origins`, each of them allowlisted and `ca` pinned. */
  async function use(
    origins: [string, ...string[]],
    pqKeyExchange: boolean,
    { ca = CA, follow = "same-origin" as FollowRedirects } = {},
  ): Promise<unknown> {
    await engine.setInjectionPolicy(HANDLE, {
      url_allowlist: origins.map((origin) => `${origin}/*`),
      pq_key_exchange: pqKeyExchange,
    });
    await engine.setConnectionConfig(HANDLE, { http: { ca_pem: ca } });
    return engine.useSecret(HANDLE, {
      type: "http",
      method: "GET",
      url: `${origins[0]}/`,
      injection: { type: "bearer" },
      follow_redirects: follow,
    } as UseSecretAction);
  }

  const expectOneRow = (success: boolean, origin: string, fields: object): void => {
    const detail = {
      context: "http",
      method: "GET",
      url: `${origin}/`,
      injection_type: "bearer",
      response_mode: "filtered",
      ca_pinned: true,
      ...fields,
    };
    expect(useOutcomes(engine)).toStrictEqual([{ success, detail }]);
  };

  it.each(["classical-tls13", "tls12"] as const)(
    "%s: the refused use leaves one failed row with the flag and no facts",
    async (peer) => {
      const server = await peerAt(peer);

      const refusal = await expectVaultError(
        () => use([server.origin], true),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(refusal.message).toBe(REFUSED_TEXT);
      expect(server).toMatchObject({ requests: 0, agreed: 0 });
      expectOneRow(false, server.origin, {
        error: "PQ_KEY_EXCHANGE_REQUIRED",
        pq_key_exchange: true,
      });
    },
  );

  it("hybrid-only: the served use's row has the flag and what was negotiated", async () => {
    const server = await peerAt("hybrid-only");
    expect(await use([server.origin], true)).toMatchObject({ status: 200 });
    expectOneRow(true, server.origin, { status: 200, ...HYBRID, pq_key_exchange: true });
  });

  it.each([
    ["tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
    ["classical-tls13", { tls_version: "TLSv1.3", tls_group: "X25519" }],
    ["hybrid-only", HYBRID],
  ] as const)("without the field the row names what was negotiated: %s", async (peer, facts) => {
    const server = await peerAt(peer);
    expect(await use([server.origin], false)).toMatchObject({ status: 200 });
    expectOneRow(true, server.origin, { status: 200, ...facts });
  });

  it.each(["same-origin", "any"] as const)(
    "a redirect to http: is refused before the hop, follow_redirects %s",
    async (follow) => {
      const plain = await plainServer();
      const origin = await hybridRedirectingTo(`${plain.origin}/hop`);

      const refusal = await expectVaultError(
        () => use([origin, plain.origin], true, { follow }),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(refusal.message).toBe(CONTEXT_TEXT);
      expect(plain).toMatchObject({ requests: 0, connections: 0 });
      expectOneRow(false, origin, {
        error: "PQ_KEY_EXCHANGE_REQUIRED",
        ...HYBRID,
        pq_key_exchange: true,
      });
    },
  );

  it("a redirect to http: the allowlist does not name keeps URL_NOT_ALLOWED", async () => {
    const plain = await plainServer();
    const origin = await hybridRedirectingTo(`${plain.origin}/hop`);

    await expectVaultError(() => use([origin], true), ErrorCode.URL_NOT_ALLOWED);

    expect(plain).toMatchObject({ requests: 0, connections: 0 });
    expectOneRow(false, origin, { error: "URL_NOT_ALLOWED", ...HYBRID, pq_key_exchange: true });
  });

  it("a redirect to a server that agrees to none is refused, its row the first hop's facts", async () => {
    const classical = await peerAt("classical-tls13");
    const origin = await hybridRedirectingTo(`${classical.origin}/hop`);

    const refusal = await expectVaultError(
      () => use([origin, classical.origin], true),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(REFUSED_TEXT);
    expect(classical).toMatchObject({ requests: 0, agreed: 0 });
    expectOneRow(false, origin, {
      error: "PQ_KEY_EXCHANGE_REQUIRED",
      ...HYBRID,
      pq_key_exchange: true,
    });
  });

  it.each([
    ["in the group", async () => (await peerAt("classical-tls13")).origin],
    ["in having TLS", async () => (await plainServer()).origin],
  ])("a use whose two connections disagree %s names neither", async (_in, second) => {
    const target = await second();
    const origin = await hybridRedirectingTo(`${target}/hop`);
    expect(await use([origin, target], false)).toMatchObject({ status: 200 });
    expectOneRow(true, origin, { status: 200 });
  });

  it("a certificate the CA does not sign keeps TLS_ERROR, its row the flag", async () => {
    const server = await peerAt("hybrid-only");

    const result = await use([server.origin], true, { ca: OTHER_CA });

    expect(result).toStrictEqual({ type: "http", status: null, error: "TLS_ERROR" });
    expect(server.requests).toBe(0);
    expectOneRow(false, server.origin, { error: "TLS_ERROR", pq_key_exchange: true });
  });

  it.each([
    ["a dead port", "CONNECTION_REFUSED", deadPort],
    ["a reset in the handshake", "INTERNAL_ERROR", resettingPort],
  ])("%s keeps %s, its row the flag", async (_what, error, port) => {
    const origin = `https://127.0.0.1:${await port()}`;
    expect(await use([origin], true)).toStrictEqual({ type: "http", status: null, error });
    expectOneRow(false, origin, { error, pq_key_exchange: true });
  });

  it("a connection cut before its answer: the failed row names what was negotiated", async () => {
    const origin = await hybridAnswering((req) => req.socket.destroy());

    const result = await use([origin], true);

    expect(result).toStrictEqual({ type: "http", status: null, error: "INTERNAL_ERROR" });
    expectOneRow(false, origin, { error: "INTERNAL_ERROR", ...HYBRID, pq_key_exchange: true });
  });

  // node's TLS server has no way to send an alert of its choice, so the client's socket is given its error.
  it("an alert 40 after the agreed handshake keeps the site's code, its row the facts", async () => {
    const alert = Object.assign(
      new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40"),
      { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
    );
    const sockets = clientSockets();
    const origin = await hybridAnswering(() => sockets[0]?.destroy(alert));

    const result = await use([origin], true);

    expect(sockets).toHaveLength(1);
    expect(result).toStrictEqual({ type: "http", status: null, error: "TLS_ERROR" });
    expectOneRow(false, origin, { error: "TLS_ERROR", ...HYBRID, pq_key_exchange: true });
  });
});
