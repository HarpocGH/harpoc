import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createSecureContext, getCACertificates, setDefaultCACertificates } from "node:tls";
import { fileURLToPath } from "node:url";
import type { WebsocketAction } from "@harpoc/shared";
import { ErrorCode, VaultError, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError, pqPeerRows } from "@harpoc/test-utils";
import type { PqPeer } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { makeApiKey, useOutcomes } from "../__fixtures__/engine-seams.js";
import { VaultEngine } from "../vault-engine.js";
import type { FakeWsScript, FakeWsServer } from "./__fixtures__/fake-ws-server.js";
import { startFakeWsServer } from "./__fixtures__/fake-ws-server.js";
import { executeWebsocketAction } from "./websocket-injector.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
const pem = (name: string): string => readFileSync(join(CERTS, name), "utf8");
const TRUSTED = { cert: pem("second-ca-cert.pem"), key: pem("second-ca-key.pem") };
const UNTRUSTED = { cert: pem("rsa-cert.pem"), key: pem("rsa-key.pem") };

const HANDLE = "secret://k";
const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };
const REFUSED_TEXT = VaultError.pqKeyExchangeRequired("refused").message;

// The context takes no CA of its own, so the peer's certificate stands in the default store.
let store: string[];
beforeAll(() => {
  store = getCACertificates("default");
  setDefaultCACertificates([...store, TRUSTED.cert]);
});
afterAll(() => setDefaultCACertificates(store));

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.mocked(createSecureContext).mockReset();
});

const startPeer = (peer: PqPeer): Promise<FakeWsServer> =>
  startFakeWsServer({ messages: ["pong"], tls: { peer, ...TRUSTED } });

/** A server the row ends. */
async function start(peer: PqPeer, script: FakeWsScript & { h2?: boolean } = {}) {
  const { h2, ...rest } = script;
  const server = await startFakeWsServer({
    messages: ["pong"],
    tls: { peer, ...TRUSTED, h2 },
    ...rest,
  });
  closers.push(server.close);
  return server;
}

const at = (server: { port: number }): string => `wss://127.0.0.1:${server.port}/`;
const action = (url: string): WebsocketAction =>
  ({ type: "websocket", url, injection: { type: "bearer" } }) as WebsocketAction;

describe("executeWebsocketAction under pq_key_exchange", () => {
  pqPeerRows({
    start: startPeer,
    use: (server) =>
      executeWebsocketAction(
        action(at(server)),
        new TextEncoder().encode("tok"),
        injectionPolicyInputSchema.parse({
          url_allowlist: [`${at(server)}*`],
          pq_key_exchange: true,
        }),
      ),
    reached: (server) => server.requests().length,
    agreed: (server) => server.agreed(),
    stop: (server) => server.close(),
  });
});

describe("useSecret (websocket), its secret.use row", () => {
  let tempDir: string;
  let engine: VaultEngine;

  beforeEach(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "harpoc-ws-pq-"));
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

  async function use(server: { port: number }, pqKeyExchange: boolean): Promise<unknown> {
    await engine.setInjectionPolicy(HANDLE, {
      url_allowlist: [`${at(server)}*`],
      pq_key_exchange: pqKeyExchange,
    });
    return engine.useSecret(HANDLE, action(at(server)));
  }

  const expectOneRow = (success: boolean, server: { port: number }, fields: object): void => {
    const received = success ? 1 : 0;
    const detail = { context: "websocket", url: at(server), sent: 0, received, ...fields };
    expect(useOutcomes(engine)).toStrictEqual([{ success, detail }]);
  };

  it.each(["classical-tls13", "tls12"] as const)(
    "%s: the refused use leaves one failed row with the flag and no facts",
    async (peer) => {
      const server = await start(peer);

      const refusal = await expectVaultError(
        () => use(server, true),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(refusal.message).toBe(REFUSED_TEXT);
      expect([server.requests().length, server.agreed()]).toEqual([0, 0]);
      expectOneRow(false, server, { error: "PQ_KEY_EXCHANGE_REQUIRED", pq_key_exchange: true });
    },
  );

  it("hybrid-only: the served use's row has the flag and what was negotiated", async () => {
    const server = await start("hybrid-only");
    expect(await use(server, true)).toMatchObject({ messages: ["pong"] });
    expectOneRow(true, server, { ...HYBRID, pq_key_exchange: true });
  });

  it.each([
    ["tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
    ["classical-tls13", { tls_version: "TLSv1.3", tls_group: "X25519" }],
    ["hybrid-only", HYBRID],
  ] as const)("without the field the row names what was negotiated: %s", async (peer, facts) => {
    const server = await start(peer);
    expect(await use(server, false)).toMatchObject({ messages: ["pong"] });
    expectOneRow(true, server, facts);
  });

  it.each([
    ["with the field", true, "hybrid-only", { ...HYBRID, pq_key_exchange: true }],
    ["without it", false, "tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
  ] as const)(
    "a wss: use opens at a server that picks h2 and speaks WebSocket over HTTP/1.1 alone, %s",
    async (_with, pqKeyExchange, peer, fields) => {
      const server = await start(peer, { h2: true });
      expect(await use(server, pqKeyExchange)).toMatchObject({ messages: ["pong"] });
      expect(server.picked()).toEqual(["h2", "http/1.1"]);
      expectOneRow(true, server, fields);
    },
  );

  it("a certificate the store does not trust keeps WEBSOCKET_CONNECT_FAILED, its row the flag", async () => {
    const server = await start("hybrid-only", { tls: { peer: "hybrid-only", ...UNTRUSTED } });

    await expectVaultError(() => use(server, true), ErrorCode.WEBSOCKET_CONNECT_FAILED);

    expect(server.requests()).toHaveLength(0);
    expectOneRow(false, server, { error: "WEBSOCKET_CONNECT_FAILED", pq_key_exchange: true });
  });

  it("a dead port keeps WEBSOCKET_CONNECT_FAILED, its row the flag", async () => {
    const dead = { port: await deadPort() };
    await expectVaultError(() => use(dead, true), ErrorCode.WEBSOCKET_CONNECT_FAILED);
    expectOneRow(false, dead, { error: "WEBSOCKET_CONNECT_FAILED", pq_key_exchange: true });
  });

  // The guard ahead of the decrypt asks the Node first; the site's own refusal is the second.
  it("a use on a Node without the groups is refused when the connector is made: one failed row, nothing dialled", async () => {
    const server = await start("hybrid-only");
    const { createSecureContext: nodes } =
      await vi.importActual<typeof import("node:tls")>("node:tls");
    vi.mocked(createSecureContext)
      .mockImplementationOnce((options) => nodes(options))
      .mockImplementationOnce(() => {
        throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
      });
    const connects = vi.spyOn(Socket.prototype, "connect");
    closers.push(() => Promise.resolve(connects.mockRestore()));

    const refusal = await expectVaultError(
      () => use(server, true),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("node").message);
    expect(vi.mocked(createSecureContext)).toHaveBeenCalledTimes(2);
    expect(connects).toHaveBeenCalledTimes(0);
    expectOneRow(false, server, { error: "PQ_KEY_EXCHANGE_REQUIRED", pq_key_exchange: true });
  });

  it("a handshake answered without a 101: the failed row names what was negotiated", async () => {
    const server = await start("hybrid-only", { respondStatus: 400 });

    await expectVaultError(() => use(server, true), ErrorCode.WEBSOCKET_CONNECT_FAILED);

    expect(server.requests()).toHaveLength(1);
    expectOneRow(false, server, {
      error: "WEBSOCKET_CONNECT_FAILED",
      ...HYBRID,
      pq_key_exchange: true,
    });
  });
});
