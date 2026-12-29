import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { createServer } from "node:http";
import type { RequestListener, Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import type { AddressInfo, Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  createSecureContext,
  getCACertificates,
  rootCertificates,
  setDefaultCACertificates,
} from "node:tls";
import { fileURLToPath } from "node:url";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import { expectVaultError, onKeyExchange, pqPeerOptions } from "@harpoc/test-utils";
import type { PqPeer } from "@harpoc/test-utils";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { VaultEngine } from "./vault-engine.js";

const PIN = vi.hoisted(() => ({ host: "token.pinned.test" }));
const REFRESHED_ACCESS_TOKEN = "pinned-refreshed-access-token";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

// The .test name never resolves in real DNS: the refresh reaches the server
// only through the addresses the validator answered for it.
vi.mock("./injection/url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/url-validator.js")>();
  return {
    ...actual,
    validateUrl: vi.fn(async (...args: Parameters<typeof actual.validateUrl>) => {
      const url = new URL(args[0]);
      return url.hostname === PIN.host
        ? { url, resolvedAddresses: ["127.0.0.1"] }
        : actual.validateUrl(...args);
    }),
  };
});

const hosts: (string | undefined)[] = [];
let server: Server;
let port: number;
let tempDir: string;
let engine: VaultEngine;

beforeAll(async () => {
  server = createServer((req, res) => {
    hosts.push(req.headers.host);
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ access_token: REFRESHED_ACCESS_TOKEN, expires_in: 3600 }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) =>
    server.close((err) => (err ? reject(err) : resolve())),
  );
});

beforeEach(async () => {
  hosts.length = 0;
  tempDir = join(tmpdir(), `harpoc-oauth-pin-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("refreshOAuthToken — the POST is pinned to the addresses validateUrl answered", () => {
  it("a stored endpoint whose name is pinned to the server is refreshed there, the Host header kept", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("pinned", {
      provider: "github",
      grant_type: "authorization_code",
      token_endpoint: `http://${PIN.host}:${port}/token`,
      auth_endpoint: "https://github.com/login/oauth/authorize",
      client_id: "pinned-client-id",
      client_secret: "pinned-client-secret",
    });
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    const expiresAt = await engine.refreshOAuthToken(secretId);

    expect(hosts).toEqual([`${PIN.host}:${port}`]);
    expect(engine.getOAuthTokenStatus(secretId).access_token_expires_at).toBe(expiresAt);
    expect(await engine["getOAuthAccessToken"](secretId)).toBe(REFRESHED_ACCESS_TOKEN);
  });
});

describe("refreshOAuthToken — the oauth.refresh row of a POST over TLS", () => {
  const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
  const PAIR = {
    cert: readFileSync(join(CERTS, "second-ca-cert.pem"), "utf8"),
    key: readFileSync(join(CERTS, "second-ca-key.pem"), "utf8"),
  };
  const HANDLE = "secret://over-tls";
  const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };
  const TOKEN_ANSWER: RequestListener = (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ access_token: REFRESHED_ACCESS_TOKEN, expires_in: 3600 }));
  };

  const trusted = getCACertificates("default");
  beforeAll(() => setDefaultCACertificates([...trusted, PAIR.cert]));
  afterAll(() => setDefaultCACertificates(trusted));

  const closers: (() => Promise<unknown>)[] = [];
  afterEach(async () => {
    for (const close of closers.splice(0).reverse()) await close();
    vi.mocked(createSecureContext).mockReset();
  });

  async function tokenEndpoint(
    peer: PqPeer,
    answer = TOKEN_ANSWER,
  ): Promise<{ url: string; requests: number; agreed: number }> {
    const seen = { url: "", requests: 0, agreed: 0 };
    const peerServer = createHttpsServer({ ...PAIR, ...pqPeerOptions(peer) }, (req, res) => {
      seen.requests += 1;
      req.resume();
      answer(req, res);
    });
    onKeyExchange(peerServer, () => (seen.agreed += 1));
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          peerServer.close(() => resolve());
          peerServer.closeAllConnections();
        }),
    );
    await new Promise<void>((resolve) => peerServer.listen(0, "127.0.0.1", resolve));
    seen.url = `https://127.0.0.1:${(peerServer.address() as AddressInfo).port}/token`;
    return seen;
  }

  async function dueSecret(token_endpoint: string, pqKeyExchange: boolean): Promise<string> {
    const { secretId, flowMark } = await engine.createOAuthSecret("over-tls", {
      provider: "github",
      grant_type: "authorization_code",
      token_endpoint,
      auth_endpoint: "https://github.com/login/oauth/authorize",
      client_id: "pinned-client-id",
      client_secret: "pinned-client-secret",
    });
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    await engine.setInjectionPolicy(HANDLE, { pq_key_exchange: pqKeyExchange });
    return secretId;
  }

  function expectOneRow(success: boolean, detail: object): void {
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.OAUTH_REFRESH })
        .map((row) => ({ success: row.success, detail: row.detail })),
    ).toStrictEqual([{ success, detail }]);
  }

  const expiryOf = (secretId: string): number | null =>
    engine.getOAuthTokenStatus(secretId).access_token_expires_at;

  it.each([
    ["one of its own", (secretId: string) => engine.refreshOAuthToken(secretId)],
    ["a use's", (secretId: string) => engine["getOAuthAccessToken"](secretId)],
  ])("a served refresh, %s: flag and facts", async (_whose, refresh) => {
    const endpoint = await tokenEndpoint("hybrid-only");
    const secretId = await dueSecret(endpoint.url, true);

    await refresh(secretId);

    expect(endpoint.requests).toBe(1);
    expect(await engine["getOAuthAccessToken"](secretId)).toBe(REFRESHED_ACCESS_TOKEN);
    expectOneRow(true, {
      new_expires_at: expiryOf(secretId),
      pq_key_exchange: true,
      ...HYBRID,
    });
  });

  it.each([
    ["tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
    ["classical-tls13", { tls_version: "TLSv1.3", tls_group: "X25519" }],
    ["hybrid-only", HYBRID],
  ] as const)("without the field a served refresh has the facts alone: %s", async (peer, facts) => {
    const secretId = await dueSecret((await tokenEndpoint(peer)).url, false);
    await engine.refreshOAuthToken(secretId);
    expectOneRow(true, { new_expires_at: expiryOf(secretId), ...facts });
  });

  it.each(["classical-tls13", "tls12"] as const)(
    "%s is refused under the field: the flag, no facts, nothing sent and nothing stored",
    async (peer) => {
      const endpoint = await tokenEndpoint(peer);
      const secretId = await dueSecret(endpoint.url, true);
      const before = expiryOf(secretId);

      await expectVaultError(
        () => engine.refreshOAuthToken(secretId),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(endpoint).toMatchObject({ requests: 0, agreed: 0 });
      expect(expiryOf(secretId)).toBe(before);
      expectOneRow(false, {
        action: "refresh",
        error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        pq_key_exchange: true,
      });
    },
  );

  it("a refresh on a Node without the groups leaves with the refusal: the flag, no facts, nothing sent and nothing stored", async () => {
    const endpoint = await tokenEndpoint("hybrid-only");
    const secretId = await dueSecret(endpoint.url, true);
    const before = expiryOf(secretId);
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    const refusal = await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("node").message);
    expect(endpoint).toMatchObject({ requests: 0, agreed: 0 });
    expect(expiryOf(secretId)).toBe(before);
    expectOneRow(false, {
      action: "refresh",
      error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      pq_key_exchange: true,
    });
  });

  it("an endpoint that answers 500 keeps OAUTH_REFRESH_FAILED: flag and facts", async () => {
    const endpoint = await tokenEndpoint("hybrid-only", (_req, res) => {
      res.writeHead(500).end();
    });
    const secretId = await dueSecret(endpoint.url, true);

    await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.OAUTH_REFRESH_FAILED,
    );

    expectOneRow(false, {
      action: "refresh",
      error: ErrorCode.OAUTH_REFRESH_FAILED,
      pq_key_exchange: true,
      ...HYBRID,
    });
  });

  it("a certificate no trusted CA signed keeps OAUTH_REFRESH_FAILED: the flag, no facts", async () => {
    const endpoint = await tokenEndpoint("hybrid-only");
    const secretId = await dueSecret(endpoint.url, true);
    setDefaultCACertificates([...rootCertificates]);
    try {
      await expectVaultError(
        () => engine.refreshOAuthToken(secretId),
        ErrorCode.OAUTH_REFRESH_FAILED,
      );
    } finally {
      setDefaultCACertificates([...trusted, PAIR.cert]);
    }

    expect(endpoint.requests).toBe(0);
    expectOneRow(false, {
      action: "refresh",
      error: ErrorCode.OAUTH_REFRESH_FAILED,
      pq_key_exchange: true,
    });
  });

  // node's TLS server has no way to send an alert of its choice, so the client's socket is given its error.
  it("an alert 40 after the agreed handshake keeps the site's code, its row the facts", async () => {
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
    const endpoint = await tokenEndpoint("hybrid-only", () => sockets[0]?.destroy(alert));
    const secretId = await dueSecret(endpoint.url, true);

    await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.OAUTH_REFRESH_FAILED,
    );

    expect(sockets).toHaveLength(1);
    expectOneRow(false, {
      action: "refresh",
      error: ErrorCode.OAUTH_REFRESH_FAILED,
      pq_key_exchange: true,
      ...HYBRID,
    });
  });
});
