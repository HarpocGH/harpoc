import { mkdirSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import { VaultEngine } from "@harpoc/core";
import {
  AuditEventType,
  ErrorCode,
  TokenPrincipalType,
  auditScopeFromToken,
  callerFromToken,
} from "@harpoc/shared";
import type { VaultError } from "@harpoc/shared";
import { handleUseRows, nonReadAuditCount, stubbedDerivations } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, ProxyEngine, ProxyReported } from "./proxy.js";
import { SECRET_VALUE } from "./__fixtures__/engine-double.js";
import { inTime, proxyRequest } from "./__fixtures__/proxy-client.js";
import type { ProxyReply } from "./__fixtures__/proxy-client.js";
import { openTunnel } from "./__fixtures__/tunnel-client.js";
import {
  FIXTURE_CA_PEM,
  UPSTREAM_TLS,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

const CA_HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: CA_HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: CA_HOSTS };

let upstream: UpstreamFixture;
let tempDir: string;
let engine: VaultEngine;
let resolveForProxy: Mock<ProxyEngine["resolveForProxy"]>;
let proxyEngine: ProxyEngine;
let proxy: EgressProxy;
let port: number;
/** Each report's code, status and object. */
let reports: [ErrorCode, number, ProxyReported | undefined][];
const onError = (err: VaultError, status: number, reported?: ProxyReported): void => {
  reports.push([err.code, status, reported]);
};

beforeAll(async () => {
  upstream = await startUpstream();
});

afterAll(async () => {
  await upstream.close();
});

beforeEach(async () => {
  upstream.seen.length = 0;
  tempDir = join(
    tmpdir(),
    `harpoc-egress-proxy-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  engine.registerAgent({ name: "agent-a" });
  resolveForProxy = vi.fn<ProxyEngine["resolveForProxy"]>();
  // The real engine behind the ten members; resolveForProxy is the engine
  // lane's, so these rows reach it only to prove they never do, but the one
  // that hands it on to read its row.
  proxyEngine = {
    verifyToken: (token) => engine.verifyToken(token),
    auditScopeRefusal: (caller, operation, reason) =>
      engine.auditScopeRefusal(caller, operation, reason),
    auditProxyRefusal: (caller, operation, code) =>
      engine.auditProxyRefusal(caller, operation, code),
    auditProxyPass: (caller, operation, error, options) =>
      engine.auditProxyPass(caller, operation, error, options),
    auditServerStart: (options) => engine.auditServerStart(options),
    assertProxyConsumer: (caller) => engine.assertProxyConsumer(caller),
    proxyBrokersAuthority: (caller, origin) => engine.proxyBrokersAuthority(caller, origin),
    resolveForProxy,
    keptResponseHeaders: (handle, caller) => engine.keptResponseHeaders(handle, caller),
    checkForProxy: (handle, caller, target) => engine.checkForProxy(handle, caller, target),
  };
  reports = [];
  proxy = createEgressProxy({ engine: proxyEngine, onError });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
});

afterEach(async () => {
  try {
    await proxy?.close();
    await engine?.destroy();
  } finally {
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

function send(token: string, headers: Record<string, string> = {}): Promise<ProxyReply> {
  return proxyRequest({
    port,
    path: `/127.0.0.1:${upstream.port}/user`,
    headers: { "proxy-authorization": `Bearer ${token}`, ...headers },
  });
}

// A pass-through has no CA pin: the fixture CA joins the default store.
describe("a pass-through against a real engine", () => {
  let restore: () => void;

  beforeAll(() => {
    restore = trustFixtureCaByDefault();
  });

  afterAll(() => {
    restore();
  });

  it("a live use token passes a request through; the engine writes one proxy.pass row with the caller's columns, the method and origin and the interface, and no secret.use row", async () => {
    const token = engine.createToken("agent-a", ["use"]);
    const reply = await send(token);

    expect(reply.status).toBe(200);
    expect(upstream.seen).toHaveLength(1);
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_USE })).toHaveLength(0);
    const rows = engine.queryAudit({ eventType: AuditEventType.PROXY_PASS });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      secret_id: null,
      principal_type: "agent",
      principal_id: "agent-a",
      ip_address: "127.0.0.1",
      success: true,
    });
    expect(rows[0]?.detail).toEqual({ operation: `GET ${upstream.origin}`, interface: "proxy" });
  });

  it("under the agent's pq=require its row carries the flag, and the listener's start row the spec's pq", async () => {
    await proxy.close();
    proxy = createEgressProxy({
      engine: proxyEngine,
      onError,
      passConnect: [{ agent: "agent-a", entries: [{ host: "*", port: 443 }], pq: "require" }],
    });
    port = (await proxy.listenTcp(0, "127.0.0.1")).port;

    expect((await send(engine.createToken("agent-a", ["use"]))).status).toBe(200);

    expect(
      engine.queryAudit({ eventType: AuditEventType.PROXY_PASS }).map((row) => row.detail),
    ).toStrictEqual([
      { operation: `GET ${upstream.origin}`, interface: "proxy", pq_key_exchange: true },
    ]);
    const [start] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(start?.detail?.pass_connect).toStrictEqual([
      { agent: "agent-a", hosts: ["*:443"], pq: "require" },
    ]);
  });

  it("a name-scoped reader's trail query does not hold the proxy.pass row", async () => {
    engine.registerAgent({ name: "reader" });
    const reader = engine.verifyToken(
      engine.createToken("reader", ["admin"], undefined, { secrets: ["gh-*"] }),
    );
    expect((await send(engine.createToken("agent-a", ["use"]))).status).toBe(200);

    expect(
      engine.queryAudit(
        { eventType: AuditEventType.PROXY_PASS },
        auditScopeFromToken(reader),
        callerFromToken(reader, "rest"),
      ),
    ).toEqual([]);
    expect(engine.queryAudit({ eventType: AuditEventType.PROXY_PASS })).toHaveLength(1);
  });
});

describe("the proxy against a real engine", () => {
  it("the Argon2 stub answers the engine's key derivations", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it("an expired token is 407 TOKEN_EXPIRED with the Basic and the Bearer challenge and no WWW-Authenticate, and writes no audit row", async () => {
    const token = engine.createToken("agent-a", ["use"], 0);
    const rowsBefore = nonReadAuditCount(engine);

    const reply = await send(token, { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(407);
    expect(reply.headers["proxy-authenticate"]).toBe('Basic realm="harpoc", Bearer realm="harpoc"');
    expect(reply.headers["www-authenticate"]).toBeUndefined();
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.TOKEN_EXPIRED });
    expect(nonReadAuditCount(engine)).toBe(rowsBefore);
    expect(resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it.each([
    ["a revoked token", "revoked", 401, ErrorCode.TOKEN_REVOKED],
    ["a malformed token", "malformed", 401, ErrorCode.INVALID_TOKEN],
  ])("%s (%s) is %i %s and writes no audit row", async (_title, kind, status, code) => {
    let token = "not-a-jwt";
    if (kind === "revoked") {
      token = engine.createToken("agent-a", ["use"]);
      engine.revokeToken(engine.verifyToken(token).jti);
    }
    const rowsBefore = nonReadAuditCount(engine);

    const reply = await send(token, { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(status);
    expect(JSON.parse(reply.body)).toMatchObject({ error: code });
    expect(nonReadAuditCount(engine)).toBe(rowsBefore);
    expect(resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it("a sealed vault answers 503 VAULT_LOCKED", async () => {
    const token = engine.createToken("agent-a", ["use"]);
    await engine.lock();

    const reply = await send(token);

    expect(reply.status).toBe(503);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.VAULT_LOCKED,
      message: "Vault is locked",
    });
    expect(upstream.seen).toHaveLength(0);
  });

  it("a read-scoped token's brokered request is 403 after one access.denied row naming the proxy operation", async () => {
    const token = engine.createToken("agent-a", ["read"]);
    const reply = await send(token, { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.ACCESS_DENIED });
    const rows = engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      secret_id: null,
      principal_type: "agent",
      principal_id: "agent-a",
      ip_address: "127.0.0.1",
      success: false,
      detail: {
        operation: `GET ${upstream.origin}/user`,
        error: ErrorCode.ACCESS_DENIED,
        reason: "permission",
        interface: "proxy",
      },
    });
    expect(resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it("a tool token whose subject is no agent name is refused its brokered request with its row, and reported principal: null", async () => {
    const token = engine.createToken("ops.bot", ["read"], undefined, {
      principalType: TokenPrincipalType.TOOL,
    });

    const reply = await send(token, { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(403);
    const rows = engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ principal_type: "tool", principal_id: "ops.bot" });
    expect(reports).toEqual([
      [
        ErrorCode.ACCESS_DENIED,
        403,
        {
          operation: `GET ${upstream.origin}`,
          principal: null,
          tokenless: false,
          handle: "secret://gh-pat",
        },
      ],
    ]);
  });

  it("a CONNECT to a host outside the CA's names is 403 after one access.denied row naming the host, reported with its operation, its caller and the reason ca", async () => {
    await proxy.close();
    proxy = createEgressProxy({ engine: proxyEngine, ca: CA_OPTIONS, onError });
    port = (await proxy.listenTcp(0, "127.0.0.1")).port;
    const token = engine.createToken("agent-a", ["use"]);
    const rowsBefore = nonReadAuditCount(engine);

    const answer = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: [`Proxy-Authorization: Bearer ${token}`],
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toMatchObject({ error: ErrorCode.PROXY_CONNECT_DENIED });
    expect(nonReadAuditCount(engine)).toBe(rowsBefore + 1);
    const rows = engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      secret_id: null,
      principal_type: "agent",
      principal_id: "agent-a",
      ip_address: "127.0.0.1",
      success: false,
      detail: {
        operation: "CONNECT evil.example:443",
        error: ErrorCode.PROXY_CONNECT_DENIED,
        reason: "proxy",
        interface: "proxy",
      },
    });
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_CONNECT_DENIED,
        403,
        {
          operation: "CONNECT evil.example:443",
          principal: "agent-a",
          tokenless: false,
          reason: "ca",
        },
      ],
    ]);
    expect(resolveForProxy).toHaveBeenCalledTimes(0);
  });

  it("a client that hangs up ahead of its response's head leaves the request's one secret.use row, failed PROXY_CLIENT_DISCONNECTED with no status, and no report", async () => {
    const silent = await startUpstream();
    try {
      const handle = "secret://gh-pat";
      await engine.createSecret({
        name: "gh-pat",
        type: "api_key",
        value: new Uint8Array(Buffer.from(SECRET_VALUE)),
      });
      await engine.setConnectionConfig(handle, { http: { ca_pem: FIXTURE_CA_PEM } });
      await engine.setInjectionPolicy(handle, {
        url_allowlist: [`${silent.origin}/*`],
        proxy: true,
      });
      engine.grantPolicy(
        {
          secretId: await engine.resolveSecretId(handle),
          principalType: "agent",
          principalId: "agent-a",
          permissions: ["use"],
        },
        "test-admin",
      );
      resolveForProxy.mockImplementation((...args) => engine.resolveForProxy(...args));
      await proxy.close();
      proxy = createEgressProxy({ engine: proxyEngine, onError, timeoutMs: 3_000 });
      port = (await proxy.listenTcp(0, "127.0.0.1")).port;
      let closed = (): void => undefined;
      const upstreamClosed = new Promise<void>((resolve) => {
        closed = resolve;
      });
      const client = connect(port, "127.0.0.1");
      client.on("error", () => undefined);
      silent.script((req) => {
        req.socket.once("close", closed);
        client.destroy();
      });

      client.write(
        [
          `GET /127.0.0.1:${silent.port}/user HTTP/1.1`,
          "Host: proxy",
          `Proxy-Authorization: Bearer ${engine.createToken("agent-a", ["use"])}`,
          "Authorization: Bearer harpoc:gh-pat",
          "",
          "",
        ].join("\r\n"),
      );
      await inTime(upstreamClosed, "the upstream's connection was still open");
      await proxy.close();

      const rows = await handleUseRows(engine, handle);
      expect(rows.map((row) => [row.success, row.detail])).toEqual([
        [
          false,
          {
            context: "proxy",
            method: "GET",
            origin: silent.origin,
            path: "/user",
            error: ErrorCode.PROXY_CLIENT_DISCONNECTED,
            ca_pinned: true,
            ...UPSTREAM_TLS,
            interface: "proxy",
          },
        ],
      ]);
      expect(reports).toEqual([]);
    } finally {
      await silent.close();
    }
  });

  it("listenTcp wrote one server.start row: transport proxy, the bound port, the host", () => {
    const rows = engine.queryAudit({ eventType: AuditEventType.SERVER_START });

    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      transport: "proxy",
      tokenless: false,
      tty_prompt: false,
      port,
      host: "127.0.0.1",
    });
  });
});
