import { mkdirSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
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
import {
  handleUseRows,
  nonReadAuditCount,
  stubbedDerivations,
  trailUnder,
} from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, ProxyEngine, ProxyReported } from "./proxy.js";
import { RefusalBudget, refusalBudgetKey } from "./refusal-budget.js";
import { SECRET_VALUE } from "./__fixtures__/engine-double.js";
import { inTime, proxyRequest } from "./__fixtures__/proxy-client.js";
import type { ProxyReply } from "./__fixtures__/proxy-client.js";
import {
  ESTABLISHED,
  answerInTunnel,
  closeOf,
  fields,
  openTunnel,
} from "./__fixtures__/tunnel-client.js";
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
const HANDLE = "secret://gh-pat";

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

/** `HANDLE`, pinned to the fixture CA, allowed for `origin` through the proxy and granted to agent-a: the grant's id. */
async function brokeredSecret(origin: string): Promise<string> {
  await engine.createSecret({
    name: "gh-pat",
    type: "api_key",
    value: new Uint8Array(Buffer.from(SECRET_VALUE)),
  });
  await engine.setConnectionConfig(HANDLE, { http: { ca_pem: FIXTURE_CA_PEM } });
  await engine.setInjectionPolicy(HANDLE, { url_allowlist: [`${origin}/*`], proxy: true });
  const grant = engine.grantPolicy(
    {
      secretId: await engine.resolveSecretId(HANDLE),
      principalType: "agent",
      principalId: "agent-a",
      permissions: ["use"],
    },
    "test-admin",
  );
  return grant.id;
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
      await brokeredSecret(silent.origin);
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

      const rows = await handleUseRows(engine, HANDLE);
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

describe("a token that ends behind the admission, while the engine derives its request's handle", () => {
  const TTL_MS = 60_000;
  const KEY = refusalBudgetKey({
    principal_type: TokenPrincipalType.AGENT,
    principal_id: "agent-a",
  });
  const SECRET = `secret=${encodeURIComponent(HANDLE)}`;
  const BROKERED = { authorization: "Bearer harpoc:gh-pat" };
  const CHALLENGES = {
    401: { "www-authenticate": 'Bearer realm="harpoc"' },
    407: { "proxy-authenticate": 'Basic realm="harpoc", Bearer realm="harpoc"' },
  };
  /** What a report names of the token's caller. */
  const CALLER: ProxyReported = { principal: "agent-a", tokenless: false };
  /** How a token ends, its code, its status outside a tunnel and its text. */
  const ENDS = [
    ["revoked", ErrorCode.TOKEN_REVOKED, 401, "Token revoked"],
    ["expired", ErrorCode.TOKEN_EXPIRED, 407, "Token expired"],
  ] as const;
  type End = (typeof ENDS)[number][0];

  /** Each request the engine judges, the type of its row and what its report names beside its caller. */
  const requests: [
    title: string,
    path: () => string,
    headers: Record<string, string>,
    eventType: AuditEventType,
    named: () => ProxyReported,
  ][] = [
    [
      "a brokered request",
      () => `/127.0.0.1:${upstream.port}/user`,
      BROKERED,
      AuditEventType.SECRET_USE,
      () => ({ operation: `GET ${upstream.origin}`, handle: HANDLE }),
    ],
    [
      "a read of its kept headers",
      () => `/.harpoc/response-headers?${SECRET}`,
      {},
      AuditEventType.SECRET_READ,
      () => ({ operation: "proxy response-headers" }),
    ],
    [
      "a check",
      () => `/.harpoc/check?${SECRET}&url=${encodeURIComponent(`${upstream.origin}/user`)}`,
      {},
      AuditEventType.SECRET_CHECK,
      () => ({ operation: "proxy check" }),
    ],
  ];

  let grantId: string;
  let budget: RefusalBudget;
  let charge: MockInstance<RefusalBudget["charge"]>;
  /** What happens once while the next of the three engine calls is under way. */
  let meanwhile: () => void;

  /** The call has run to its first wait, the handle's derivation: its judgement stands behind it. */
  function underWay<T>(answer: Promise<T>): Promise<T> {
    const now = meanwhile;
    meanwhile = () => undefined;
    now();
    return answer;
  }

  beforeEach(async () => {
    meanwhile = () => undefined;
    grantId = await brokeredSecret(upstream.origin);
    resolveForProxy.mockImplementation((...args) => underWay(engine.resolveForProxy(...args)));
    proxyEngine.keptResponseHeaders = (...args) => underWay(engine.keptResponseHeaders(...args));
    proxyEngine.checkForProxy = (...args) => underWay(engine.checkForProxy(...args));
    await proxy.close();
    budget = new RefusalBudget(1);
    charge = vi.spyOn(budget, "charge");
    proxy = createEgressProxy({
      engine: proxyEngine,
      ca: CA_OPTIONS,
      refusalBudget: budget,
      onError,
    });
    port = (await proxy.listenTcp(0, "127.0.0.1")).port;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  /** A token of agent-a and what ends it: a revoke, or the clock past its expiry. */
  function endingToken(how: End): { token: string; end: () => void } {
    const token = engine.createToken("agent-a", ["use"], TTL_MS);
    const { jti } = engine.verifyToken(token);
    return {
      token,
      end:
        how === "revoked"
          ? () => engine.revokeToken(jti)
          : () => {
              vi.useFakeTimers({ toFake: ["Date"] });
              vi.setSystemTime(Date.now() + TTL_MS + 1_000);
            },
    };
  }

  function ask(
    token: string,
    path: string,
    headers: Record<string, string> = {},
  ): Promise<ProxyReply> {
    return proxyRequest({
      port,
      path,
      headers: { "proxy-authorization": `Bearer ${token}`, ...headers },
    });
  }

  /** An answer as two of its kind compare: without its date and without what an own answer alone carries. */
  function compared(reply: ProxyReply): unknown {
    const headers = { ...reply.headers };
    delete headers.date;
    delete headers["cache-control"];
    return { status: reply.status, headers, body: reply.body };
  }

  describe.each(requests)("%s outside a tunnel", (_title, path, headers, eventType, named) => {
    it.each(ENDS)(
      "under a token %s there is answered as the door answers that token, %s and %i, after one failed row of its call; reported once for both, no refusal charged, and a live token of its principal is served next",
      async (how, code, status, message) => {
        const { token, end } = endingToken(how);
        expect(budget.spent(KEY)).toBe(false);

        meanwhile = end;
        const held = await ask(token, path(), headers);

        expect(upstream.seen).toHaveLength(0);
        expect(trailUnder(engine, "agent-a")).toStrictEqual([[eventType, false, code]]);
        expect(held.status).toBe(status);
        expect(held.headers).toMatchObject(CHALLENGES[status]);
        expect(JSON.parse(held.body)).toStrictEqual({ error: code, message });
        const fresh = await ask(token, path(), headers);
        expect(compared(held)).toStrictEqual(compared(fresh));
        expect(trailUnder(engine, "agent-a")).toHaveLength(1);
        expect(reports).toStrictEqual([[code, status, { ...CALLER, ...named() }]]);
        expect(charge).toHaveBeenCalledTimes(0);
        expect(budget.spent(KEY)).toBe(false);
        const live = engine.createToken("agent-a", ["use"]);
        expect((await ask(live, path(), headers)).status).toBe(200);
      },
    );
  });

  it.each(requests.slice(1))(
    "%s keeps an own answer's no-store where its token ended",
    async (_title, path) => {
      const { token, end } = endingToken("expired");

      meanwhile = end;
      const held = await ask(token, path());

      expect(held.status).toBe(407);
      expect(held.headers["cache-control"]).toBe("no-store");
    },
  );

  it.each(ENDS)(
    "a brokered request inside a tunnel under a token %s there is answered as the next request of that token inside one, %s and 401, and ends its tunnel, after one failed secret.use row; reported once for both, no refusal charged",
    async (how, code, _status, message) => {
      const { token, end } = endingToken(how);
      const authority = `127.0.0.1:${upstream.port}`;
      const opened = [];
      for (let i = 0; i < 2; i++) {
        const tunnel = await openTunnel({
          port,
          authority,
          fields: fields(token),
          ca: CA.rootPem,
        });
        expect(tunnel.established).toBe(ESTABLISHED);
        opened.push(tunnel.socket as TLSSocket);
      }
      const [first, second] = opened as [TLSSocket, TLSSocket];
      const request = `GET /user HTTP/1.1\r\nHost: ${authority}\r\nAuthorization: Bearer harpoc:gh-pat\r\n\r\n`;
      const undated = (answer: string): string[] =>
        answer.split("\r\n").filter((line) => !line.startsWith("Date: "));

      meanwhile = end;
      const closed = closeOf(first);
      const held = undated(await answerInTunnel(first, request));

      expect(upstream.seen).toHaveLength(0);
      expect(trailUnder(engine, "agent-a")).toStrictEqual([
        [AuditEventType.SECRET_USE, false, code],
      ]);
      expect(held[0]).toBe("HTTP/1.1 401 Unauthorized");
      expect(held.filter((line) => /^(www|proxy)-authenticate: /i.test(line))).toStrictEqual([
        'www-authenticate: Bearer realm="harpoc"',
      ]);
      expect(held).toContain("Connection: close");
      expect(held.at(-1)).toBe(JSON.stringify({ error: code, message }));
      await inTime(closed, "the tunnel did not close after its Connection: close");
      expect(held).toStrictEqual(undated(await answerInTunnel(second, request)));
      expect(trailUnder(engine, "agent-a")).toHaveLength(1);
      expect(reports).toStrictEqual([
        [code, 401, { ...CALLER, operation: `GET ${upstream.origin}`, handle: HANDLE }],
      ]);
      expect(charge).toHaveBeenCalledTimes(0);
      expect(budget.spent(KEY)).toBe(false);
    },
  );

  it("control: a brokered request whose grant is revoked there is a refusal of its caller: it charges, and the budget it spends refuses the principal's next request", async () => {
    const token = engine.createToken("agent-a", ["use"]);

    meanwhile = () => engine.revokePolicy(grantId);
    const held = await ask(token, `/127.0.0.1:${upstream.port}/user`, BROKERED);

    expect(held.status).toBe(404);
    expect(JSON.parse(held.body)).toMatchObject({ error: ErrorCode.SECRET_NOT_FOUND });
    expect(charge.mock.calls).toStrictEqual([[KEY]]);
    expect(budget.spent(KEY)).toBe(true);
    expect((await ask(token, `/127.0.0.1:${upstream.port}/plain`)).status).toBe(429);
  });
});
