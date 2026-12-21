import { mkdtempSync, rmSync } from "node:fs";
import type { OutgoingHttpHeaders } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import { ErrorCode, RateLimiter, VaultError, proxySocketCaller } from "@harpoc/shared";
import type { KeptResponseHeaders } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { createEgressProxy } from "./proxy.js";
import type {
  EgressProxy,
  EgressProxyOptions,
  ProxyEngine,
  ProxyReported,
  ProxyServed,
} from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { TOKENS, engineDouble, verifyAs } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { onPlatform } from "./__fixtures__/platform.js";
import { proxyRequest } from "./__fixtures__/proxy-client.js";
import type { ProxyReply } from "./__fixtures__/proxy-client.js";
import { exchangeInTunnel, openTunnel } from "./__fixtures__/tunnel-client.js";
import {
  CAN_SET_DEFAULT_CA,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };

const HANDLE = "secret://gh-pat";
const SECRET = `secret=${encodeURIComponent(HANDLE)}`;
const READ = `/.harpoc/response-headers?${SECRET}`;
const TELEGRAM = "https://api.telegram.org/botharpoc:gh-pat/getMe";
const CHECK = `/.harpoc/check?${SECRET}&url=${encodeURIComponent(TELEGRAM)}`;
const READ_OPERATION = "proxy response-headers";
const CHECK_OPERATION = "proxy check";
const TOKEN = { "proxy-authorization": `Bearer ${TOKENS.use}` };
const BUDGET_KEY = "agent:agent-a";
const OWN_KEY = `own ${BUDGET_KEY} ${HANDLE}`;
const MARKER = "zq-own-request-fault-marker";
const UID = 1001;
/** What a report names of the token's caller. */
const TOKEN_CALLER: ProxyReported = { principal: "agent-a", tokenless: false };
const RECORD: KeptResponseHeaders = {
  headers: { "x-ratelimit-remaining": { value: "4999", at: 1_766_000_000_000, status: 200 } },
  omitted: ["x-trace-blob"],
};
/** The read and the check: their line and their fixed operation. */
const REQUESTS = [
  ["the read", READ, READ_OPERATION],
  ["the check", CHECK, CHECK_OPERATION],
] as const;

let upstream: UpstreamFixture;
let double: EngineDouble;
let budget: RefusalBudget;
let charge: MockInstance<RefusalBudget["charge"]>;
let lookup: Mock<PeerUidLookup>;
/** The handles' limiter every proxy of the suite draws on, unless a row hands its own. */
let limiter: RateLimiter;
let checkSecret: MockInstance<RateLimiter["checkSecret"]>;
let proxy: EgressProxy;
let port: number;
let reports: [ErrorCode, number, ProxyReported | undefined][];
let served: ProxyServed[];
const proxies: EgressProxy[] = [];

beforeAll(async () => {
  upstream = await startUpstream();
});

afterAll(async () => {
  await upstream.close();
});

beforeEach(() => {
  upstream.seen.length = 0;
  upstream.script((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok");
  });
  double = engineDouble();
  budget = new RefusalBudget();
  charge = vi.spyOn(budget, "charge");
  lookup = vi.fn<PeerUidLookup>(async () => UID);
  limiter = new RateLimiter();
  checkSecret = vi.spyOn(limiter, "checkSecret");
  reports = [];
  served = [];
});

afterEach(async () => {
  await Promise.all(proxies.splice(0).map((created) => created.close()));
});

function makeProxy(extra: Partial<EgressProxyOptions> = {}): void {
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    refusalBudget: budget,
    rateLimiter: limiter,
    peerUid: lookup,
    onError: (err, status, reported) => reports.push([err.code, status, reported]),
    onServed: (each) => served.push(each),
    ...extra,
  });
  proxies.push(proxy);
}

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  makeProxy(extra);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** An own request on the TCP listener, with the use token unless other fields are given. */
function own(
  path: string,
  headers: OutgoingHttpHeaders = TOKEN,
  method = "GET",
): Promise<ProxyReply> {
  return proxyRequest({ port, path, headers, method });
}

/** The answer is JSON that no cache keeps. */
function expectOwnAnswer(reply: ProxyReply): void {
  expect(reply.headers["content-type"]).toBe("application/json");
  expect(reply.headers["cache-control"]).toBe("no-store");
}

/** Nothing went upstream, no lease opened, the proxy wrote no row and charged nothing. */
function expectNothingElse(): void {
  expect(upstream.seen).toHaveLength(0);
  expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
  expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
  expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
  expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
  expect(charge).toHaveBeenCalledTimes(0);
}

const TOKEN_CALLER_FIELDS = {
  principal_type: "agent",
  principal_id: "agent-a",
  interface: "proxy",
};

describe("served with a token on the TCP listener", () => {
  beforeEach(async () => {
    await startProxy();
  });

  it("the read answers 200 with the engine's record, as JSON with no-store; the engine is asked with the handle and the token's caller; nothing goes upstream, onServed hears nothing", async () => {
    double.keptResponseHeaders.mockResolvedValueOnce(RECORD);

    const reply = await own(READ);

    expect(reply.status).toBe(200);
    expectOwnAnswer(reply);
    expect(JSON.parse(reply.body)).toStrictEqual(RECORD);
    expect(double.keptResponseHeaders).toHaveBeenCalledTimes(1);
    expect(double.keptResponseHeaders.mock.calls[0]?.[0]).toBe(HANDLE);
    expect(double.keptResponseHeaders.mock.calls[0]?.[1]).toMatchObject(TOKEN_CALLER_FIELDS);
    expect(double.checkForProxy).toHaveBeenCalledTimes(0);
    expectNothingElse();
    expect(served).toEqual([]);
    expect(reports).toEqual([]);
  });

  it("an empty record answers an empty headers object and list", async () => {
    const reply = await own(READ);

    expect(reply.status).toBe(200);
    expect(JSON.parse(reply.body)).toStrictEqual({ headers: {}, omitted: [] });
  });

  it("the check answers 200 with the verdict, as JSON with no-store; the engine judges the url's target with the path position's prefix; nothing goes upstream, onServed hears nothing", async () => {
    double.checkForProxy.mockResolvedValueOnce({
      allowed: true,
      policy_updated_at: 1_766_000_000_123,
    });

    const reply = await own(CHECK);

    expect(reply.status).toBe(200);
    expectOwnAnswer(reply);
    expect(JSON.parse(reply.body)).toStrictEqual({
      allowed: true,
      policy_updated_at: 1_766_000_000_123,
    });
    expect(double.checkForProxy).toHaveBeenCalledTimes(1);
    const [handle, caller, target] = double.checkForProxy.mock.calls[0] ?? [];
    expect(handle).toBe(HANDLE);
    expect(caller).toMatchObject(TOKEN_CALLER_FIELDS);
    expect(target).toStrictEqual({
      method: "GET",
      origin: "https://api.telegram.org",
      path: "/botharpoc:gh-pat/getMe",
      pathPrefix: "bot",
    });
    expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
    expectNothingElse();
    expect(served).toEqual([]);
    expect(reports).toEqual([]);
  });

  it("the check of a plain loopback url with a method judges both readings and that method", async () => {
    const url = "http://127.0.0.1:8080/v1/items?page=2";

    const reply = await own(
      `/.harpoc/check?${SECRET}&url=${encodeURIComponent(url)}&method=DELETE`,
    );

    expect(reply.status).toBe(200);
    expect(double.checkForProxy.mock.calls[0]?.[2]).toStrictEqual({
      method: "DELETE",
      origin: "https://127.0.0.1:8080",
      path: "/v1/items",
      plainOrigin: "http://127.0.0.1:8080",
    });
  });

  it("a refusing verdict answers 200 with its code and time and charges the budget once; no row of the proxy", async () => {
    double.checkForProxy.mockResolvedValueOnce({
      allowed: false,
      error: ErrorCode.URL_NOT_ALLOWED,
      policy_updated_at: 1_766_000_000_456,
    });

    const reply = await own(CHECK);

    expect(reply.status).toBe(200);
    expectOwnAnswer(reply);
    expect(JSON.parse(reply.body)).toStrictEqual({
      allowed: false,
      error: ErrorCode.URL_NOT_ALLOWED,
      policy_updated_at: 1_766_000_000_456,
    });
    expect(charge).toHaveBeenCalledTimes(1);
    expect(charge).toHaveBeenCalledWith(BUDGET_KEY);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(reports).toEqual([]);
  });

  it.each([
    ["SECRET_NOT_FOUND, a guessed name", ErrorCode.SECRET_NOT_FOUND, 1],
    ["ACCESS_DENIED", ErrorCode.ACCESS_DENIED, 1],
    ["PROXY_PLACEHOLDER_DENIED", ErrorCode.PROXY_PLACEHOLDER_DENIED, 1],
    [
      "SSH_BOOTSTRAP_UNCONFIRMED, a 502 a refused use does not charge",
      ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
      0,
    ],
  ])(
    "a verdict of %s charges as a refused use of that code does",
    async (_title, code, charges) => {
      double.checkForProxy.mockResolvedValueOnce({ allowed: false, error: code });

      const reply = await own(CHECK);

      expect(reply.status).toBe(200);
      expect(JSON.parse(reply.body)).toStrictEqual({ allowed: false, error: code });
      expect(charge).toHaveBeenCalledTimes(charges);
    },
  );

  it("a refusing verdict whose charge spends the budget leaves the trip row and its report", async () => {
    budget = new RefusalBudget(1);
    charge = vi.spyOn(budget, "charge");
    await startProxy();
    double.checkForProxy.mockResolvedValueOnce({
      allowed: false,
      error: ErrorCode.SECRET_NOT_FOUND,
    });

    const reply = await own(CHECK);
    const after = await own(READ);

    expect(reply.status).toBe(200);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [
        expect.objectContaining(TOKEN_CALLER_FIELDS),
        "proxy refusal budget",
        ErrorCode.RATE_LIMIT_EXCEEDED,
      ],
    ]);
    expect(reports).toEqual([
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429, { ...TOKEN_CALLER, limit: "refusals" }],
    ]);
    expect(after.status).toBe(429);
    expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
  });

  it.each(REQUESTS)(
    "%s refused by the engine is answered with the refusal's status and code, reported under its fixed operation, and charged once",
    async (_title, line, operation) => {
      const refusal = new VaultError(
        ErrorCode.SECRET_NOT_FOUND,
        "Secret not found: secret://gh-pat",
      );
      double.keptResponseHeaders.mockRejectedValueOnce(refusal);
      double.checkForProxy.mockRejectedValueOnce(refusal);

      const reply = await own(line);

      expect(reply.status).toBe(404);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toStrictEqual({
        error: ErrorCode.SECRET_NOT_FOUND,
        message: "Secret not found: secret://gh-pat",
      });
      expect(charge).toHaveBeenCalledTimes(1);
      expect(charge).toHaveBeenCalledWith(BUDGET_KEY);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(reports).toEqual([[ErrorCode.SECRET_NOT_FOUND, 404, { ...TOKEN_CALLER, operation }]]);
      expect(served).toEqual([]);
    },
  );

  it.each(REQUESTS)(
    "%s refused INVALID_INPUT by the engine charges nothing",
    async (_title, line) => {
      const refusal = VaultError.invalidInput("Invalid proxy target");
      double.keptResponseHeaders.mockRejectedValueOnce(refusal);
      double.checkForProxy.mockRejectedValueOnce(refusal);

      const reply = await own(line);

      expect(reply.status).toBe(400);
      expect(charge).toHaveBeenCalledTimes(0);
    },
  );

  it.each(REQUESTS)(
    "%s on a vault sealed under it is 503 VAULT_LOCKED with no row and no charge",
    async (_title, line, operation) => {
      double.keptResponseHeaders.mockRejectedValueOnce(VaultError.vaultLocked());
      double.checkForProxy.mockRejectedValueOnce(VaultError.vaultLocked());

      const reply = await own(line);

      expect(reply.status).toBe(503);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toStrictEqual({
        error: ErrorCode.VAULT_LOCKED,
        message: "Vault is locked",
      });
      expectNothingElse();
      expect(reports).toEqual([[ErrorCode.VAULT_LOCKED, 503, { ...TOKEN_CALLER, operation }]]);
    },
  );

  it.each(REQUESTS)(
    "%s whose engine throws no VaultError is the generic 500, its text nowhere, JSON with no-store",
    async (_title, line) => {
      double.keptResponseHeaders.mockRejectedValueOnce(new Error(MARKER));
      double.checkForProxy.mockRejectedValueOnce(new Error(MARKER));

      const reply = await own(line);

      expectAbsent(reply.raw, MARKER, "the answer");
      expect(reply.status).toBe(500);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toStrictEqual({
        error: ErrorCode.INTERNAL_ERROR,
        message: "Internal proxy error",
      });
      expect(charge).toHaveBeenCalledTimes(0);
      expect(reports).toEqual([[ErrorCode.INTERNAL_ERROR, 500, undefined]]);
    },
  );
});

describe("the shape, before anything else is asked", () => {
  beforeEach(async () => {
    await startProxy();
  });

  it.each([
    ["another name", `/.harpoc/other?${SECRET}`, "GET", undefined],
    ["the bare segment", "/.harpoc", "GET", undefined],
    ["another method", READ, "POST", READ_OPERATION],
    ["an unknown parameter", `${CHECK}&header=x`, "GET", CHECK_OPERATION],
    ["a repeated parameter", `${READ}&${SECRET}`, "GET", READ_OPERATION],
    [
      "a placeholder as secret",
      "/.harpoc/response-headers?secret=harpoc%3Agh-pat",
      "GET",
      READ_OPERATION,
    ],
    ["a check without a url", `/.harpoc/check?${SECRET}`, "GET", CHECK_OPERATION],
    [
      "a relative url",
      `/.harpoc/check?${SECRET}&url=%2Fapi.example.com%2Fx`,
      "GET",
      CHECK_OPERATION,
    ],
    [
      "a url whose path names another secret",
      `/.harpoc/check?${SECRET}&url=${encodeURIComponent("https://api.telegram.org/botharpoc:other/getMe")}`,
      "GET",
      CHECK_OPERATION,
    ],
    ["a method no brokered request carries", `${CHECK}&method=get`, "GET", CHECK_OPERATION],
  ])(
    "%s is 400 INVALID_INPUT, JSON with no-store, no row, no charge, no bucket, no engine; reported under the name where it is known",
    async (_title, line, method, operation) => {
      const reply = await own(line, TOKEN, method);

      expect(reply.status).toBe(400);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.INVALID_INPUT });
      expectNothingElse();
      expect(checkSecret).toHaveBeenCalledTimes(0);
      expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
      expect(double.checkForProxy).toHaveBeenCalledTimes(0);
      expect(reports).toEqual([
        [
          ErrorCode.INVALID_INPUT,
          400,
          operation === undefined ? TOKEN_CALLER : { ...TOKEN_CALLER, operation },
        ],
      ]);
    },
  );
});

/** Each token scope that refuses `secret://gh-pat`: its token, its reason and its text. */
const SCOPES = [
  ["a token without use", TOKENS.read, "permission", "Access denied: Token lacks permission: use"],
  [
    "a token scoped to other names",
    "tok-names",
    "secret",
    "Access denied: Token does not grant access to this secret",
  ],
  [
    "a token scoped to a project",
    TOKENS.project,
    "project",
    "Access denied: Token is scoped to project: team",
  ],
] as const;

describe("the scope of a token, before the own bucket and the engine", () => {
  beforeEach(async () => {
    await startProxy();
    verifyAs(double, "tok-names", { secrets: ["other-*"] });
  });

  it.each(
    SCOPES.flatMap(([scope, token, reason, message]) =>
      REQUESTS.map(
        ([request, line, operation]) =>
          [scope, request, token, reason, message, line, operation] as const,
      ),
    ),
  )(
    "%s: %s is 403 after one access.denied row under the fixed operation and one charge; no bucket, no engine",
    async (_scope, _request, token, reason, message, line, operation) => {
      const reply = await own(line, { "proxy-authorization": `Bearer ${token}` });

      expect(reply.status).toBe(403);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toStrictEqual({ error: ErrorCode.ACCESS_DENIED, message });
      expect(double.auditScopeRefusal).toHaveBeenCalledTimes(1);
      expect(double.auditScopeRefusal.mock.calls[0]?.[0]).toMatchObject(TOKEN_CALLER_FIELDS);
      expect(double.auditScopeRefusal.mock.calls[0]?.[1]).toBe(operation);
      expect(double.auditScopeRefusal.mock.calls[0]?.[2]).toBe(reason);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(reports).toEqual([[ErrorCode.ACCESS_DENIED, 403, { ...TOKEN_CALLER, operation }]]);
      expect(checkSecret).toHaveBeenCalledTimes(0);
      expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
      expect(double.checkForProxy).toHaveBeenCalledTimes(0);
    },
  );
});

describe("the own bucket, per principal and handle", () => {
  it("its 429 leaves the handle's bucket untouched: a brokered use of the handle passes, another principal's own request too; the key no handle spells", async () => {
    const tight = new RateLimiter(undefined, 1);
    const drawn = vi.spyOn(tight, "checkSecret");
    await startProxy({ rateLimiter: tight });
    verifyAs(double, "tok-b", { sub: "agent-b" });

    const first = await own(READ);
    const spent = await own(CHECK);
    const brokered = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}/user`,
      headers: { ...TOKEN, authorization: "Bearer harpoc:gh-pat" },
    });
    const other = await own(READ, { "proxy-authorization": "Bearer tok-b" });

    expect(first.status).toBe(200);
    expect(spent.status).toBe(429);
    expectOwnAnswer(spent);
    expect(spent.headers["retry-after"]).toMatch(/^\d+$/);
    expect(JSON.parse(spent.body)).toMatchObject({ error: ErrorCode.RATE_LIMIT_EXCEEDED });
    expect(brokered.status).toBe(200);
    expect(upstream.seen).toHaveLength(1);
    expect(other.status).toBe(200);
    expect(drawn.mock.calls).toEqual([
      [OWN_KEY],
      [OWN_KEY],
      [HANDLE, true],
      [`own agent:agent-b ${HANDLE}`],
    ]);
    expect(double.keptResponseHeaders).toHaveBeenCalledTimes(2);
    expect(double.checkForProxy).toHaveBeenCalledTimes(0);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
    expect(reports).toEqual([
      [
        ErrorCode.RATE_LIMIT_EXCEEDED,
        429,
        { ...TOKEN_CALLER, operation: CHECK_OPERATION, limit: "secret" },
      ],
    ]);
  });
});

describe("a declared uid", () => {
  it.each(REQUESTS)(
    "never serves an own request: %s without Proxy-Authorization on the TCP listener is the missing credential's 407, the lookup never asked",
    async (_title, line) => {
      await startProxy();
      onPlatform("linux", () => proxy.trustPeerUid(UID, "agent1", ["gh-pat"]));

      const reply = await own(line, {});

      expect(reply.status).toBe(407);
      expect(reply.headers["proxy-authenticate"]).toBe(
        'Basic realm="harpoc", Bearer realm="harpoc"',
      );
      expect(JSON.parse(reply.body)).toStrictEqual({
        error: ErrorCode.INVALID_TOKEN,
        message: "Missing Proxy-Authorization header",
      });
      expect(lookup).toHaveBeenCalledTimes(0);
      expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
      expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
      expect(double.checkForProxy).toHaveBeenCalledTimes(0);
    },
  );
});

/** A check of `url`, named by the use token. */
const checkOf = (url: string): string => `/.harpoc/check?${SECRET}&url=${encodeURIComponent(url)}`;

describe("the check's url, scanned in its path and its query as a use's line is", () => {
  beforeEach(async () => {
    await startProxy();
  });

  it.each([
    ["a path position and a query position", `${TELEGRAM}?offset=harpoc:gh-pat`],
    ["a query position naming another secret", "https://api.example.com/v1/x?key=harpoc:other"],
  ])("%s is 400 INVALID_INPUT: no row, no charge, no bucket, no engine", async (_title, url) => {
    const reply = await own(checkOf(url));

    expect(reply.status).toBe(400);
    expectOwnAnswer(reply);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.INVALID_INPUT });
    expectNothingElse();
    expect(checkSecret).toHaveBeenCalledTimes(0);
    expect(double.checkForProxy).toHaveBeenCalledTimes(0);
    expect(reports).toEqual([
      [ErrorCode.INVALID_INPUT, 400, { ...TOKEN_CALLER, operation: CHECK_OPERATION }],
    ]);
  });

  it("a query position naming the secret is judged as a query placement: no path prefix", async () => {
    const reply = await own(checkOf("https://api.example.com/v1/x?key=harpoc:gh-pat"));

    expect(reply.status).toBe(200);
    expect(JSON.parse(reply.body)).toStrictEqual({ allowed: true });
    expect(double.checkForProxy.mock.calls[0]?.[2]).toStrictEqual({
      method: "GET",
      origin: "https://api.example.com",
      path: "/v1/x",
    });
  });
});

describe("an engine without the own requests' two members", () => {
  it("answers an own request the generic 500 and still serves a brokered request", async () => {
    const eight = {
      verifyToken: double.verifyToken,
      auditScopeRefusal: double.auditScopeRefusal,
      auditProxyRefusal: double.auditProxyRefusal,
      auditProxyPass: double.auditProxyPass,
      auditServerStart: double.auditServerStart,
      assertProxyConsumer: double.assertProxyConsumer,
      proxyBrokersAuthority: double.proxyBrokersAuthority,
      resolveForProxy: double.resolveForProxy,
    };
    await startProxy({ engine: eight as unknown as ProxyEngine });

    const read = await own(READ);
    const check = await own(CHECK);
    const brokered = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}/user`,
      headers: { ...TOKEN, authorization: "Bearer harpoc:gh-pat" },
    });

    for (const reply of [read, check]) {
      expect(reply.status).toBe(500);
      expect(JSON.parse(reply.body)).toStrictEqual({
        error: ErrorCode.INTERNAL_ERROR,
        message: "Internal proxy error",
      });
    }
    expect(brokered.status).toBe(200);
    expect(upstream.seen).toHaveLength(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
  });
});

// A trusted socket exists on POSIX only (proxy.trusted-socket.test.ts); these
// rows are seen red in the Linux dev container.
describe.skipIf(process.platform === "win32")("on Unix sockets (POSIX)", () => {
  const CONSUMER = "agent1";
  const TRUSTED = proxySocketCaller(CONSUMER, ["gh-*"], "socket");
  const CONSUMER_REPORTED: ProxyReported = {
    principal: CONSUMER,
    tokenless: true,
    trustedBy: "socket",
  };
  let dir: string;
  let path: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-proxy-own-"));
    path = join(dir, "proxy-trusted.sock");
    makeProxy();
  });

  afterEach(async () => {
    await Promise.all(proxies.splice(0).map((created) => created.close()));
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  function onSocket(
    line: string,
    socketPath: string = path,
    headers: OutgoingHttpHeaders = {},
  ): Promise<ProxyReply> {
    return proxyRequest({ socketPath, path: line, headers });
  }

  it("a trusted socket serves the read and the check without a token as its consumer, after one gate call each; nothing verified, nothing upstream", async () => {
    await proxy.listenTrustedSocket(path, CONSUMER, ["gh-*"]);
    double.keptResponseHeaders.mockResolvedValueOnce(RECORD);

    const read = await onSocket(READ);
    const check = await onSocket(CHECK);

    expect(read.status).toBe(200);
    expectOwnAnswer(read);
    expect(JSON.parse(read.body)).toStrictEqual(RECORD);
    expect(check.status).toBe(200);
    expect(JSON.parse(check.body)).toStrictEqual({ allowed: true });
    expect(double.keptResponseHeaders.mock.calls).toEqual([[HANDLE, TRUSTED]]);
    expect(double.checkForProxy.mock.calls).toEqual([
      [
        HANDLE,
        TRUSTED,
        {
          method: "GET",
          origin: "https://api.telegram.org",
          path: "/botharpoc:gh-pat/getMe",
          pathPrefix: "bot",
        },
      ],
    ]);
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED], [TRUSTED]]);
    expect(double.assertProxyConsumer.mock.invocationCallOrder[0] as number).toBeLessThan(
      double.keptResponseHeaders.mock.invocationCallOrder[0] as number,
    );
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
    expectNothingElse();
    expect(served).toEqual([]);
  });

  it("proxy.sock serves them with a token and answers 407 without one", async () => {
    const plain = join(dir, "proxy.sock");
    await proxy.listenSocket(plain);

    const withToken = await onSocket(READ, plain, TOKEN);
    const without = await onSocket(CHECK, plain);

    expect(withToken.status).toBe(200);
    expect(without.status).toBe(407);
    expect(double.keptResponseHeaders).toHaveBeenCalledTimes(1);
    expect(double.checkForProxy).toHaveBeenCalledTimes(0);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
  });

  it.each(REQUESTS)(
    "%s refused by the gate is 403 after one access.denied row under the fixed operation and one charge; no bucket, no engine",
    async (_title, line, operation) => {
      await proxy.listenTrustedSocket(path, CONSUMER, ["gh-*"]);
      const inactive = new VaultError(ErrorCode.AGENT_INACTIVE, "Agent is inactive: agent1");
      double.assertProxyConsumer.mockImplementationOnce(() => {
        throw inactive;
      });

      const reply = await onSocket(line);

      expect(reply.status).toBe(403);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.AGENT_INACTIVE });
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TRUSTED, operation, ErrorCode.AGENT_INACTIVE],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
      expect(checkSecret).toHaveBeenCalledTimes(0);
      expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
      expect(double.checkForProxy).toHaveBeenCalledTimes(0);
      expect(reports).toEqual([
        [ErrorCode.AGENT_INACTIVE, 403, { ...CONSUMER_REPORTED, operation }],
      ]);
    },
  );

  it.each(REQUESTS)(
    "%s of a malformed shape is 400 before the gate: the gate is never asked, the bucket never drawn",
    async (_title, line) => {
      await proxy.listenTrustedSocket(path, CONSUMER, ["gh-*"]);

      const reply = await onSocket(`${line}&x=1`);

      expect(reply.status).toBe(400);
      expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(checkSecret).toHaveBeenCalledTimes(0);
    },
  );

  it.each(REQUESTS)(
    "%s for a handle outside the socket's patterns is 403 after one access.denied row under the fixed operation and one charge; no bucket, no engine",
    async (_title, line, operation) => {
      await proxy.listenTrustedSocket(path, CONSUMER, ["api-*"]);
      const outside = proxySocketCaller(CONSUMER, ["api-*"], "socket");

      const reply = await onSocket(line);

      expect(reply.status).toBe(403);
      expectOwnAnswer(reply);
      expect(JSON.parse(reply.body)).toStrictEqual({
        error: ErrorCode.ACCESS_DENIED,
        message: "Access denied: The trusted socket does not serve this secret",
      });
      expect(double.auditScopeRefusal.mock.calls).toEqual([[outside, operation, "secret"]]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(checkSecret).toHaveBeenCalledTimes(0);
      expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
      expect(double.checkForProxy).toHaveBeenCalledTimes(0);
      expect(reports).toEqual([
        [ErrorCode.ACCESS_DENIED, 403, { ...CONSUMER_REPORTED, operation }],
      ]);
    },
  );
});

// A misrouted own request is a pass-through to the TLS upstream fixture, which
// a pass-through reaches only with the fixture CA in the default store.
describe.skipIf(!CAN_SET_DEFAULT_CA)(
  "misrouted, an own request's line is an upstream request",
  () => {
    let restore: () => void;

    beforeAll(() => {
      restore = trustFixtureCaByDefault();
    });

    afterAll(() => {
      restore();
    });

    beforeEach(async () => {
      await startProxy();
    });

    /** It went upstream as the client wrote it: no own answer, no lease, no credential, one pass row. */
    function expectUpstream(line: string): void {
      expect(upstream.seen).toHaveLength(1);
      expect(upstream.seen[0]?.url).toBe(line);
      expect(upstream.seen[0]?.headers.authorization).toBeUndefined();
      expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
      expect(double.keptResponseHeaders).toHaveBeenCalledTimes(0);
      expect(double.checkForProxy).toHaveBeenCalledTimes(0);
      expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
    }

    it.each(REQUESTS)("%s behind a host prefix goes upstream", async (_title, line) => {
      const reply = await own(`/127.0.0.1:${upstream.port}${line}`);

      expect(reply.status).toBe(200);
      expect(reply.body).toBe("ok");
      expectUpstream(line);
    });

    it.each(REQUESTS)("%s in absolute form goes upstream", async (_title, line) => {
      const reply = await own(`http://127.0.0.1:${upstream.port}${line}`);

      expect(reply.status).toBe(200);
      expect(reply.body).toBe("ok");
      expectUpstream(line);
    });

    it.each(REQUESTS)("%s inside an intercepted tunnel goes upstream", async (_title, line) => {
      const authority = `127.0.0.1:${upstream.port}`;
      const tunnel = await openTunnel({
        port,
        authority,
        fields: [`Proxy-Authorization: Bearer ${TOKENS.use}`],
        ca: CA.rootPem,
      });

      const answer = await exchangeInTunnel(
        tunnel.socket as NonNullable<typeof tunnel.socket>,
        `GET ${line} HTTP/1.1\r\nHost: ${authority}\r\nConnection: close\r\n\r\n`,
      );

      expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
      expectUpstream(line);
    });
  },
);
