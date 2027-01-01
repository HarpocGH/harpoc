import { request } from "node:http";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { validateUrl } from "@harpoc/core";
import {
  ErrorCode,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  RATE_LIMIT_PROXY_REFUSALS,
  RATE_LIMIT_USE_SECRET,
  RateLimiter,
  TokenPrincipalType,
  VaultError,
} from "@harpoc/shared";
import type { EgressProxy, EgressProxyOptions, ProxyReported, ProxyServed } from "./proxy.js";
import { createEgressProxy } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import {
  SECRET_VALUE,
  TOKENS,
  engineDouble,
  recordingLease,
  verifyAs,
} from "./__fixtures__/engine-double.js";
import type { EngineDouble, RecordingLease } from "./__fixtures__/engine-double.js";
import {
  PROXY_CLIENT_TIMEOUT_MS,
  proxyRequest,
  rawProxyExchange,
  rawProxyExchangeThenReset,
} from "./__fixtures__/proxy-client.js";
import type { ProxyReply } from "./__fixtures__/proxy-client.js";
import { connectText, fields } from "./__fixtures__/tunnel-client.js";
import {
  UPSTREAM_TLS,
  deadPort,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";
import { allZero, expectAbsent } from "@harpoc/test-utils";

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, validateUrl: vi.fn(actual.validateUrl) };
});

const MARKER = "[REDACTED]";
const OTHER_TOKEN = "tok-other";
/** What a report names of the double's token caller. */
const AGENT_A: ProxyReported = { principal: "agent-a", tokenless: false };

let upstream: UpstreamFixture;
let double: EngineDouble;
let proxy: EgressProxy;
let port: number;
let errors: VaultError[];
let reports: [ErrorCode, number, ProxyReported | undefined][];
let served: ProxyServed[];

beforeAll(async () => {
  upstream = await startUpstream();
});

afterAll(async () => {
  await upstream.close();
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  double = engineDouble();
  errors = [];
  reports = [];
  served = [];
  proxy = createEgressProxy({
    engine: double.engine,
    onError: (err, status, reported) => {
      errors.push(err);
      reports.push([err.code, status, reported]);
    },
    onServed: (each) => served.push(each),
    ...extra,
  });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

beforeEach(async () => {
  upstream.seen.length = 0;
  upstream.script((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok");
  });
  await startProxy();
});

afterEach(async () => {
  vi.useRealTimers();
  await proxy.close();
});

/** A request to the upstream fixture through the path-prefixed form, authenticated as `tok-use`. */
function send(
  path: string,
  headers: Record<string, string> = {},
  extra: { method?: string; body?: string; token?: string | null } = {},
): Promise<ProxyReply> {
  const token = extra.token === undefined ? TOKENS.use : extra.token;
  return proxyRequest({
    port,
    path: `/127.0.0.1:${upstream.port}${path}`,
    headers: {
      ...(token === null ? {} : { "proxy-authorization": `Bearer ${token}` }),
      ...headers,
    },
    ...(extra.method === undefined ? {} : { method: extra.method }),
    ...(extra.body === undefined ? {} : { body: extra.body }),
  });
}

/** The upstream echoes every request field it was sent, and the `Authorization` value as a response field. */
function echoHeaders(): void {
  upstream.script((req, res) => {
    res.writeHead(200, {
      "content-type": "application/json",
      "x-echo": req.headers.authorization ?? "",
    });
    res.end(JSON.stringify(req.headers));
  });
}

const BASIC = (userPass: string): string => `Basic ${Buffer.from(userPass).toString("base64")}`;
const LEASE_VALUES_PATTERN = /10\.0\.0\.1|127\.0\.0\.1/;

describe("brokered requests — four of the five placements", () => {
  it("a bearer placeholder is swapped upstream and redacted in the reply; one lease, completed {200, sanitized}", async () => {
    echoHeaders();
    const reply = await send("/user", {
      authorization: "Bearer harpoc:gh-pat",
      "accept-encoding": "gzip",
    });

    const seen = upstream.seen[0];
    expect(upstream.seen).toHaveLength(1);
    expect(seen?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
    expect(seen?.headers["proxy-authorization"]).toBeUndefined();
    expect(seen?.headers["accept-encoding"]).toBe("identity");
    expect(seen?.headers.host).toBe(`127.0.0.1:${upstream.port}`);

    expect(reply.status).toBe(200);
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(reply.headers["x-echo"]).toBe(`Bearer ${MARKER}`);
    expect(JSON.parse(reply.body)).toMatchObject({ authorization: `Bearer ${MARKER}` });
    expect(reply.headers["content-length"]).toBeUndefined();
    expect(reply.headers["transfer-encoding"]).toBe("chunked");

    expect(double.resolveForProxy).toHaveBeenCalledTimes(1);
    expect(double.resolveForProxy).toHaveBeenCalledWith(
      "secret://gh-pat",
      {
        principal_type: "agent",
        principal_id: "agent-a",
        token_id: "jti-1",
        token_expires_at: 4_102_444_800_000,
        interface: "proxy",
        remote_address: "127.0.0.1",
      },
      {
        method: "GET",
        origin: upstream.origin,
        path: "/user",
        plainOrigin: `http://127.0.0.1:${upstream.port}`,
      },
    );
    const lease = double.leases[0];
    expect(lease?.complete).toHaveBeenCalledTimes(1);
    expect(lease?.complete).toHaveBeenCalledWith({
      status: 200,
      sanitized: true,
      tls: UPSTREAM_TLS,
    });
    expect(lease !== undefined && allZero(lease.value)).toBe(true);
  });

  it("a basic-auth placeholder keeps the request's user; the base64 form is redacted too", async () => {
    echoHeaders();
    const reply = await send("/user", { authorization: BASIC("alice:harpoc:gh-pat") });

    const sent = BASIC(`alice:${SECRET_VALUE}`);
    expect(upstream.seen[0]?.headers.authorization).toBe(sent);
    expectAbsent(reply.raw, sent.slice("Basic ".length));
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(reply.headers["x-echo"]).toBe(`Basic ${MARKER}`);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 200,
      sanitized: true,
      tls: UPSTREAM_TLS,
    });
  });

  it("a whole-value header placeholder is swapped by name and resolves its project handle", async () => {
    const reply = await send("/data", { "x-api-key": "harpoc://team/api-key" });

    expect(reply.status).toBe(200);
    expect(upstream.seen[0]?.headers["x-api-key"]).toBe(SECRET_VALUE);
    expect(double.resolveForProxy.mock.calls[0]?.[0]).toBe("secret://team/api-key");
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 200,
      sanitized: false,
      tls: UPSTREAM_TLS,
    });
  });

  it("a query placeholder is swapped in place; the judged path carries no query", async () => {
    const reply = await send("/q?token=harpoc:gh-pat&x=1");

    expect(reply.status).toBe(200);
    expect(upstream.seen[0]?.url).toBe(`/q?token=${SECRET_VALUE}&x=1`);
    expect(double.resolveForProxy.mock.calls[0]?.[2]).toEqual({
      method: "GET",
      origin: upstream.origin,
      path: "/q",
      plainOrigin: `http://127.0.0.1:${upstream.port}`,
    });
  });

  it("an absolute http:// target hands the engine both readings; a lease that names no plain reading is sent as https", async () => {
    const reply = await proxyRequest({
      port,
      path: `http://127.0.0.1:${upstream.port}/abs`,
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });

    expect(reply.status).toBe(200);
    expect(double.resolveForProxy.mock.calls[0]?.[2]).toEqual({
      method: "GET",
      origin: `https://127.0.0.1:${upstream.port}`,
      path: "/abs",
      plainOrigin: `http://127.0.0.1:${upstream.port}`,
    });
    expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
  });

  it("a brokered request body streams upstream unchanged", async () => {
    const reply = await send(
      "/post",
      { authorization: "Bearer harpoc:gh-pat", "content-type": "text/plain" },
      { method: "POST", body: "payload-123" },
    );

    expect(reply.status).toBe(200);
    expect(upstream.seen[0]).toMatchObject({ method: "POST", body: "payload-123" });
    expect(upstream.seen[0]?.headers["content-length"]).toBe("11");
  });
});

// No lease, no CA pin: these rows trust the fixture CA through the default store.
describe("pass-through — no placeholder", () => {
  let restore: () => void;

  beforeAll(() => {
    restore = trustFixtureCaByDefault();
  });

  afterAll(() => {
    restore();
  });

  it("is forwarded with the client's own fields after one proxy.pass row naming the method and the origin, written before the upstream records the request: no lease, Content-Length kept", async () => {
    const seenAtRow: number[] = [];
    double.auditProxyPass.mockImplementation(() => {
      seenAtRow.push(upstream.seen.length);
    });
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "content-length": "2" });
      res.end("ok");
    });
    const reply = await send("/plain?q=1", { "accept-encoding": "gzip", "x-custom": "1" });

    expect(reply.status).toBe(200);
    expect(reply.body).toBe("ok");
    expect(reply.headers["content-length"]).toBe("2");
    expect(upstream.seen[0]?.headers["accept-encoding"]).toBe("gzip");
    expect(upstream.seen[0]?.headers["x-custom"]).toBe("1");
    expect(upstream.seen[0]?.headers["proxy-authorization"]).toBeUndefined();
    expect(double.auditProxyPass.mock.calls).toEqual([
      [
        {
          principal_type: "agent",
          principal_id: "agent-a",
          token_id: "jti-1",
          token_expires_at: 4_102_444_800_000,
          interface: "proxy",
          remote_address: "127.0.0.1",
        },
        `GET ${upstream.origin}`,
        undefined,
      ],
    ]);
    expect(seenAtRow).toEqual([0]);
    expect(upstream.seen).toHaveLength(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
  });

  it("a proxy.pass row that cannot be written answers 503 VAULT_LOCKED in its place, reported, and the upstream sees nothing", async () => {
    double.auditProxyPass.mockImplementation(() => {
      throw VaultError.vaultLocked();
    });

    const reply = await send("/plain");

    expect(reply.status).toBe(503);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.VAULT_LOCKED,
      message: "Vault is locked",
    });
    expect(reports).toEqual([
      [ErrorCode.VAULT_LOCKED, 503, { operation: `GET ${upstream.origin}`, ...AGENT_A }],
    ]);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
    expect(upstream.seen).toHaveLength(0);
  });

  it("the 121st pass-through of a principal in a burst is 429 with retry-after, reported, with no row and no charge; a second principal's pass-through and the first's brokered request are served", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const budget = new RefusalBudget();
    const charge = vi.spyOn(budget, "charge");
    await proxy.close();
    await startProxy({ refusalBudget: budget });
    verifyAs(double, OTHER_TOKEN, { sub: "agent-b" });
    const passesOf = (principal: string): number =>
      double.auditProxyPass.mock.calls.filter(([caller]) => caller?.principal_id === principal)
        .length;

    const statuses: number[] = [];
    for (let n = 0; n < RATE_LIMIT_USE_SECRET; n++) statuses.push((await send("/plain")).status);
    const limited = await send("/plain");
    const other = await send("/plain", {}, { token: OTHER_TOKEN });
    const brokered = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(statuses).toEqual(Array.from({ length: RATE_LIMIT_USE_SECRET }, () => 200));
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("1");
    expect(JSON.parse(limited.body)).toEqual({
      error: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Rate limit exceeded for traffic without a secret",
    });
    expect(other.status).toBe(200);
    expect(brokered.status).toBe(200);
    expect(reports).toEqual([
      [
        ErrorCode.RATE_LIMIT_EXCEEDED,
        429,
        { operation: `GET ${upstream.origin}`, ...AGENT_A, limit: "pass" },
      ],
    ]);
    expect(passesOf("agent-a")).toBe(RATE_LIMIT_USE_SECRET);
    expect(passesOf("agent-b")).toBe(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(1);
    expect(upstream.seen).toHaveLength(RATE_LIMIT_USE_SECRET + 2);
  });

  it.each([
    ["an http:// absolute URI, upgraded to TLS upstream", "http"],
    ["an https:// absolute URI", "https"],
  ])("the absolute-URI form: %s", async (_title, scheme) => {
    const reply = await proxyRequest({
      port,
      path: `${scheme}://127.0.0.1:${upstream.port}/abs?x=1`,
      headers: { "proxy-authorization": `Bearer ${TOKENS.use}` },
    });

    expect(reply.status).toBe(200);
    expect(upstream.seen[0]?.url).toBe("/abs?x=1");
  });

  it("hop-by-hop fields and every Connection option stay on the client's hop", async () => {
    const reply = await send("/hop", {
      connection: "keep-alive, x-hop",
      "x-hop": "1",
      "keep-alive": "timeout=5",
      te: "trailers",
      "proxy-connection": "Keep-Alive",
      "x-kept": "1",
    });

    expect(reply.status).toBe(200);
    const seen = upstream.seen[0]?.headers ?? {};
    for (const name of ["x-hop", "keep-alive", "te", "proxy-connection"]) {
      expect(seen[name]).toBeUndefined();
    }
    expect(seen["x-kept"]).toBe("1");
  });

  it.each([
    ["no host segment", "/"],
    ["userinfo in the host segment", "/a@b.example/x"],
    ["a scheme other than http(s)", "ftp://127.0.0.1/x"],
    ["credentials in an absolute URI", "http://u:p@127.0.0.1/x"],
  ])("a malformed target (%s) is 400 INVALID_INPUT with nothing upstream", async (_title, path) => {
    const reply = await proxyRequest({
      port,
      path,
      headers: { "proxy-authorization": `Bearer ${TOKENS.use}` },
    });

    expect(reply.status).toBe(400);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.INVALID_INPUT,
      message:
        "Not a proxy request target: send http://<proxy>/<host>[:<port>]/<path> or an absolute http:// or https:// URI",
    });
    expect(upstream.seen).toHaveLength(0);
  });
});

describe("caller authentication — Proxy-Authorization on every request", () => {
  it("a missing header is 407 with the Basic and the Bearer challenge; nothing is verified or sent upstream", async () => {
    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" }, { token: null });

    expect(reply.status).toBe(407);
    expect(reply.headers["proxy-authenticate"]).toBe('Basic realm="harpoc", Bearer realm="harpoc"');
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.INVALID_TOKEN,
      message: "Missing Proxy-Authorization header",
    });
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it("a plain request's 407 carries two Proxy-Authenticate fields, Basic first", async () => {
    const answer = await rawProxyExchange(
      port,
      `GET /127.0.0.1:${upstream.port}/user HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
    );

    const lines = answer.slice(0, answer.indexOf("\r\n\r\n")).split("\r\n");
    expect(lines[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
    expect(lines.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual([
      'proxy-authenticate: Basic realm="harpoc"',
      'proxy-authenticate: Bearer realm="harpoc"',
    ]);
  });

  it.each([
    [
      "a Basic credential whose token does not verify",
      401,
      "Basic dXNlcjpwdw==",
      "pw",
      "dXNlcjpwdw==",
      ErrorCode.INVALID_TOKEN,
    ],
    [
      "an invalid token",
      401,
      "Bearer tok-bogus",
      "tok-bogus",
      "tok-bogus",
      ErrorCode.INVALID_TOKEN,
    ],
    [
      "a revoked token",
      401,
      `Bearer ${TOKENS.revoked}`,
      TOKENS.revoked,
      TOKENS.revoked,
      ErrorCode.TOKEN_REVOKED,
    ],
    [
      "a sealed vault",
      503,
      `Bearer ${TOKENS.sealed}`,
      TOKENS.sealed,
      TOKENS.sealed,
      ErrorCode.VAULT_LOCKED,
    ],
  ])(
    "%s is refused %i with its code; no lease, nothing upstream",
    async (_t, status, header, verified, needle, code) => {
      const reply = await proxyRequest({
        port,
        path: `/127.0.0.1:${upstream.port}/user`,
        headers: { "proxy-authorization": header, authorization: "Bearer harpoc:gh-pat" },
      });

      expect(reply.status).toBe(status);
      expectAbsent(reply.raw, needle);
      expect(JSON.parse(reply.body)).toMatchObject({ error: code });
      expect(double.verifyToken).toHaveBeenCalledWith(verified);
      expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
      expect(upstream.seen).toHaveLength(0);
    },
  );

  it("an expired token is 407 TOKEN_EXPIRED with the Basic and the Bearer challenge and no WWW-Authenticate; no row, no lease, nothing upstream", async () => {
    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}/user`,
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.expired}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });

    expectAbsent(reply.raw, TOKENS.expired);
    expect(reply.status).toBe(407);
    expect(reply.headers["proxy-authenticate"]).toBe('Basic realm="harpoc", Bearer realm="harpoc"');
    expect(reply.headers["www-authenticate"]).toBeUndefined();
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.TOKEN_EXPIRED,
      message: "Token expired",
    });
    expect(double.verifyToken).toHaveBeenCalledWith(TOKENS.expired);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it.each(["/127.0.0.1:<p>/user", "http://127.0.0.1:<p>/user"])(
    "Basic base64(<user>:<token>) authenticates a plain request (%s); the user is ignored",
    async (form) => {
      const reply = await proxyRequest({
        port,
        path: form.replace("<p>", String(upstream.port)),
        headers: {
          "proxy-authorization": BASIC(`anyone:${TOKENS.use}`),
          authorization: "Bearer harpoc:gh-pat",
        },
      });

      expect(reply.status).toBe(200);
      expect(double.verifyToken).toHaveBeenNthCalledWith(1, TOKENS.use);
      expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
      expect(upstream.seen[0]?.headers["proxy-authorization"]).toBeUndefined();
    },
  );

  it("a well-formed Basic header with a revoked token is the verification's 401", async () => {
    const credential = Buffer.from(`harpoc:${TOKENS.revoked}`).toString("base64");
    const reply = await send(
      "/user",
      {
        "proxy-authorization": `Basic ${credential}`,
        authorization: "Bearer harpoc:gh-pat",
      },
      { token: null },
    );

    expect(reply.status).toBe(401);
    expectAbsent(reply.raw, TOKENS.revoked);
    expectAbsent(reply.raw, credential);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.TOKEN_REVOKED });
    expect(double.verifyToken).toHaveBeenCalledWith(TOKENS.revoked);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it.each([
    ["undecodable Basic", "Basic !!!!"],
    ["Basic without a colon", BASIC(TOKENS.use)],
    ["Basic with an empty token", BASIC("harpoc:")],
    ["another scheme", `Negotiate ${TOKENS.use}`],
  ])(
    "a malformed credential (%s) on a plain request is 401 Malformed; nothing is verified",
    async (_t, value) => {
      const reply = await send(
        "/user",
        { "proxy-authorization": value, authorization: "Bearer harpoc:gh-pat" },
        { token: null },
      );

      expect(reply.status).toBe(401);
      expect(JSON.parse(reply.body)).toEqual({
        error: ErrorCode.INVALID_TOKEN,
        message: "Malformed Proxy-Authorization header",
      });
      expect(double.verifyToken).toHaveBeenCalledTimes(0);
      expect(upstream.seen).toHaveLength(0);
    },
  );

  it("the 401 keeps its one WWW-Authenticate field", async () => {
    const answer = await rawProxyExchange(
      port,
      `GET /127.0.0.1:${upstream.port}/user HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nProxy-Authorization: Basic !!!!\r\nConnection: close\r\n\r\n`,
    );

    const lines = answer.slice(0, answer.indexOf("\r\n\r\n")).split("\r\n");
    expect(lines[0]).toBe("HTTP/1.1 401 Unauthorized");
    expect(lines.filter((line) => line.startsWith("www-authenticate: "))).toEqual([
      'www-authenticate: Bearer realm="harpoc"',
    ]);
    expect(lines.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual([]);
  });
});

describe("refusals before the lease", () => {
  it("two placeholders are 403 PROXY_PLACEHOLDER_DENIED after one access.denied row naming the origin, before any resolution", async () => {
    const reply = await send("/q?token=harpoc:other", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      message: `Placeholder refused for ${upstream.origin}: one placeholder per request`,
    });
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
      `GET ${upstream.origin}`,
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    );
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
        403,
        { operation: `GET ${upstream.origin}`, ...AGENT_A },
      ],
    ]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it("a malformed target leaves no row, and its report names the caller alone", async () => {
    const reply = await proxyRequest({
      port,
      path: "/a@b.example/x",
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
        "x-api-key": "harpoc:other",
      },
    });

    expect(reply.status).toBe(400);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
    expect(reports).toEqual([[ErrorCode.INVALID_INPUT, 400, { ...AGENT_A }]]);
  });

  it.each([
    ["a token without use scope", TOKENS.read, "permission"],
    ["a project-claimed token on a project-less placeholder", TOKENS.project, "project"],
  ])(
    "%s is 403 ACCESS_DENIED after its access.denied row, before any resolution",
    async (_t, token, reason) => {
      const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" }, { token });

      expect(reply.status).toBe(403);
      expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.ACCESS_DENIED });
      expect(double.auditScopeRefusal).toHaveBeenCalledTimes(1);
      expect(double.auditScopeRefusal).toHaveBeenCalledWith(
        expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
        `GET ${upstream.origin}/user`,
        reason,
      );
      expect(reports).toEqual([
        [
          ErrorCode.ACCESS_DENIED,
          403,
          { operation: `GET ${upstream.origin}`, ...AGENT_A, handle: "secret://gh-pat" },
        ],
      ]);
      expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
      expect(upstream.seen).toHaveLength(0);
    },
  );

  it.each([
    [ErrorCode.PROXY_PLACEHOLDER_DENIED, "Secret not enabled for the egress proxy", 403],
    [ErrorCode.URL_NOT_ALLOWED, "URL not in secret allowlist: https://127.0.0.1", 403],
    [ErrorCode.ACCESS_DENIED, "Access denied", 403],
    [ErrorCode.SECRET_NOT_FOUND, "Secret not found: secret://gh-pat", 404],
    [ErrorCode.VAULT_LOCKED, "Vault is locked", 503],
  ])(
    "the engine's %s is answered with its status, code and message verbatim; nothing upstream",
    async (code, message, status) => {
      double.resolveForProxy.mockRejectedValueOnce(new VaultError(code, message));
      const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

      expect(reply.status).toBe(status);
      expect(JSON.parse(reply.body)).toEqual({ error: code, message });
      expect(reports).toEqual([
        [
          code,
          status,
          { operation: `GET ${upstream.origin}`, ...AGENT_A, handle: "secret://gh-pat" },
        ],
      ]);
      expect(upstream.seen).toHaveLength(0);
    },
  );

  it("the per-handle rate limit answers 429 before the engine is asked, reported with its handle and the limit secret", async () => {
    await proxy.close();
    await startProxy({ rateLimiter: new RateLimiter(1000, 60, 2) });
    const brokered = (handle: string) =>
      send("/user", { authorization: `Bearer harpoc:${handle}` });

    expect((await brokered("gh-pat")).status).toBe(200);
    expect((await brokered("gh-pat")).status).toBe(200);
    const limited = await brokered("gh-pat");
    expect(limited.status).toBe(429);
    expect(JSON.parse(limited.body)).toEqual({
      error: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Per-secret rate limit exceeded",
    });
    expect(reports).toEqual([
      [
        ErrorCode.RATE_LIMIT_EXCEEDED,
        429,
        {
          operation: `GET ${upstream.origin}`,
          ...AGENT_A,
          handle: "secret://gh-pat",
          limit: "secret",
        },
      ],
    ]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(2);
    expect((await brokered("other")).status).toBe(200);
  });

  it("the per-handle 429 carries retry-after: 1, the bucket's next token in whole seconds rounded up", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const limiter = new RateLimiter();
    await proxy.close();
    await startProxy({ rateLimiter: limiter });
    for (let n = 0; n < RATE_LIMIT_USE_SECRET; n++) limiter.checkSecret("secret://gh-pat", true);

    const limited = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("1");
    expect(JSON.parse(limited.body)).toEqual({
      error: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Per-secret rate limit exceeded",
    });
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
  });

  it("a limiter whose checkSecret throws VAULT_LOCKED for the pass key answers 503 with its own code, its report without limit; nothing upstream", async () => {
    const checkSecret = vi.fn<RateLimiter["checkSecret"]>((key) => {
      if (key.startsWith("pass ")) throw VaultError.vaultLocked();
    });
    await proxy.close();
    await startProxy({ rateLimiter: { checkSecret } });

    const reply = await send("/plain");

    expect(reply.status).toBe(503);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.VAULT_LOCKED,
      message: "Vault is locked",
    });
    expect(checkSecret.mock.calls).toEqual([["pass agent:agent-a", true]]);
    expect(reports).toEqual([
      [ErrorCode.VAULT_LOCKED, 503, { operation: `GET ${upstream.origin}`, ...AGENT_A }],
    ]);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it("a limiter whose checkSecret throws VAULT_LOCKED for a handle's key answers 503 with its own code, its report without limit; the engine not asked", async () => {
    const checkSecret = vi.fn<RateLimiter["checkSecret"]>((key) => {
      if (key === "secret://gh-pat") throw VaultError.vaultLocked();
    });
    await proxy.close();
    await startProxy({ rateLimiter: { checkSecret } });

    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(503);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.VAULT_LOCKED,
      message: "Vault is locked",
    });
    expect(checkSecret.mock.calls).toEqual([["secret://gh-pat", true]]);
    expect(reports).toEqual([
      [
        ErrorCode.VAULT_LOCKED,
        503,
        { operation: `GET ${upstream.origin}`, ...AGENT_A, handle: "secret://gh-pat" },
      ],
    ]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });
});

describe("the upstream leg", () => {
  it("an unreachable upstream is 502 PROXY_UPSTREAM_FAILED naming the origin; the lease completes with the error", async () => {
    const dead = await deadPort();
    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${dead}/x`,
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });

    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      message: expect.stringContaining(`https://127.0.0.1:${dead}`),
    });
    const { message } = JSON.parse(reply.body) as { message: string };
    expect(message).toBe(
      `Egress proxy upstream request failed (refused): https://127.0.0.1:${dead}`,
    );
    expect(message).not.toMatch(/ECONNREFUSED|UND_ERR_|self-signed|DEPTH_ZERO/);
    expect(reply.raw).not.toMatch(/ECONNREFUSED/);
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
    });
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_UPSTREAM_FAILED,
        502,
        { operation: `GET https://127.0.0.1:${dead}`, ...AGENT_A, handle: "secret://gh-pat" },
      ],
    ]);
  });

  it("a pass-through whose upstream refuses the connection is 502 after its proxy.pass row, reported with its operation and caller", async () => {
    const dead = await deadPort();
    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${dead}/x`,
      headers: { "proxy-authorization": `Bearer ${TOKENS.use}` },
    });

    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      message: `Egress proxy upstream request failed (refused): https://127.0.0.1:${dead}`,
    });
    expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_UPSTREAM_FAILED,
        502,
        { operation: `GET https://127.0.0.1:${dead}`, ...AGENT_A },
      ],
    ]);
  });

  it("a lease without the CA pin fails the handshake against the self-signed upstream: 502", async () => {
    double.resolveForProxy.mockResolvedValueOnce(recordingLease(SECRET_VALUE, null));
    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      message: expect.stringContaining(upstream.origin),
    });
    const { message } = JSON.parse(reply.body) as { message: string };
    expect(message).toBe(`Egress proxy upstream request failed (tls): ${upstream.origin}`);
    expect(message).not.toMatch(/ECONNREFUSED|UND_ERR_|self-signed|DEPTH_ZERO/);
    expect(reply.raw).not.toMatch(/self-signed|DEPTH_ZERO/);
    expect(upstream.seen).toHaveLength(0);
  });

  it("the SSRF floor refuses a private literal on a pass-through: 403 after one access.denied row naming the origin and no proxy.pass row, no resolution", async () => {
    const reply = await proxyRequest({
      port,
      path: "/10.0.0.1/x?q=1",
      headers: { "proxy-authorization": `Bearer ${TOKENS.use}` },
    });

    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.SSRF_BLOCKED });
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
      "GET https://10.0.0.1",
      ErrorCode.SSRF_BLOCKED,
    );
    expect(reports).toEqual([
      [ErrorCode.SSRF_BLOCKED, 403, { operation: "GET https://10.0.0.1", ...AGENT_A }],
    ]);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
  });

  it("a pass-through whose name does not resolve leaves one failed proxy.pass row with DNS_RESOLUTION_FAILED and is answered its 502", async () => {
    vi.mocked(validateUrl).mockRejectedValueOnce(
      new VaultError(
        ErrorCode.DNS_RESOLUTION_FAILED,
        "DNS resolution failed for unresolvable.invalid: ENOTFOUND",
      ),
    );
    const reply = await proxyRequest({
      port,
      path: "/unresolvable.invalid/x",
      headers: { "proxy-authorization": `Bearer ${TOKENS.use}` },
    });

    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.DNS_RESOLUTION_FAILED });
    expect(double.auditProxyPass.mock.calls).toEqual([
      [
        expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
        "GET https://unresolvable.invalid",
        ErrorCode.DNS_RESOLUTION_FAILED,
      ],
    ]);
    expect(reports).toEqual([
      [
        ErrorCode.DNS_RESOLUTION_FAILED,
        502,
        { operation: "GET https://unresolvable.invalid", ...AGENT_A },
      ],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it("a brokered request the address check refuses leaves the lease's row and no access.denied row", async () => {
    const reply = await proxyRequest({
      port,
      path: "/10.0.0.1/x",
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });

    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.SSRF_BLOCKED });
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({ error: ErrorCode.SSRF_BLOCKED });
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
  });

  it("the SSRF floor refuses a private literal on a brokered request: 403, the lease completes SSRF_BLOCKED, reported with its handle", async () => {
    const reply = await proxyRequest({
      port,
      path: "/10.0.0.1/x",
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });

    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.SSRF_BLOCKED });
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({ error: ErrorCode.SSRF_BLOCKED });
    expect(reports).toEqual([
      [
        ErrorCode.SSRF_BLOCKED,
        403,
        { operation: "GET https://10.0.0.1", ...AGENT_A, handle: "secret://gh-pat" },
      ],
    ]);
  });

  it("an upstream that sends no head within the budget is 502", async () => {
    await proxy.close();
    await startProxy({ timeoutMs: 300 });
    upstream.script(() => {
      // never answers
    });
    const reply = await send("/hang", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body)).toMatchObject({ error: ErrorCode.PROXY_UPSTREAM_FAILED });
    const { message } = JSON.parse(reply.body) as { message: string };
    expect(message).toBe(`Egress proxy upstream request failed (timeout): ${upstream.origin}`);
    expect(message).not.toMatch(/ECONNREFUSED|UND_ERR_|self-signed|DEPTH_ZERO/);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      tls: UPSTREAM_TLS,
    });
  });

  it("a cross-origin 3xx on a base-URL request is relayed, not followed: Location rewritten to /<host>/<path>, the value redacted", async () => {
    upstream.script((_req, res) => {
      res.writeHead(302, { location: `https://objects.example:8443/cb?code=${SECRET_VALUE}` });
      res.end();
    });
    const reply = await send("/login", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(302);
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(reply.headers.location).toBe(`/objects.example:8443/cb?code=${MARKER}`);
    expect(upstream.seen).toHaveLength(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 302,
      sanitized: true,
      tls: UPSTREAM_TLS,
    });
  });

  it("a cross-origin 3xx on an absolute-form request keeps its Location as sent, the value redacted", async () => {
    upstream.script((_req, res) => {
      res.writeHead(302, { location: `https://objects.example/cb?code=${SECRET_VALUE}` });
      res.end();
    });
    const reply = await proxyRequest({
      port,
      path: `http://127.0.0.1:${upstream.port}/login`,
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });

    expect(reply.status).toBe(302);
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(reply.headers.location).toBe(`https://objects.example/cb?code=${MARKER}`);
    expect(upstream.seen).toHaveLength(1);
  });

  it("a fragment-only Location on a query placement maps to the client's own target: the placeholder, never the value", async () => {
    upstream.script((_req, res) => {
      res.writeHead(302, { location: "#frag" });
      res.end();
    });
    const reply = await send("/q?token=harpoc:gh-pat&x=1");

    expect(reply.status).toBe(302);
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(reply.headers.location).toBe(`/127.0.0.1:${upstream.port}/q?token=harpoc:gh-pat&x=1`);
    expect(upstream.seen[0]?.url).toBe(`/q?token=${SECRET_VALUE}&x=1`);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 302,
      sanitized: false,
      tls: UPSTREAM_TLS,
    });
  });

  it("an upstream error body is relayed with the value redacted", async () => {
    upstream.script((_req, res) => {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: `bad credentials ${SECRET_VALUE}` }));
    });
    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(401);
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(JSON.parse(reply.body)).toEqual({ message: `bad credentials ${MARKER}` });
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 401,
      sanitized: true,
      tls: UPSTREAM_TLS,
    });
  });

  it("the response head reaches the client before the redactor releases a byte", async () => {
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      // Shorter than the held-back window: no body byte is released yet.
      res.write("x");
    });
    const status = await new Promise<number>((resolve, reject) => {
      const req = request(
        {
          host: "127.0.0.1",
          port,
          path: `/127.0.0.1:${upstream.port}/slow`,
          headers: {
            "proxy-authorization": `Bearer ${TOKENS.use}`,
            authorization: "Bearer harpoc:gh-pat",
          },
          agent: false,
        },
        (res) => {
          resolve(res.statusCode ?? 0);
          req.destroy();
        },
      );
      req.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => req.destroy(new Error("no head in time")));
      req.on("error", (err) => {
        if ((err as NodeJS.ErrnoException).code !== "ECONNRESET") reject(err);
      });
      req.end();
    });

    expect(status).toBe(200);
    await vi.waitFor(() => expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1));
  });

  it("a client gone mid-body completes the lease once, with the status that was sent", async () => {
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      // Longer than the redactor's held-back window (the needle's length − 1).
      res.write("x".repeat(64));
    });
    await new Promise<void>((resolve, reject) => {
      const req = request(
        {
          host: "127.0.0.1",
          port,
          path: `/127.0.0.1:${upstream.port}/stream`,
          headers: {
            "proxy-authorization": `Bearer ${TOKENS.use}`,
            authorization: "Bearer harpoc:gh-pat",
          },
          agent: false,
        },
        (res) => {
          res.once("data", () => {
            req.destroy();
            resolve();
          });
        },
      );
      req.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => req.destroy(new Error("timed out")));
      req.on("error", (err) => {
        if ((err as NodeJS.ErrnoException).code !== "ECONNRESET") reject(err);
      });
      req.end();
    });

    await vi.waitFor(() => expect(double.leases[0]?.complete).toHaveBeenCalled());
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 200,
      sanitized: false,
      tls: UPSTREAM_TLS,
    });
  });

  it("close() ends an in-flight brokered request; its lease completes before close() resolves", async () => {
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("x".repeat(64));
    });
    await new Promise<void>((resolve, reject) => {
      const req = request(
        {
          host: "127.0.0.1",
          port,
          path: `/127.0.0.1:${upstream.port}/stream`,
          headers: {
            "proxy-authorization": `Bearer ${TOKENS.use}`,
            authorization: "Bearer harpoc:gh-pat",
          },
          agent: false,
        },
        (res) => {
          res.on("error", () => undefined);
          res.once("data", () => resolve());
        },
      );
      req.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => req.destroy(new Error("timed out")));
      req.on("error", (err) => reject(err));
      req.end();
    });

    await proxy.close();

    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({
      status: 200,
      sanitized: false,
      tls: UPSTREAM_TLS,
    });
  });

  it("a request still resolving when close() starts never reaches upstream; its lease completes with the failure", async () => {
    let release: ((lease: RecordingLease) => void) | undefined;
    double.resolveForProxy.mockImplementationOnce(
      () =>
        new Promise<RecordingLease>((resolve) => {
          release = resolve;
        }),
    );
    const pending = send("/late", { authorization: "Bearer harpoc:gh-pat" }).catch(
      (err: unknown) => err,
    );
    await vi.waitFor(() => expect(double.resolveForProxy).toHaveBeenCalled());

    const closing = proxy.close();
    const lease = recordingLease();
    (release as (lease: RecordingLease) => void)(lease);
    await closing;
    await pending;

    expect(upstream.seen).toHaveLength(0);
    expect(lease.complete).toHaveBeenCalledTimes(1);
    expect(lease.complete).toHaveBeenCalledWith({ error: ErrorCode.PROXY_UPSTREAM_FAILED });
  });

  it.each([
    ["admits the target", undefined],
    ["refuses it SSRF_BLOCKED", ErrorCode.SSRF_BLOCKED],
    ["finds no address for it", ErrorCode.DNS_RESOLUTION_FAILED],
  ])(
    "close() while a pass-through's validation is held: a validation that then %s records nothing — no proxy.pass row, no access.denied row — and nothing goes upstream",
    async (_title, code) => {
      let validating = (): void => undefined;
      const held = new Promise<void>((resolve) => {
        validating = resolve;
      });
      let release = (): void => undefined;
      const released = new Promise<void>((resolve) => {
        release = resolve;
      });
      vi.mocked(validateUrl).mockImplementationOnce(async (url) => {
        validating();
        await released;
        if (code !== undefined) throw new VaultError(code, "Refused by the held validation");
        return { url: new URL(url) };
      });
      const pending = send("/plain").catch((err: unknown) => err);
      await held;

      const closing = proxy.close();
      release();
      await closing;
      await pending;

      expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(upstream.seen).toHaveLength(0);
    },
  );

  it("CONNECT without a proxy CA is answered 501 naming proxy ca init, before authentication", async () => {
    const answer = await rawProxyExchange(
      port,
      `CONNECT 127.0.0.1:${upstream.port} HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nProxy-Authorization: Bearer ${TOKENS.use}\r\n\r\n`,
    );

    expect(answer.startsWith("HTTP/1.1 501 Not Implemented\r\n")).toBe(true);
    expect(answer).toContain("\r\nconnection: close\r\n");
    expect(JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4))).toEqual({
      error: ErrorCode.INVALID_INPUT,
      message:
        "CONNECT is not enabled: no proxy CA is enrolled (harpoc proxy ca init, then restart server start --proxy); the plain-HTTP rewrite mode answers http://<proxy>/<host>/<path> and absolute http:// URIs",
    });
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
    expect(reports).toEqual([[ErrorCode.INVALID_INPUT, 501, undefined]]);
    expect(upstream.seen).toHaveLength(0);
  });

  describe("with a blind-tunnel spec and no CA, CONNECT is served in its order, never 501", () => {
    const PASS_CONNECT = [{ agent: "agent-a", entries: [{ host: "upstream.example", port: 443 }] }];
    const headOf = (answer: string): string[] =>
      answer.slice(0, answer.indexOf("\r\n\r\n")).split("\r\n");
    const bodyOf = (answer: string): unknown =>
      JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4));

    it.each<[string, string, string[], string, ErrorCode, ProxyReported | undefined]>([
      [
        "no Proxy-Authorization: the admission's 407",
        "upstream.example:443",
        [],
        "HTTP/1.1 407 Proxy Authentication Required",
        ErrorCode.INVALID_TOKEN,
        undefined,
      ],
      [
        "a malformed target: 400",
        "upstream.example",
        fields(TOKENS.use),
        "HTTP/1.1 400 Bad Request",
        ErrorCode.INVALID_INPUT,
        { ...AGENT_A },
      ],
      [
        "a target outside the spec: 403 PROXY_CONNECT_DENIED",
        "other.example:443",
        fields(TOKENS.use),
        "HTTP/1.1 403 Forbidden",
        ErrorCode.PROXY_CONNECT_DENIED,
        { operation: "CONNECT other.example:443", ...AGENT_A, reason: "spec" },
      ],
    ])("%s", async (_title, authority, auth, status, code, reported) => {
      await proxy.close();
      await startProxy({ passConnect: PASS_CONNECT });

      const answer = await rawProxyExchange(port, connectText(authority, auth));

      expect(headOf(answer)[0]).toBe(status);
      expect(bodyOf(answer)).toMatchObject({ error: code });
      expect(reports).toEqual([[code, Number(status.split(" ")[1]), reported]]);
      expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    });

    it("the 403 of a target outside the spec leaves today's access.denied row and charge", async () => {
      const budget = new RefusalBudget();
      const charge = vi.spyOn(budget, "charge");
      await proxy.close();
      await startProxy({ passConnect: PASS_CONNECT, refusalBudget: budget });

      await rawProxyExchange(port, connectText("other.example:443", fields(TOKENS.use)));

      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [
          expect.objectContaining({ principal_id: "agent-a" }),
          "CONNECT other.example:443",
          ErrorCode.PROXY_CONNECT_DENIED,
        ],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
    });

    it("a spent refusal budget is the budget's 429 before the target is read", async () => {
      const budget = new RefusalBudget();
      for (let n = 0; n < RATE_LIMIT_PROXY_REFUSALS; n++) budget.charge("agent:agent-a");
      await proxy.close();
      await startProxy({ passConnect: PASS_CONNECT, refusalBudget: budget });

      const answer = await rawProxyExchange(
        port,
        connectText("upstream.example", fields(TOKENS.use)),
      );

      expect(headOf(answer)[0]).toBe("HTTP/1.1 429 Too Many Requests");
      expect(bodyOf(answer)).toMatchObject({ error: ErrorCode.RATE_LIMIT_EXCEEDED });
    });
  });

  it("a client that resets the connection on the 501 leaves the proxy serving: the next request is answered", async () => {
    const answer = await rawProxyExchangeThenReset(
      port,
      `CONNECT 127.0.0.1:${upstream.port} HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\n\r\n`,
    );

    expect(answer.startsWith("HTTP/1.1 501 Not Implemented\r\n")).toBe(true);
    const next = await send("/after-reset", {}, { token: null });
    expect(next.status).toBe(407);
    expect(upstream.seen).toHaveLength(0);
  });

  it("the value reaches no client byte and no onError text on a refusal after the lease", async () => {
    const dead = await deadPort();
    const cases: [string, string][] = [
      ["10.0.0.1", "/10.0.0.1/x"],
      ["127.0.0.1", `/127.0.0.1:${dead}/x`],
    ];
    for (const [value, path] of cases) {
      double.resolveForProxy.mockResolvedValueOnce(recordingLease(value));
      const reply = await proxyRequest({
        port,
        path,
        headers: {
          "proxy-authorization": `Bearer ${TOKENS.use}`,
          authorization: "Bearer harpoc:gh-pat",
        },
      });
      expectAbsent(reply.raw, value);
      expect(reply.raw).toContain(MARKER);
    }
    expect(LEASE_VALUES_PATTERN.test(errors.map((err) => err.message).join("\n"))).toBe(false);
  });

  it("a refusal after the lease records its own code on the row and in onError; the client gets the generic 500", async () => {
    const lease = recordingLease(`${SECRET_VALUE}\r\nx-injected: 1`);
    double.resolveForProxy.mockResolvedValueOnce(lease);
    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(500);
    expectAbsent(reply.raw, SECRET_VALUE, "the reply");
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.INTERNAL_ERROR,
      message: "Internal proxy error",
    });
    expect(upstream.seen).toHaveLength(0);
    expect(lease.complete).toHaveBeenCalledTimes(1);
    expect(lease.complete).toHaveBeenCalledWith({ error: ErrorCode.INVALID_INJECTION_CONFIG });
    expectAbsent(errors[0]?.message, SECRET_VALUE, "the onError message");
    expect(errors).toHaveLength(1);
    expect(errors[0]?.code).toBe(ErrorCode.INVALID_INJECTION_CONFIG);
    expect(reports).toEqual([
      [
        ErrorCode.INVALID_INJECTION_CONFIG,
        500,
        { operation: `GET ${upstream.origin}`, ...AGENT_A, handle: "secret://gh-pat" },
      ],
    ]);
    expect(allZero(lease.value)).toBe(true);
  });

  it("a refusal raised before the swap returned is reported with the lease's value scrubbed, though completing the lease zero-fills that value; the value ends zero-filled", async () => {
    const lease = recordingLease();
    lease.complete.mockImplementation(() => {
      lease.value.fill(0);
    });
    Object.defineProperty(lease, "pathPrefix", {
      get: () => {
        throw new VaultError(ErrorCode.INTERNAL_ERROR, `the lease's field names ${SECRET_VALUE}`);
      },
    });
    double.resolveForProxy.mockResolvedValueOnce(lease);

    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expectAbsent(errors[0]?.message, SECRET_VALUE, "the onError message");
    expect(errors[0]?.message).toBe(`the lease's field names ${MARKER}`);
    expect(errors).toHaveLength(1);
    expect(reports).toEqual([
      [
        ErrorCode.INTERNAL_ERROR,
        500,
        { operation: `GET ${upstream.origin}`, ...AGENT_A, handle: "secret://gh-pat" },
      ],
    ]);
    expect(reply.status).toBe(500);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.INTERNAL_ERROR,
      message: "Internal proxy error",
    });
    expect(upstream.seen).toHaveLength(0);
    expect(lease.complete.mock.calls).toEqual([[{ error: ErrorCode.INTERNAL_ERROR }]]);
    expect(allZero(lease.value)).toBe(true);
  });

  it("an onError hook that throws changes no answer, and close() still settles", async () => {
    await proxy.close();
    await startProxy({
      onError: () => {
        throw new Error("hook failed");
      },
    });
    const reply = await send("/user", {}, { token: null });

    expect(reply.status).toBe(407);
    await expect(proxy.close()).resolves.toBeUndefined();
  });

  it("an onError hook that throws on the report's object changes no answer: the refusal is answered whole, the next request served, and close() still settles", async () => {
    const handed: ProxyReported[] = [];
    await proxy.close();
    await startProxy({
      onError: (_err, _status, reported) => {
        if (reported === undefined) return;
        handed.push(reported);
        throw new Error("hook failed on the object");
      },
    });

    const refused = await send("/q?token=harpoc:other", { authorization: "Bearer harpoc:gh-pat" });
    const next = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(handed).toEqual([{ operation: `GET ${upstream.origin}`, ...AGENT_A }]);
    expect(refused.status).toBe(403);
    expect(JSON.parse(refused.body)).toEqual({
      error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      message: `Placeholder refused for ${upstream.origin}: one placeholder per request`,
    });
    expect(next.status).toBe(200);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    await expect(proxy.close()).resolves.toBeUndefined();
  });

  it("the generic 500 of a fault the proxy did not judge names nothing, whatever the request gave before it", async () => {
    double.resolveForProxy.mockRejectedValueOnce(new Error("not a refusal"));

    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(500);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.INTERNAL_ERROR,
      message: "Internal proxy error",
    });
    expect(reports).toEqual([[ErrorCode.INTERNAL_ERROR, 500, undefined]]);
  });

  it.each([
    ["no Proxy-Authorization", null, 407, ErrorCode.INVALID_TOKEN],
    [
      "a Basic credential whose token does not verify",
      "Basic dXNlcjpwdw==",
      401,
      ErrorCode.INVALID_TOKEN,
    ],
    ["a malformed header", "Bearer", 401, ErrorCode.INVALID_TOKEN],
    ["a revoked token", `Bearer ${TOKENS.revoked}`, 401, ErrorCode.TOKEN_REVOKED],
    ["an expired token", `Bearer ${TOKENS.expired}`, 407, ErrorCode.TOKEN_EXPIRED],
    ["a sealed vault", `Bearer ${TOKENS.sealed}`, 503, ErrorCode.VAULT_LOCKED],
  ])(
    "onError receives the status the refusal answered, and no third argument: %s",
    async (_title, header, status, code) => {
      const seen: [string, number, ProxyReported | undefined][] = [];
      await proxy.close();
      await startProxy({
        onError: (err, answered, reported) => seen.push([err.code, answered, reported]),
      });

      const reply = await proxyRequest({
        port,
        path: `/127.0.0.1:${upstream.port}/user`,
        headers: header === null ? {} : { "proxy-authorization": header },
      });

      expect(reply.status).toBe(status);
      expect(seen).toEqual([[code, status, undefined]]);
    },
  );

  it("onError receives 500 with the refusal's own code after the lease", async () => {
    const seen: [string, number][] = [];
    await proxy.close();
    await startProxy({
      onError: (err, answered) => seen.push([err.code, answered]),
    });
    double.resolveForProxy.mockResolvedValueOnce(
      recordingLease(`${SECRET_VALUE}\r\nx-injected: 1`),
    );

    const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(500);
    expect(seen).toEqual([[ErrorCode.INVALID_INJECTION_CONFIG, 500]]);
  });

  it("onError receives the refusal's 500, not the relayed status, when the head was already sent; the report names the request and its handle", async () => {
    const seen: [string, number, ProxyReported | undefined][] = [];
    await proxy.close();
    await startProxy({
      onError: (err, answered, reported) => seen.push([err.code, answered, reported]),
    });
    upstream.script((_req, res) => {
      res.writeHead(407, { "content-type": "text/plain" });
      res.end("upstream challenge");
    });
    const lease = recordingLease(SECRET_VALUE);
    lease.complete.mockImplementationOnce(() => {
      throw VaultError.vaultLocked();
    });
    double.resolveForProxy.mockResolvedValueOnce(lease);

    await send("/user", { authorization: "Bearer harpoc:gh-pat" }).catch(() => undefined);

    expect(lease.complete.mock.calls).toEqual([
      [{ status: 407, sanitized: false, tls: UPSTREAM_TLS }],
    ]);
    expect(seen).toEqual([
      [
        ErrorCode.VAULT_LOCKED,
        500,
        { operation: `GET ${upstream.origin}`, ...AGENT_A, handle: "secret://gh-pat" },
      ],
    ]);
  });
});

describe("onError's report — what a refusal names beside its code", () => {
  it("an absolute-form request whose host a CONNECT line could not name is reported without an operation: http://a'b.example/ with two placeholders names its caller alone, its row the origin as the URL parser spells it", async () => {
    const answer = await rawProxyExchange(
      port,
      `GET http://a'b.example/q?a=harpoc:one&b=harpoc:two HTTP/1.1\r\nHost: a'b.example\r\nProxy-Authorization: Bearer ${TOKENS.use}\r\nConnection: close\r\n\r\n`,
    );

    expect(answer.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [
        expect.objectContaining({ principal_id: "agent-a" }),
        "GET https://a'b.example",
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
      ],
    ]);
    expect(reports).toEqual([[ErrorCode.PROXY_PLACEHOLDER_DENIED, 403, { ...AGENT_A }]]);
  });

  it("an absolute-form request whose host a CONNECT line could name is reported with its operation, the host lower-cased and an IPv6 literal bracketed", async () => {
    const lines = (target: string, host: string): string =>
      `GET ${target} HTTP/1.1\r\nHost: ${host}\r\nProxy-Authorization: Bearer ${TOKENS.use}\r\nConnection: close\r\n\r\n`;

    await rawProxyExchange(port, lines("http://API.Example:8443/q?a=harpoc:one&b=harpoc:two", "x"));
    await rawProxyExchange(port, lines("https://[2001:DB8::1]/q?a=harpoc:one&b=harpoc:two", "x"));

    expect(reports).toEqual([
      [
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
        403,
        { operation: "GET https://api.example:8443", ...AGENT_A },
      ],
      [
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
        403,
        { operation: "GET https://[2001:db8::1]", ...AGENT_A },
      ],
    ]);
  });

  it("a caller whose id is no agent name is reported principal: null", async () => {
    verifyAs(double, OTHER_TOKEN, { sub: "svc.bot", principal_type: TokenPrincipalType.TOOL });

    const reply = await send(
      "/q?token=harpoc:other",
      { authorization: "Bearer harpoc:gh-pat" },
      { token: OTHER_TOKEN },
    );

    expect(reply.status).toBe(403);
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
        403,
        { operation: `GET ${upstream.origin}`, principal: null, tokenless: false },
      ],
    ]);
  });

  it("a placeholder whose name has 400 letters is reported with its handle cut at MAX_PROXY_REFUSAL_OPERATION_CHARS", async () => {
    const name = "a".repeat(400);

    const reply = await send(
      "/user",
      { authorization: `Bearer harpoc:${name}` },
      { token: TOKENS.read },
    );

    expect(reply.status).toBe(403);
    const handle = `secret://${name}`.slice(0, MAX_PROXY_REFUSAL_OPERATION_CHARS);
    expect(handle).toHaveLength(300);
    expect(reports).toEqual([
      [ErrorCode.ACCESS_DENIED, 403, { operation: `GET ${upstream.origin}`, ...AGENT_A, handle }],
    ]);
  });
});

describe("onServed — what the proxy served, for the daemon's journal", () => {
  it("a brokered request once its lease has completed: the method, the origin, the relayed status, the principal and the handle — no path, no query", async () => {
    const completedAtServed: number[] = [];
    await proxy.close();
    await startProxy({
      onServed: (each) => {
        served.push(each);
        completedAtServed.push(double.leases[0]?.complete.mock.calls.length ?? -1);
      },
    });
    upstream.script((_req, res) => {
      res.writeHead(201, { "content-type": "text/plain" });
      res.end("created");
    });

    const reply = await send(
      "/user?x=1",
      { authorization: "Bearer harpoc:gh-pat" },
      { method: "POST", body: "payload" },
    );

    expect(reply.status).toBe(201);
    await vi.waitFor(() => expect(served).toHaveLength(1));
    expect(served).toStrictEqual([
      {
        method: "POST",
        target: upstream.origin,
        status: 201,
        principal: "agent-a",
        handle: "secret://gh-pat",
        tokenless: false,
      },
    ]);
    expect(completedAtServed).toEqual([1]);
  });

  it("a refusal is never served: of a 407, a two-placeholder 403, a 500 after the lease and an unreachable upstream's 502, none; the answered request after them once", async () => {
    const dead = await deadPort();
    const brokered = { authorization: "Bearer harpoc:gh-pat" };
    double.resolveForProxy.mockResolvedValueOnce(
      recordingLease(`${SECRET_VALUE}\r\nx-injected: 1`),
    );

    const statuses = [
      (await send("/user", brokered)).status,
      (await send("/user", brokered, { token: null })).status,
      (await send("/q?token=harpoc:other", brokered)).status,
      (
        await proxyRequest({
          port,
          path: `/127.0.0.1:${dead}/x`,
          headers: { "proxy-authorization": `Bearer ${TOKENS.use}`, ...brokered },
        })
      ).status,
      (await send("/user", brokered)).status,
    ];

    expect(statuses).toEqual([500, 407, 403, 502, 200]);
    await vi.waitFor(() => expect(served).toHaveLength(1));
    expect(served.map((each) => each.status)).toEqual([200]);
  });

  it("the principal is the caller's id where it has an agent name's letters, else undefined: a user's mail address and an id holding an escape are undefined, a tool's id of name letters is kept", async () => {
    const subjects: Record<string, [string, TokenPrincipalType]> = {
      "tok-mail": ["ops@example.com", TokenPrincipalType.USER],
      "tok-escape": ["ops\u001b[2Jx", TokenPrincipalType.USER],
      "tok-tool": ["ci_bot-2", TokenPrincipalType.TOOL],
    };
    for (const [token, [sub, principal_type]] of Object.entries(subjects))
      verifyAs(double, token, { sub, principal_type });

    for (const token of Object.keys(subjects)) {
      const reply = await send("/user", { authorization: "Bearer harpoc:gh-pat" }, { token });
      expect(reply.status).toBe(200);
    }

    await vi.waitFor(() => expect(served).toHaveLength(3));
    expect(served.map((each) => each.principal)).toEqual([undefined, undefined, "ci_bot-2"]);
    expect(served.every((each) => each.tokenless === false)).toBe(true);
  });

  describe("a pass-through (the fixture CA trusted by default)", () => {
    let restore: () => void;

    beforeAll(() => {
      restore = trustFixtureCaByDefault();
    });

    afterAll(() => {
      restore();
    });

    it("a pass-through once at its response's head, while its body is still open: the origin alone, no handle", async () => {
      let finish = (): void => undefined;
      upstream.script((_req, res) => {
        res.writeHead(404, { "content-type": "text/plain" });
        res.write("not ");
        finish = () => res.end("found");
      });

      const replying = send("/missing?q=1");
      await vi.waitFor(() => expect(served).toHaveLength(1));
      expect(served).toStrictEqual([
        {
          method: "GET",
          target: upstream.origin,
          status: 404,
          principal: "agent-a",
          tokenless: false,
        },
      ]);
      finish();
      const reply = await replying;

      expect(reply.status).toBe(404);
      expect(reply.body).toBe("not found");
      expect(served).toHaveLength(1);
    });

    it("an onServed hook that throws changes no answer: a pass-through and a brokered request are answered whole, the lease completed once, nothing reported", async () => {
      await proxy.close();
      await startProxy({
        onServed: () => {
          throw new Error("hook failed");
        },
      });

      const passed = await send("/plain");
      const brokered = await send("/user", { authorization: "Bearer harpoc:gh-pat" });

      expect([passed.status, passed.body]).toEqual([200, "ok"]);
      expect([brokered.status, brokered.body]).toEqual([200, "ok"]);
      await vi.waitFor(() => expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1));
      expect(double.leases[0]?.complete).toHaveBeenCalledWith({
        status: 200,
        sanitized: false,
        tls: UPSTREAM_TLS,
      });
      expect(errors).toEqual([]);
    });
  });
});
