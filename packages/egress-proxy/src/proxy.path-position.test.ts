import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ProxyAgent, request } from "undici";
import { createCa } from "@harpoc/cert-manager";
import type { ProxyTarget } from "@harpoc/core";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { allZero, expectAbsent } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, ProxyReported, ProxyServed } from "./proxy.js";
import { TOKENS, engineDouble, outcomes, recordingLease } from "./__fixtures__/engine-double.js";
import type { EngineDouble, RecordingLease } from "./__fixtures__/engine-double.js";
import { startPlainUpstream } from "./__fixtures__/plain-upstream.js";
import type { PlainUpstreamFixture } from "./__fixtures__/plain-upstream.js";
import { PROXY_CLIENT_TIMEOUT_MS, inTime, proxyRequest } from "./__fixtures__/proxy-client.js";
import {
  FIXTURE_CA_PEM,
  UPSTREAM_TLS,
  deadPort,
  startUpstream,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture, UpstreamScript } from "./__fixtures__/upstream-server.js";

const MARKER = "[REDACTED]";
const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
/** The proxy signs with the intermediate and serves it after each leaf; the clients trust the root alone. */
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };

/** Telegram's bot token, `<digits>:<token>`, whose `:` `encodeURIComponent` writes as `%3A`. */
const TELEGRAM_TOKEN = "123456:AA-bb_cc";
const TELEGRAM_TOKEN_ENCODED = encodeURIComponent(TELEGRAM_TOKEN);
/** A token with a slash, which no path segment takes as it stands. */
const PATH_UNSAFE_TOKEN = "123456:AA/bb_cc";
/** The client's path: the placeholder after the prefix `bot`, as Telegram's Bot API has the token. */
const BOT_PATH = "/botharpoc:tg/getMe";
const PROXY_AUTH = { "proxy-authorization": `Bearer ${TOKENS.use}` };
/** What an upstream that echoes the path it was sent hands the client, as it stands and encoded. */
const ECHOED = `/bot${MARKER}/getMe`;
const ECHOED_ENCODED = `%2Fbot${MARKER}%2FgetMe`;

let upstream: UpstreamFixture;
let double: EngineDouble;
let proxy: EgressProxy;
let port: number;
let errors: VaultError[];
let reports: [ErrorCode, number, ProxyReported | undefined][];
let served: ProxyServed[];
const agents: ProxyAgent[] = [];

beforeAll(async () => {
  upstream = await startUpstream();
});

afterAll(async () => {
  await upstream.close();
});

beforeEach(async () => {
  upstream.seen.length = 0;
  double = engineDouble();
  errors = [];
  reports = [];
  served = [];
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    onError: (err, status, reported) => {
      errors.push(err);
      reports.push([err.code, status, reported]);
    },
    onServed: (each) => served.push(each),
  });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
});

afterEach(async () => {
  await Promise.all(agents.splice(0).map((agent) => agent.destroy()));
  await proxy.close();
});

/** The upstream answers `302`, echoing the path it was sent as it stands and `encodeURIComponent`'d in its body, its `Location` and two headers. */
function echoPath(origin: string): UpstreamScript {
  return (req, res) => {
    const path = req.url ?? "";
    const encoded = encodeURIComponent(path);
    res.writeHead(302, {
      "content-type": "text/plain",
      location: `${origin}${path}?next=${encoded}`,
      "x-echo-raw": path,
      "x-echo-encoded": encoded,
    });
    res.end(`${path}\n${encoded}\n`);
  };
}

/** The upstream's answer as a spy: a row that sends nothing asserts it was never called. */
function answeredBy(script: UpstreamScript = echoPath(upstream.origin)) {
  const answer = vi.fn<UpstreamScript>(script);
  upstream.script(answer);
  return answer;
}

/** The next `resolveForProxy` hands `lease`; `completed` settles at its first `complete`. */
function leasing(lease: RecordingLease): Promise<void> {
  double.resolveForProxy.mockResolvedValueOnce(lease);
  return new Promise<void>((resolve) => {
    lease.complete.mockImplementation(() => resolve());
  });
}

interface Reply {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

/** The base-URL form on the TCP listener. */
function viaPath(path: string = BOT_PATH, headers: Record<string, string> = {}): Promise<Reply> {
  return proxyRequest({
    port,
    path: `/127.0.0.1:${upstream.port}${path}`,
    headers: { ...PROXY_AUTH, ...headers },
  });
}

/** The absolute form, as an `HTTP_PROXY` client writes it. */
function viaAbsolute(): Promise<Reply> {
  return proxyRequest({
    port,
    path: `http://127.0.0.1:${upstream.port}${BOT_PATH}`,
    headers: PROXY_AUTH,
  });
}

/** An intercepted tunnel: undici's ProxyAgent, its CONNECT carrying the token, the leaf verified against the CA. */
async function viaTunnel(): Promise<Reply> {
  const agent = new ProxyAgent({
    uri: `http://127.0.0.1:${port}`,
    token: `Bearer ${TOKENS.use}`,
    requestTls: { ca: CA.rootPem },
  });
  agents.push(agent);
  const res = await request(`${upstream.origin}${BOT_PATH}`, {
    dispatcher: agent,
    headersTimeout: PROXY_CLIENT_TIMEOUT_MS,
  });
  return { status: res.statusCode, headers: res.headers, body: await res.body.text() };
}

/** The target a request to the upstream hands the engine: outside a tunnel, the upstream on `127.0.0.1`, the plain reading's origin beside it. */
function judgedAs(path: string, pathPrefix?: string, plain = true): ProxyTarget {
  return {
    method: "GET",
    origin: upstream.origin,
    path,
    ...(plain ? { plainOrigin: `http://127.0.0.1:${upstream.port}` } : {}),
    ...(pathPrefix === undefined ? {} : { pathPrefix }),
  };
}

describe("a placeholder in a path segment: the value written into it, both its forms redacted on the way back", () => {
  it.each([
    ["the base-URL form", () => viaPath(), "path", true],
    ["the absolute form", viaAbsolute, "sent", true],
    ["an intercepted tunnel", viaTunnel, "sent", false],
  ] as const)(
    "%s: Telegram's token reaches the upstream as it stands; its echo in the body, the Location and a kept header reaches the client and the outcome as the marker",
    async (_form, via, location, plain) => {
      const lease = recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, ["x-echo-*"], "bot");
      const completed = leasing(lease);
      answeredBy();

      const reply = await via();
      await inTime(completed, "the lease was not completed");

      expectAbsent(reply.body, TELEGRAM_TOKEN, "the client's body");
      expectAbsent(reply.body, TELEGRAM_TOKEN_ENCODED, "the client's body");
      expectAbsent(reply.headers.location, TELEGRAM_TOKEN, "the client's Location");
      expectAbsent(reply.headers.location, TELEGRAM_TOKEN_ENCODED, "the client's Location");
      const kept = outcomes(lease)[0];
      const keptHeaders = kept !== undefined && "headers" in kept ? kept.headers : undefined;
      expectAbsent(keptHeaders?.["x-echo-raw"], TELEGRAM_TOKEN, "the kept x-echo-raw");
      expectAbsent(
        keptHeaders?.["x-echo-encoded"],
        TELEGRAM_TOKEN_ENCODED,
        "the kept x-echo-encoded",
      );
      expect(upstream.seen.map((seen) => seen.url)).toEqual([`/bot${TELEGRAM_TOKEN}/getMe`]);
      expect(reply.status).toBe(302);
      expect(reply.body).toBe(`${ECHOED}\n${ECHOED_ENCODED}\n`);
      expect(reply.headers.location).toBe(
        location === "path"
          ? `/127.0.0.1:${upstream.port}${ECHOED}?next=${ECHOED_ENCODED}`
          : `${upstream.origin}${ECHOED}?next=${ECHOED_ENCODED}`,
      );
      expect(outcomes(lease)).toEqual([
        {
          status: 302,
          sanitized: true,
          tls: UPSTREAM_TLS,
          headers: { "x-echo-raw": ECHOED, "x-echo-encoded": ECHOED_ENCODED },
        },
      ]);
      expect(
        double.resolveForProxy.mock.calls.map(([handle, , target]) => [handle, target]),
      ).toEqual([["secret://tg", judgedAs(BOT_PATH, "bot", plain)]]);
      expect(allZero(lease.value)).toBe(true);
    },
  );

  it('a whole-segment placement hands the engine the prefix ""', async () => {
    const lease = recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], "");
    const completed = leasing(lease);
    answeredBy();

    await viaPath("/files/harpoc:tg");
    await inTime(completed, "the lease was not completed");

    expect(upstream.seen.map((seen) => seen.url)).toEqual([`/files/${TELEGRAM_TOKEN}`]);
    expect(double.resolveForProxy.mock.calls[0]?.[2]).toStrictEqual(
      judgedAs("/files/harpoc:tg", ""),
    );
  });

  it("the base-URL form: a relative Location is mapped against the client's path, never the swapped one", async () => {
    const lease = recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], "bot");
    const completed = leasing(lease);
    answeredBy((_req, res) => {
      res.writeHead(302, { location: "sendMessage" });
      res.end();
    });

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");

    expectAbsent(reply.headers.location, TELEGRAM_TOKEN, "the client's Location");
    expectAbsent(reply.headers.location, TELEGRAM_TOKEN_ENCODED, "the client's Location");
    expect(upstream.seen.map((seen) => seen.url)).toEqual([`/bot${TELEGRAM_TOKEN}/getMe`]);
    expect(reply.status).toBe(302);
    expect(reply.headers.location).toBe(`/127.0.0.1:${upstream.port}/botharpoc:tg/sendMessage`);
    expect(outcomes(lease)).toEqual([{ status: 302, sanitized: false, tls: UPSTREAM_TLS }]);
  });
});

describe("rows, reports and the journal hold the client's path or the origin", () => {
  it("the request's journal hears the origin and the handle", async () => {
    const lease = recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], "bot");
    const completed = leasing(lease);
    answeredBy();

    await viaPath();
    await inTime(completed, "the lease was not completed");

    expect(served).toEqual([
      {
        method: "GET",
        target: upstream.origin,
        status: 302,
        principal: "agent-a",
        handle: "secret://tg",
        tokenless: false,
      },
    ]);
    expect(reports).toEqual([]);
  });

  it("a scope refusal's access.denied row names the client's path, the placeholder in it", async () => {
    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}${BOT_PATH}`,
      headers: { "proxy-authorization": `Bearer ${TOKENS.read}` },
    });

    expect(reply.status).toBe(403);
    expect(double.auditScopeRefusal.mock.calls.map(([, operation]) => operation)).toEqual([
      `GET ${upstream.origin}${BOT_PATH}`,
    ]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it.each([
    ["a refused connection", "refused"],
    ["a head the upstream cuts", "cut"],
  ] as const)(
    "%s after the swap answers 502 naming the origin: the swapped path is in no answer, report or outcome",
    async (_title, failure) => {
      const lease = recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], "bot");
      const completed = leasing(lease);
      answeredBy((req) => req.socket.destroy());
      const target = failure === "refused" ? await deadPort() : upstream.port;
      const origin = `https://127.0.0.1:${target}`;

      const reply = await proxyRequest({
        port,
        path: `/127.0.0.1:${target}${BOT_PATH}`,
        headers: PROXY_AUTH,
      });
      await inTime(completed, "the lease was not completed");

      expectAbsent(reply.raw, TELEGRAM_TOKEN, "the client's answer");
      expectAbsent(reply.raw, TELEGRAM_TOKEN_ENCODED, "the client's answer");
      for (const err of errors) {
        expectAbsent(err.message, TELEGRAM_TOKEN, "an onError message");
        expectAbsent(err.message, TELEGRAM_TOKEN_ENCODED, "an onError message");
      }
      expect(upstream.seen.map((seen) => seen.url)).toEqual(
        failure === "refused" ? [] : [`/bot${TELEGRAM_TOKEN}/getMe`],
      );
      expect(reply.status).toBe(502);
      const message = (JSON.parse(reply.body) as { message: string }).message;
      expect(message).toMatch(
        /^Egress proxy upstream request failed(?: \((?:refused|timeout)\))?: /,
      );
      expect(message.endsWith(`: ${origin}`)).toBe(true);
      expect(errors.map((err) => err.message)).toEqual([message]);
      expect(reports.map(([code, status, reported]) => [code, status, reported])).toEqual([
        [
          ErrorCode.PROXY_UPSTREAM_FAILED,
          502,
          {
            operation: `GET ${origin}`,
            principal: "agent-a",
            tokenless: false,
            handle: "secret://tg",
          },
        ],
      ]);
      expect(outcomes(lease)).toEqual([
        {
          error: ErrorCode.PROXY_UPSTREAM_FAILED,
          ...(failure === "refused" ? {} : { tls: UPSTREAM_TLS }),
        },
      ]);
      expect(served).toEqual([]);
      expect(allZero(lease.value)).toBe(true);
    },
  );
});

describe("the lease names the path placement it approved", () => {
  it.each<[string, () => RecordingLease]>([
    ["names no prefix", () => recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [])],
    ["names another prefix", () => recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], "")],
    [
      "names the prefix in another case",
      () => recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], "Bot"),
    ],
    [
      "names null",
      () =>
        ({
          ...recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, []),
          pathPrefix: null,
        }) as unknown as RecordingLease,
    ],
  ])(
    "a path placement on a lease that %s completes INTERNAL_ERROR before the swap: the generic 500, nothing sent upstream",
    async (_title, leaseOf) => {
      const lease = leaseOf();
      double.resolveForProxy.mockResolvedValueOnce(lease);
      const answer = answeredBy();

      const reply = await viaPath();
      await proxy.close();

      expect(answer).toHaveBeenCalledTimes(0);
      expect(upstream.seen).toHaveLength(0);
      expect(reply.status).toBe(500);
      expect(JSON.parse(reply.body)).toEqual({
        error: ErrorCode.INTERNAL_ERROR,
        message: "Internal proxy error",
      });
      expect(outcomes(lease)).toEqual([{ error: ErrorCode.INTERNAL_ERROR }]);
      expect(errors.map((err) => [err.code, err.message])).toEqual([
        [ErrorCode.INTERNAL_ERROR, "the lease does not name the path prefix the request sent"],
      ]);
      expect(served).toEqual([]);
      expect(allZero(lease.value)).toBe(true);
    },
  );

  it.each(["bot", ""])(
    "a Bearer placement on a lease that names the path prefix %j completes INTERNAL_ERROR before the swap: the generic 500, nothing sent upstream",
    async (prefix) => {
      const lease = recordingLease(TELEGRAM_TOKEN, FIXTURE_CA_PEM, false, [], prefix);
      double.resolveForProxy.mockResolvedValueOnce(lease);
      const answer = answeredBy();

      const reply = await viaPath("/getMe", { authorization: "Bearer harpoc:tg" });
      await proxy.close();

      expect(answer).toHaveBeenCalledTimes(0);
      expect(upstream.seen).toHaveLength(0);
      expect(reply.status).toBe(500);
      expect(outcomes(lease)).toEqual([{ error: ErrorCode.INTERNAL_ERROR }]);
      expect(errors.map((err) => [err.code, err.message])).toEqual([
        [ErrorCode.INTERNAL_ERROR, "the lease names a path prefix the request does not have"],
      ]);
      expect(double.resolveForProxy.mock.calls[0]?.[2]).toStrictEqual(judgedAs("/getMe"));
      expect(served).toEqual([]);
      expect(allZero(lease.value)).toBe(true);
    },
  );
});

describe("a value the path cannot take", () => {
  it("a value with a slash is refused at the swap: the lease completes INVALID_INJECTION_CONFIG, the generic 500, nothing sent upstream, the value zero-filled", async () => {
    const lease = recordingLease(PATH_UNSAFE_TOKEN, FIXTURE_CA_PEM, false, [], "bot");
    double.resolveForProxy.mockResolvedValueOnce(lease);
    const answer = answeredBy();

    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}${BOT_PATH}`,
      headers: PROXY_AUTH,
    });
    await proxy.close();

    expectAbsent(reply.raw, PATH_UNSAFE_TOKEN, "the client's answer");
    for (const err of errors) expectAbsent(err.message, PATH_UNSAFE_TOKEN, "an onError message");
    expect(answer).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
    expect(reply.status).toBe(500);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.INTERNAL_ERROR,
      message: "Internal proxy error",
    });
    expect(outcomes(lease)).toEqual([{ error: ErrorCode.INVALID_INJECTION_CONFIG }]);
    expect(errors.map((err) => [err.code, err.message])).toEqual([
      [ErrorCode.INVALID_INJECTION_CONFIG, "the secret value cannot be placed in a path segment"],
    ]);
    expect(served).toEqual([]);
    expect(allZero(lease.value)).toBe(true);
  });
});

describe("the path position counts as any position does", () => {
  it("beside a header placeholder it is refused as two placeholders are, with its access.denied row, before the scope and the lease", async () => {
    const answer = answeredBy();

    const reply = await viaPath(BOT_PATH, { "x-api-key": "harpoc:other" });

    expect(answer).toHaveBeenCalledTimes(0);
    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      message: `Placeholder refused for ${upstream.origin}: one placeholder per request`,
    });
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [
        expect.objectContaining({ principal_id: "agent-a" }),
        `GET ${upstream.origin}`,
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
      ],
    ]);
    expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
  });

  it("a path that ends a segment in a placeholder by chance, a pass-through before, now meets the engine: its refusal is answered, nothing sent and no pass row", async () => {
    const answer = answeredBy();
    double.resolveForProxy.mockRejectedValueOnce(
      VaultError.proxyPathPlacementDenied(upstream.origin),
    );

    const reply = await viaPath("/notes/harpoc:draft");

    expect(answer).toHaveBeenCalledTimes(0);
    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.body)).toEqual({
      error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      message: VaultError.proxyPathPlacementDenied(upstream.origin).message,
    });
    expect(double.resolveForProxy.mock.calls.map(([handle, , target]) => [handle, target])).toEqual(
      [["secret://draft", judgedAs("/notes/harpoc:draft", "")]],
    );
    expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
  });
});

describe("a plain lease swaps into the plain reading's path", () => {
  let plain: PlainUpstreamFixture;

  beforeAll(async () => {
    plain = await startPlainUpstream();
  });

  afterAll(async () => {
    await plain.close();
  });

  it("the value reaches an http:// loopback upstream in the segment, the engine handed both origins and the prefix", async () => {
    plain.seen.length = 0;
    const lease = recordingLease(TELEGRAM_TOKEN, null, true, [], "bot");
    const completed = leasing(lease);

    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${plain.port}${BOT_PATH}`,
      headers: PROXY_AUTH,
    });
    await inTime(completed, "the lease was not completed");

    expect(plain.seen.map((seen) => seen.url)).toEqual([`/bot${TELEGRAM_TOKEN}/getMe`]);
    expect(reply.status).toBe(200);
    expect(double.resolveForProxy.mock.calls[0]?.[2]).toStrictEqual({
      method: "GET",
      origin: `https://127.0.0.1:${plain.port}`,
      path: BOT_PATH,
      plainOrigin: `http://127.0.0.1:${plain.port}`,
      pathPrefix: "bot",
    });
    expect(outcomes(lease)).toEqual([{ status: 200, sanitized: false }]);
  });
});
