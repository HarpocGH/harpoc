import { Socket, connect } from "node:net";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ProxyAgent, request } from "undici";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  PROXY_REFUSED_CONNECT_LINGER_MS,
  PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS,
  VaultError,
} from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import type { ProxyCaOptions } from "./ca.js";
import { parseConnectTarget, tunnelTarget } from "./connect.js";
import type { Tunnel } from "./connect.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported, ProxyServed } from "./proxy.js";
import { createEgressProxy } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { SECRET_VALUE, TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { MISSING_ANSWER, PROXY_CLIENT_TIMEOUT_MS } from "./__fixtures__/proxy-client.js";
import {
  closeOf,
  exchangeInTunnel,
  fields,
  openEagerTunnel,
  openTunnel,
  refusedHeldOpen,
  refusedSides,
} from "./__fixtures__/tunnel-client.js";
import {
  CAN_SET_DEFAULT_CA,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";
import { expectAbsent } from "@harpoc/test-utils";

const MARKER = "[REDACTED]";
const HOSTS = ["127.0.0.1", "localhost"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
/** The proxy signs with the intermediate and serves it after each leaf; the clients trust the root alone. */
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };

/** What a report names of the double's token caller. */
const AGENT_A: ProxyReported = { principal: "agent-a", tokenless: false };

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

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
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
    ...extra,
  });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

beforeEach(async () => {
  upstream.seen.length = 0;
  upstream.script((req, res) => {
    res.writeHead(200, {
      "content-type": "application/json",
      "x-echo": req.headers.authorization ?? "",
    });
    res.end(JSON.stringify(req.headers));
  });
  await startProxy();
});

afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(agents.splice(0).map((agent) => agent.destroy()));
  await proxy.close();
});

/** undici's ProxyAgent — the CONNECT carries `token` as its Proxy-Authorization; the tunnel's leaf verified against the CA. */
function agentWith(token: string | undefined = `Bearer ${TOKENS.use}`, uri?: string): ProxyAgent {
  const agent = new ProxyAgent({
    uri: uri ?? `http://127.0.0.1:${port}`,
    ...(token === undefined ? {} : { token }),
    requestTls: { ca: CA.rootPem },
  });
  agents.push(agent);
  return agent;
}

async function viaTunnel(
  dispatcher: ProxyAgent,
  path: string,
  headers: Record<string, string> = {},
): Promise<{ status: number; headers: Record<string, unknown>; body: string }> {
  const res = await request(`${upstream.origin}${path}`, {
    dispatcher,
    headers,
    headersTimeout: PROXY_CLIENT_TIMEOUT_MS,
  });
  return { status: res.statusCode, headers: res.headers, body: await res.body.text() };
}

/** How long a row waits for `close()` to resolve before it reads it as held. */
const CLOSE_DEADLINE_MS = 5_000;

/**
 * Write one request into an open tunnel and resolve with its whole response — a brokered one,
 * which the proxy sends chunked — while the tunnel stays open.
 */
function responseInTunnel(socket: TLSSocket, text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let answer = "";
    const done = (): void => {
      clearTimeout(deadline);
      socket.off("data", read);
      socket.off("close", closed);
    };
    const read = (chunk: Buffer): void => {
      answer += chunk.toString("latin1");
      if (!answer.endsWith("\r\n0\r\n\r\n")) return;
      done();
      resolve(answer);
    };
    const closed = (): void => {
      done();
      reject(new Error("the tunnel closed before its response ended"));
    };
    const deadline = setTimeout(() => {
      done();
      reject(new Error("the response did not end in time"));
    }, PROXY_CLIENT_TIMEOUT_MS);
    socket.on("data", read);
    socket.once("close", closed);
    socket.write(text);
  });
}

/** One request line for a raw exchange inside the tunnel; the last of a pipelined series carries `Connection: close`. */
const line = (path: string, last = false): string =>
  `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\n` +
  `Authorization: Bearer harpoc:gh-pat\r\n${last ? "Connection: close\r\n" : ""}\r\n`;

async function tunnelToUpstream(): Promise<TLSSocket> {
  const tunnel = await openTunnel({
    port,
    authority: `127.0.0.1:${upstream.port}`,
    fields: fields(),
    ca: CA.rootPem,
  });
  return tunnel.socket as TLSSocket;
}

/** One brokered HTTP/1.0 request line inside the tunnel that asks to keep the connection alive. */
const http10 = (path: string): string =>
  `GET ${path} HTTP/1.0\r\nHost: 127.0.0.1:${upstream.port}\r\n` +
  `Authorization: Bearer harpoc:gh-pat\r\nConnection: keep-alive\r\n\r\n`;

/** Each response of a series read off one tunnel: its status line, its `Connection` and `Keep-Alive` fields lower-cased and sorted, and whether it has a `Content-Length`. */
function framing(answer: string): { status: string; fields: string[]; sized: boolean }[] {
  return answer.split(/(?=HTTP\/1\.1 \d{3} )/).map((reply) => {
    const [status = "", ...lines] = reply.slice(0, reply.indexOf("\r\n\r\n")).split("\r\n");
    const named = lines.map((field) => field.toLowerCase());
    return {
      status,
      fields: named.filter((field) => /^(?:connection|keep-alive):/.test(field)).sort(),
      sized: named.some((field) => field.startsWith("content-length:")),
    };
  });
}

/** A brokered response that keeps its tunnel under `tunnelTimeoutMs` 1 000, as `framing` reads it. */
const KEPT = {
  status: "HTTP/1.1 200 OK",
  fields: ["connection: keep-alive", "keep-alive: timeout=1"],
  sized: false,
};

describe("parseConnectTarget — CONNECT <host>:<port> (RFC 9110 § 9.3.6)", () => {
  it.each([
    ["api.github.com:443", "api.github.com", 443, "api.github.com:443"],
    ["API.GitHub.com:8443", "api.github.com", 8443, "api.github.com:8443"],
    ["127.0.0.1:1", "127.0.0.1", 1, "127.0.0.1:1"],
    ["[::1]:443", "::1", 443, "[::1]:443"],
    ["[2001:DB8::1]:65535", "2001:db8::1", 65535, "[2001:db8::1]:65535"],
  ])("%s → host %s, port %i", (line, host, port, authority) => {
    expect(parseConnectTarget(line)).toStrictEqual({ ok: true, host, port, authority });
  });

  it.each([
    "api.github.com",
    "api.github.com:",
    "api.github.com:0",
    "api.github.com:65536",
    "api.github.com:443/x",
    "user@api.github.com:443",
    "::1:443",
    "[::g]:443",
    "localhost.:443",
    "",
  ])("not a CONNECT target: %j", (line) => {
    expect(parseConnectTarget(line)).toEqual({
      ok: false,
      message: "Not a CONNECT target: send CONNECT <host>:<port>",
    });
  });
});

describe("tunnelTarget — the request inside the tunnel", () => {
  const tunnel: Tunnel = {
    authority: "api.github.com:443",
    host: "api.github.com",
    port: 443,
    token: "t",
    peer: "127.0.0.1",
  };

  it("an origin-form path is appended to the tunnel's authority as a string; the form is absolute-https", () => {
    const parsed = tunnelTarget("//evil.example/x?q=1#f", tunnel);
    expect(parsed.ok && parsed.target.url.href).toBe("https://api.github.com//evil.example/x?q=1");
    expect(parsed.ok && parsed.target.form).toBe("absolute-https");
  });

  it("an absolute-form https line naming the tunnel's own authority is read as its path", () => {
    const parsed = tunnelTarget("https://API.github.com:443/user", tunnel);
    expect(parsed.ok && parsed.target.url.href).toBe("https://api.github.com/user");
  });

  it.each([
    "https://other.example/user",
    "https://api.github.com:8443/user",
    "http://api.github.com/user",
    "https://u:p@api.github.com/user",
    "*",
  ])("refused: %j", (line) => {
    expect(tunnelTarget(line, tunnel)).toMatchObject({ ok: false });
  });
});

describe("CONNECT — the tunnel", () => {
  it("a bearer placeholder through the tunnel is swapped upstream and redacted in the reply; one lease, the tunnel's origin judged", async () => {
    const reply = await viaTunnel(agentWith(), "/user?x=1", {
      authorization: "Bearer harpoc:gh-pat",
      "accept-encoding": "gzip",
    });

    expect(reply.status).toBe(200);
    expect(upstream.seen).toHaveLength(1);
    expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
    expect(upstream.seen[0]?.headers["proxy-authorization"]).toBeUndefined();
    expect(upstream.seen[0]?.headers["accept-encoding"]).toBe("identity");
    expectAbsent(reply.headers["x-echo"], SECRET_VALUE, "the x-echo header");
    expect(reply.headers["x-echo"]).toBe(`Bearer ${MARKER}`);
    expectAbsent(reply.body, SECRET_VALUE, "the body");
    expect(double.resolveForProxy).toHaveBeenCalledWith(
      "secret://gh-pat",
      {
        principal_type: "agent",
        principal_id: "agent-a",
        interface: "proxy",
        remote_address: "127.0.0.1",
      },
      { method: "GET", origin: upstream.origin, path: "/user" },
    );
    await vi.waitFor(() => expect(double.leases[0]?.complete).toHaveBeenCalled());
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({ status: 200, sanitized: true });
  });

  it("Proxy-Authorization: Basic base64(<user>:<token>) — a proxy URL's userinfo — authenticates the CONNECT; the user is ignored", async () => {
    const reply = await viaTunnel(
      agentWith(undefined, `http://anyone:${TOKENS.use}@127.0.0.1:${port}`),
      "/user",
      { authorization: "Bearer harpoc:gh-pat" },
    );

    expect(reply.status).toBe(200);
    expect(double.verifyToken).toHaveBeenNthCalledWith(1, TOKENS.use);
  });

  it("the GitHub CLI's Authorization: token <placeholder> is swapped under its own scheme", async () => {
    const reply = await viaTunnel(agentWith(), "/api/v3/zen", {
      authorization: "token harpoc:gh-pat",
    });

    expect(reply.status).toBe(200);
    expect(upstream.seen[0]?.headers.authorization).toBe(`token ${SECRET_VALUE}`);
    expectAbsent(reply.headers["x-echo"], SECRET_VALUE);
    expect(reply.headers["x-echo"]).toBe(`token ${MARKER}`);
  });

  it("keep-alive: pipelined requests ride one tunnel; the token is verified for the CONNECT and again for each request", async () => {
    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      line("/one") + line("/two", true),
    );

    expect(answer.match(/HTTP\/1\.1 200 OK/g)).toHaveLength(2);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/one", "/two"]);
    expect(double.verifyToken).toHaveBeenCalledTimes(3);
    expect(double.verifyToken.mock.calls.every(([token]) => token === TOKENS.use)).toBe(true);
  });

  it("a token revoked mid-tunnel: the next request is 401 TOKEN_REVOKED with connection: close, the tunnel ends, nothing more upstream; it is reported once, naming nothing", async () => {
    const verify = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
    double.verifyToken.mockImplementation((token) => {
      if (double.verifyToken.mock.calls.length > 2) throw VaultError.tokenRevoked();
      return verify(token);
    });
    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      line("/one") + line("/two") + line("/three", true),
    );

    const replies = answer.split(/(?=HTTP\/1\.1 )/);
    expect(replies).toHaveLength(2);
    expect(replies[0]?.startsWith("HTTP/1.1 200 OK\r\n")).toBe(true);
    expect(replies[1]?.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
    expect(replies[1]?.toLowerCase()).toContain("connection: close\r\n");
    expect(replies[1]).toContain(`"error":"${ErrorCode.TOKEN_REVOKED}"`);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/one"]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(1);
    expect(reports).toEqual([[ErrorCode.TOKEN_REVOKED, 401, undefined]]);
  });

  it("a token that expires while its tunnel is open: the next request is 401 TOKEN_EXPIRED with its one WWW-Authenticate and connection: close, the tunnel ends", async () => {
    const verify = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
    double.verifyToken.mockImplementation((token) => {
      if (double.verifyToken.mock.calls.length > 2) throw VaultError.tokenExpired();
      return verify(token);
    });
    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      line("/one") + line("/two") + line("/three", true),
    );

    const replies = answer.split(/(?=HTTP\/1\.1 )/);
    expect(replies).toHaveLength(2);
    expect(replies[0]?.startsWith("HTTP/1.1 200 OK\r\n")).toBe(true);
    const refused = replies[1] ?? "";
    const head = refused.slice(0, refused.indexOf("\r\n\r\n")).split("\r\n");
    expect(head[0]).toBe("HTTP/1.1 401 Unauthorized");
    expect(head.filter((field) => /^www-authenticate: /i.test(field))).toEqual([
      'www-authenticate: Bearer realm="harpoc"',
    ]);
    expect(head.filter((field) => /^proxy-authenticate: /i.test(field))).toEqual([]);
    expect(head.map((field) => field.toLowerCase())).toContain("connection: close");
    expect(refused).toContain(`"error":"${ErrorCode.TOKEN_EXPIRED}"`);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/one"]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(1);
  });

  it("a Proxy-Authorization: Basic inside a tunnel is not read", async () => {
    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      `GET /user HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\n` +
        `Proxy-Authorization: Basic ${Buffer.from(`harpoc:${TOKENS.revoked}`).toString("base64")}\r\n` +
        `Authorization: Bearer harpoc:gh-pat\r\nConnection: close\r\n\r\n`,
    );

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(double.verifyToken).toHaveBeenCalledTimes(2);
    expect(double.verifyToken.mock.calls.every(([token]) => token === TOKENS.use)).toBe(true);
    expect(upstream.seen).toHaveLength(1);
    expect(upstream.seen[0]?.headers["proxy-authorization"]).toBeUndefined();
  });

  it("undici's ProxyAgent opens a tunnel per request: each CONNECT and each request verified", async () => {
    const agent = agentWith();
    await viaTunnel(agent, "/one", { authorization: "Bearer harpoc:gh-pat" });
    await viaTunnel(agent, "/two", { authorization: "Bearer harpoc:gh-pat" });

    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/one", "/two"]);
    expect(double.verifyToken).toHaveBeenCalledTimes(4);
  });

  it("a cross-origin 3xx inside the tunnel keeps its Location as sent (the client CONNECTs again), the value redacted", async () => {
    upstream.script((_req, res) => {
      res.writeHead(302, { location: `https://192.0.2.1/next?k=${SECRET_VALUE}` });
      res.end();
    });
    const reply = await viaTunnel(agentWith(), "/redir", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(302);
    expectAbsent(reply.headers.location, SECRET_VALUE);
    expect(reply.headers.location).toBe(`https://192.0.2.1/next?k=${MARKER}`);
  });

  it("an absolute-form request for another authority inside the tunnel is 400 with nothing upstream", async () => {
    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      "GET https://localhost:1/x HTTP/1.1\r\nHost: localhost:1\r\nAuthorization: Bearer harpoc:gh-pat\r\nConnection: close\r\n\r\n",
    );

    expect(answer.startsWith("HTTP/1.1 400 ")).toBe(true);
    expect(upstream.seen).toHaveLength(0);
    expect(double.resolveForProxy).not.toHaveBeenCalled();
  });

  it("a two-placeholder request inside a tunnel leaves the row with the tunnel's origin", async () => {
    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      `GET /q?token=harpoc:other HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nAuthorization: Bearer harpoc:gh-pat\r\nConnection: close\r\n\r\n`,
    );

    expect(answer.startsWith("HTTP/1.1 403 ")).toBe(true);
    expect(answer).toContain(`"error":"${ErrorCode.PROXY_PLACEHOLDER_DENIED}"`);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
      `GET ${upstream.origin}`,
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    );
    expect(upstream.seen).toHaveLength(0);
    expect(double.resolveForProxy).not.toHaveBeenCalled();
  });

  it("keeps serving CONNECT after the caller zero-fills the key Buffer it passed", async () => {
    await proxy.close();
    const keyPem = Buffer.from(CA.keyPem, "utf8");
    proxy = createEgressProxy({
      engine: double.engine,
      ca: { ...CA_OPTIONS, keyPem },
      onError: (err) => errors.push(err),
    });
    keyPem.fill(0);
    port = (await proxy.listenTcp(0, "127.0.0.1")).port;

    const reply = await viaTunnel(agentWith(), "/user", { authorization: "Bearer harpoc:gh-pat" });

    expect(reply.status).toBe(200);
    expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
    expectAbsent(reply.headers["x-echo"], SECRET_VALUE);
    expect(reply.headers["x-echo"]).toBe(`Bearer ${MARKER}`);
  });

  it("a host among the CA's names is intercepted as today whatever a blind-tunnel spec says: under hosts=* the CONNECT gets the CA's leaf, and no proxy.pass row; the engine is not asked whether a secret is brokered for it", async () => {
    await proxy.close();
    await startProxy({
      passConnect: [{ agent: "agent-a", entries: [{ host: "*", port: upstream.port }] }],
    });
    double.proxyBrokersAuthority.mockReturnValue(true);

    const tunnel = await openTunnel({
      port,
      authority: `localhost:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });

    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    expect(tunnel.socket?.authorized).toBe(true);
    expect(tunnel.socket?.getPeerCertificate().subjectaltname).toBe("DNS:localhost");
    expect(double.auditProxyPass).not.toHaveBeenCalled();
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(double.proxyBrokersAuthority).not.toHaveBeenCalled();
    tunnel.socket?.destroy();
  });

  it("an intercepted CONNECT is not itself served: the request inside its tunnel is, with the tunnel's origin, its own method and status and the CONNECT's principal", async () => {
    const answer = await exchangeInTunnel(await tunnelToUpstream(), line("/one?q=1", true));

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    await vi.waitFor(() => expect(served).toHaveLength(1));
    expect(served).toStrictEqual([
      {
        method: "GET",
        target: upstream.origin,
        status: 200,
        principal: "agent-a",
        handle: "secret://gh-pat",
        tokenless: false,
      },
    ]);
  });

  describe.skipIf(!CAN_SET_DEFAULT_CA)(
    "pass-through inside the tunnel (the fixture CA trusted by default)",
    () => {
      let restore: () => void;

      beforeAll(() => {
        restore = trustFixtureCaByDefault();
      });

      afterAll(() => {
        restore();
      });

      it("no placeholder: one proxy.pass row naming the tunnel's origin before the upstream records the request, no lease; a Proxy-Authorization sent inside the tunnel never goes upstream", async () => {
        const seenAtRow: number[] = [];
        double.auditProxyPass.mockImplementation(() => {
          seenAtRow.push(upstream.seen.length);
        });

        const answer = await exchangeInTunnel(
          await tunnelToUpstream(),
          `GET /plain?q=1 HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nProxy-Authorization: Bearer ${TOKENS.use}\r\nX-Kept: 1\r\nConnection: close\r\n\r\n`,
        );

        expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
        expect(upstream.seen[0]?.headers["proxy-authorization"]).toBeUndefined();
        expect(upstream.seen[0]?.headers["x-kept"]).toBe("1");
        expect(double.auditProxyPass.mock.calls).toEqual([
          [
            {
              principal_type: "agent",
              principal_id: "agent-a",
              interface: "proxy",
              remote_address: "127.0.0.1",
            },
            `GET ${upstream.origin}`,
            undefined,
          ],
        ]);
        expect(seenAtRow).toEqual([0]);
        expect(double.auditProxyRefusal).not.toHaveBeenCalled();
        expect(double.resolveForProxy).not.toHaveBeenCalled();
      });
    },
  );
});

describe("CONNECT — refusals before the 200, each closing the connection, none reaching the engine's resolve", () => {
  it("a missing Proxy-Authorization is 407 with the Basic and the Bearer challenge, its answer pinned byte for byte and reported with nothing beside its code; nothing is verified", async () => {
    const answer = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: [],
      ca: CA.rootPem,
    });

    const lines = answer.established.split("\r\n");
    expect(lines[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
    expect(lines.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual([
      'proxy-authenticate: Basic realm="harpoc"',
      'proxy-authenticate: Bearer realm="harpoc"',
    ]);
    expect(lines).toContain("connection: close");
    expect(JSON.parse(answer.body ?? "")).toEqual({
      error: ErrorCode.INVALID_TOKEN,
      message: "Missing Proxy-Authorization header",
    });
    expect(`${answer.established}\r\n\r\n${answer.body ?? ""}`).toBe(MISSING_ANSWER);
    expect(reports).toEqual([[ErrorCode.INVALID_TOKEN, 407, undefined]]);
    expect(double.verifyToken).not.toHaveBeenCalled();
  });

  it.each([
    ["undecodable Basic", "Basic !!!!"],
    ["Basic without a colon", `Basic ${Buffer.from(TOKENS.use).toString("base64")}`],
    ["Basic with an empty token", `Basic ${Buffer.from("harpoc:").toString("base64")}`],
    ["another scheme", `Negotiate ${TOKENS.use}`],
  ])("a malformed credential (%s) is 401 INVALID_TOKEN; nothing is verified", async (_t, value) => {
    const answer = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: [`Proxy-Authorization: ${value}`],
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toMatchObject({ error: ErrorCode.INVALID_TOKEN });
    expect(double.verifyToken).not.toHaveBeenCalled();
  });

  it("an expired token is 407 TOKEN_EXPIRED with the Basic and the Bearer challenge and no WWW-Authenticate; no row", async () => {
    const answer = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: [
        `Proxy-Authorization: Basic ${Buffer.from(`harpoc:${TOKENS.expired}`).toString("base64")}`,
      ],
      ca: CA.rootPem,
    });

    expectAbsent(answer.established + (answer.body ?? ""), TOKENS.expired);
    const lines = answer.established.split("\r\n");
    expect(lines[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
    expect(lines.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual([
      'proxy-authenticate: Basic realm="harpoc"',
      'proxy-authenticate: Bearer realm="harpoc"',
    ]);
    expect(lines.filter((line) => line.startsWith("www-authenticate: "))).toEqual([]);
    expect(lines).toContain("connection: close");
    expect(JSON.parse(answer.body ?? "")).toEqual({
      error: ErrorCode.TOKEN_EXPIRED,
      message: "Token expired",
    });
    expect(double.verifyToken).toHaveBeenCalledWith(TOKENS.expired);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
  });

  it.each([
    ["a revoked token", 401, TOKENS.revoked, ErrorCode.TOKEN_REVOKED],
    ["a sealed vault", 503, TOKENS.sealed, ErrorCode.VAULT_LOCKED],
  ])("%s is refused %i with the engine's code", async (_t, status, token, code) => {
    const answer = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: [`Proxy-Authorization: Basic ${Buffer.from(`harpoc:${token}`).toString("base64")}`],
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith(`HTTP/1.1 ${status} `)).toBe(true);
    expectAbsent(answer.established + (answer.body ?? ""), token);
    expect(JSON.parse(answer.body ?? "")).toMatchObject({ error: code });
  });

  it("a host outside the CA's hosts, with no spec for the caller, is 403 PROXY_CONNECT_DENIED naming host and port in the reason ca's words after one access.denied row, reported with reason ca; no leaf, no resolution", async () => {
    const answer = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: fields(),
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toEqual({
      error: ErrorCode.PROXY_CONNECT_DENIED,
      message:
        "CONNECT to evil.example:443 is outside the proxy CA's name constraints (harpoc proxy ca init --name-constraints <host>…)",
    });
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_CONNECT_DENIED,
        403,
        { operation: "CONNECT evil.example:443", ...AGENT_A, reason: "ca" },
      ],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
      "CONNECT evil.example:443",
      ErrorCode.PROXY_CONNECT_DENIED,
    );
    expect(double.resolveForProxy).not.toHaveBeenCalled();
  });

  it("a CONNECT without a token leaves no row", async () => {
    const answer = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: [],
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 407 ")).toBe(true);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
  });

  it("a CONNECT with no CA enrolled leaves no row", async () => {
    await proxy.close();
    await startProxy({ ca: undefined });

    const answer = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: fields(),
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 501 ")).toBe(true);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
  });

  it("a CONNECT under an expired CA leaves no row", async () => {
    await proxy.close();
    const shortLived = createCa({ permittedHosts: HOSTS, validityDays: 1 });
    await startProxy({
      ca: { certPem: shortLived.certPem, keyPem: shortLived.keyPem, hosts: HOSTS },
    });
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 2 * 86_400_000);

    const answer = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: shortLived.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 410 ")).toBe(true);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
  });

  it("a row that cannot be written answers 503, not 403", async () => {
    double.auditProxyRefusal.mockImplementation(() => {
      throw VaultError.vaultLocked();
    });

    const answer = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: fields(),
      ca: CA.rootPem,
    });

    expect(answer.established.startsWith("HTTP/1.1 503 ")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toEqual({
      error: ErrorCode.VAULT_LOCKED,
      message: "Vault is locked",
    });
    expect(errors.map((err) => err.code)).toEqual([ErrorCode.VAULT_LOCKED]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
  });

  it.each(["127.0.0.1", "127.0.0.1:0", "127.0.0.1:443/x"])(
    "not a CONNECT target (%s) is 400 INVALID_INPUT",
    async (authority) => {
      const answer = await openTunnel({ port, authority, fields: fields(), ca: CA.rootPem });

      expect(answer.established.startsWith("HTTP/1.1 400 Bad Request\r\n")).toBe(true);
      expect(JSON.parse(answer.body ?? "")).toEqual({
        error: ErrorCode.INVALID_INPUT,
        message: "Not a CONNECT target: send CONNECT <host>:<port>",
      });
    },
  );

  it("under the unconstrained fallback CA the stored hosts still bound CONNECT: an in-set leaf verifies under the fallback root, an out-of-set CONNECT is 403", async () => {
    await proxy.close();
    const fallback = createCa({ permittedHosts: [], unconstrained: true, validityDays: 7 });
    const stored = {
      certPem: fallback.certPem,
      keyPem: fallback.keyPem,
      hosts: ["localhost"],
      unconstrained: true,
    };
    await startProxy({ ca: stored });
    const tunnel = await openTunnel({
      port,
      authority: "localhost:443",
      fields: fields(),
      ca: fallback.rootPem,
    });
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    expect(tunnel.socket?.authorized).toBe(true);
    tunnel.socket?.destroy();

    const refused = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: fields(),
      ca: fallback.rootPem,
    });
    expect(refused.established.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(JSON.parse(refused.body ?? "")).toMatchObject({ error: ErrorCode.PROXY_CONNECT_DENIED });
  });

  it("a CA past its notAfter answers the authenticated CONNECT 410 CERT_EXPIRED with connection: close; no tunnel", async () => {
    await proxy.close();
    const shortLived = createCa({ permittedHosts: HOSTS, validityDays: 1 });
    await startProxy({
      ca: { certPem: shortLived.certPem, keyPem: shortLived.keyPem, hosts: HOSTS },
    });
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 2 * 86_400_000);

    const answer = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: shortLived.rootPem,
    });

    const lines = answer.established.split("\r\n");
    expect(lines[0]).toBe("HTTP/1.1 410 Gone");
    expect(lines).toContain("connection: close");
    expect(answer.socket).toBeUndefined();
    expect(JSON.parse(answer.body ?? "")).toMatchObject({ error: ErrorCode.CERT_EXPIRED });
    expect(reports).toEqual([
      [
        ErrorCode.CERT_EXPIRED,
        410,
        { operation: `CONNECT 127.0.0.1:${upstream.port}`, ...AGENT_A },
      ],
    ]);
    expect(double.resolveForProxy).not.toHaveBeenCalled();
  });

  it("onError receives the status a CONNECT refusal answered", async () => {
    const seen: [string, number][] = [];
    await proxy.close();
    await startProxy({
      onError: (err, answered) => seen.push([err.code, answered]),
    });

    await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: [],
      ca: CA.rootPem,
    });
    await openTunnel({
      port,
      authority: "evil.example:443",
      fields: fields(),
      ca: CA.rootPem,
    });

    expect(seen).toEqual([
      [ErrorCode.INVALID_TOKEN, 407],
      [ErrorCode.PROXY_CONNECT_DENIED, 403],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "agent-a", interface: "proxy" }),
      "CONNECT evil.example:443",
      ErrorCode.PROXY_CONNECT_DENIED,
    );
  });

  it("onError's report names a denied CONNECT's operation as parseConnectTarget admitted it, its caller and its reason; the 407 names nothing, the 400 its caller alone, a refusal whose row failed no reason", async () => {
    await proxy.close();
    await startProxy();
    const connectTo = (authority: string, lines: string[] = fields()) =>
      openTunnel({ port, authority, fields: lines, ca: CA.rootPem });

    await connectTo(`127.0.0.1:${upstream.port}`, []);
    await connectTo("127.0.0.1:0");
    await connectTo("EVIL.Example:0443");
    await connectTo("[2001:DB8::1]:443");
    double.auditProxyRefusal.mockImplementationOnce(() => {
      throw VaultError.vaultLocked();
    });
    await connectTo("other.example:443");

    expect(reports).toEqual([
      [ErrorCode.INVALID_TOKEN, 407, undefined],
      [ErrorCode.INVALID_INPUT, 400, { ...AGENT_A }],
      [
        ErrorCode.PROXY_CONNECT_DENIED,
        403,
        { operation: "CONNECT evil.example:443", ...AGENT_A, reason: "ca" },
      ],
      [
        ErrorCode.PROXY_CONNECT_DENIED,
        403,
        { operation: "CONNECT [2001:db8::1]:443", ...AGENT_A, reason: "ca" },
      ],
      [ErrorCode.VAULT_LOCKED, 503, { operation: "CONNECT other.example:443", ...AGENT_A }],
    ]);
  });

  it("a denied CONNECT's operation reaches onError cut at MAX_PROXY_REFUSAL_OPERATION_CHARS, after the budget's trip its charge spent, which names its caller and its limit and no operation", async () => {
    await proxy.close();
    await startProxy({ refusalBudget: new RefusalBudget(1) });
    const authority = `${"a".repeat(200)}.${"b".repeat(200)}.example:443`;

    const answer = await openTunnel({ port, authority, fields: fields(), ca: CA.rootPem });

    expect(answer.established.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(authority.length).toBeGreaterThan(MAX_PROXY_REFUSAL_OPERATION_CHARS);
    const operation = `CONNECT ${authority}`.slice(0, MAX_PROXY_REFUSAL_OPERATION_CHARS);
    expect(operation).toHaveLength(300);
    expect(reports).toEqual([
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429, { ...AGENT_A, limit: "refusals" }],
      [ErrorCode.PROXY_CONNECT_DENIED, 403, { operation, ...AGENT_A, reason: "ca" }],
    ]);
  });

  it("an onError hook that throws on a denied CONNECT's object changes no answer: the 403 is answered whole, its row written, and the next CONNECT served (review focus 1)", async () => {
    const handed: ProxyReported[] = [];
    await proxy.close();
    await startProxy({
      onError: (_err, _status, reported) => {
        if (reported === undefined) return;
        handed.push(reported);
        throw new Error("hook failed on the object");
      },
    });

    const refused = await openTunnel({
      port,
      authority: "evil.example:443",
      fields: fields(),
      ca: CA.rootPem,
    });
    const tunnel = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });

    expect(handed).toEqual([{ operation: "CONNECT evil.example:443", ...AGENT_A, reason: "ca" }]);
    expect(refused.established.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(JSON.parse(refused.body ?? "")).toMatchObject({
      error: ErrorCode.PROXY_CONNECT_DENIED,
    });
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    tunnel.socket?.destroy();
  });
});

describe("CONNECT — the TLS side and the lifecycle", () => {
  it("ALPN is http/1.1 alone: a client offering only h2 fails the handshake, the proxy keeps serving", async () => {
    await expect(
      openTunnel({
        port,
        authority: `127.0.0.1:${upstream.port}`,
        fields: fields(),
        ca: CA.rootPem,
        alpn: ["h2"],
      }),
    ).rejects.toMatchObject({ code: "ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL" });
    const reply = await viaTunnel(agentWith(), "/after", { authorization: "Bearer harpoc:gh-pat" });
    expect(reply.status).toBe(200);
  });

  it("a client that writes its TLS hello in the CONNECT's own write, before the 200: the handshake completes and the tunnel serves", async () => {
    const tunnel = await openEagerTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");

    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, line("/eager", true));

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/eager"]);
  });

  it("a client that resets the connection after the 200 leaves the proxy serving", async () => {
    await new Promise<void>((resolve, reject) => {
      const raw = connect(port, "127.0.0.1");
      raw.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => raw.destroy(new Error("timed out")));
      raw.once("error", reject);
      raw.once("data", () => {
        raw.resetAndDestroy();
        resolve();
      });
      raw.write(
        `CONNECT 127.0.0.1:${upstream.port} HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\n${fields()[0] as string}\r\n\r\n`,
      );
    });
    const reply = await viaTunnel(agentWith(), "/after", { authorization: "Bearer harpoc:gh-pat" });
    expect(reply.status).toBe(200);
  });

  it("a raw storage error during a CONNECT's token check is answered 500 and the daemon keeps serving", async () => {
    double.verifyToken.mockImplementationOnce(() => {
      throw new Error("injected storage failure");
    });

    const failed = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });

    const lines = failed.established.split("\r\n");
    expect(lines[0]).toBe("HTTP/1.1 500 Internal Server Error");
    expect(lines).toContain("connection: close");
    expect(failed.socket).toBeUndefined();
    expect(JSON.parse(failed.body ?? "")).toEqual({
      error: ErrorCode.INTERNAL_ERROR,
      message: "Internal proxy error",
    });
    expect(reports).toEqual([[ErrorCode.INTERNAL_ERROR, 500, undefined]]);

    const served = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });
    expect(served.established).toBe("HTTP/1.1 200 Connection Established");
    served.socket?.destroy();
  });

  it("close() ends an in-flight request inside a tunnel; its lease completes before close() resolves", async () => {
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("x".repeat(64));
    });
    const res = await request(`${upstream.origin}/stream`, {
      dispatcher: agentWith(),
      headers: { authorization: "Bearer harpoc:gh-pat" },
      headersTimeout: PROXY_CLIENT_TIMEOUT_MS,
    });
    res.body.on("error", () => undefined);

    await proxy.close();

    expect(res.statusCode).toBe(200);
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledWith({ status: 200, sanitized: false });
  });

  it("an idle tunnel does not hold close(): it is destroyed and close() resolves", async () => {
    const tunnel = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });
    const closed = new Promise<void>((resolve) => tunnel.socket?.once("close", () => resolve()));

    await proxy.close();
    await closed;

    expect(tunnel.socket?.destroyed).toBe(true);
  });

  it("a refused CONNECT whose client keeps its end open does not hold close() — a 501 without a CA, a 407 without a credential: both are destroyed and close() resolves", async () => {
    const bare = createEgressProxy({ engine: double.engine });
    const barePort = (await bare.listenTcp(0, "127.0.0.1")).port;
    const authority = `127.0.0.1:${upstream.port}`;
    const text = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`;
    const held = [await refusedHeldOpen(barePort, text), await refusedHeldOpen(port, text)];
    expect(held.map((each) => each.status)).toEqual([
      "HTTP/1.1 501 Not Implemented",
      "HTTP/1.1 407 Proxy Authentication Required",
    ]);

    let outcome: string;
    try {
      outcome = await Promise.race([
        Promise.all([bare.close(), proxy.close()]).then(() => "resolved"),
        new Promise<string>((resolve) => setTimeout(() => resolve("pending"), CLOSE_DEADLINE_MS)),
      ]);
    } finally {
      for (const each of held) each.socket.destroy();
      await bare.close();
    }

    expect(outcome).toBe("resolved");
  });

  it("a refused CONNECT whose client keeps its end open — a 501 without a CA, a 407 without a credential — is destroyed PROXY_REFUSED_CONNECT_LINGER_MS after its refusal and not before, and is gone from the sockets close() destroys", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const ended = vi.spyOn(Socket.prototype, "end");
    const bare = createEgressProxy({ engine: double.engine });
    const held: Socket[] = [];
    try {
      const barePort = (await bare.listenTcp(0, "127.0.0.1")).port;
      const authority = `127.0.0.1:${upstream.port}`;
      const text = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`;
      const answers = [await refusedHeldOpen(barePort, text), await refusedHeldOpen(port, text)];
      held.push(...answers.map((each) => each.socket));
      const sides = refusedSides(ended);
      expect(answers.map((each) => each.status)).toEqual([
        "HTTP/1.1 501 Not Implemented",
        "HTTP/1.1 407 Proxy Authentication Required",
      ]);
      expect(sides).toHaveLength(2);

      vi.advanceTimersByTime(PROXY_REFUSED_CONNECT_LINGER_MS - 1);
      expect(sides.map((side) => side.destroyed)).toEqual([false, false]);
      const sidesClosed = Promise.all(sides.map((side) => closeOf(side)));
      vi.advanceTimersByTime(1);
      expect(sides.map((side) => side.destroyed)).toEqual([true, true]);

      await sidesClosed;
      const destroyed = sides.map((side) => vi.spyOn(side, "destroy"));
      await Promise.all([bare.close(), proxy.close()]);
      expect(destroyed.map((spy) => spy.mock.calls.length)).toEqual([0, 0]);
    } finally {
      ended.mockRestore();
      for (const socket of held) socket.destroy();
      await bare.close();
    }
  });

  it.each<[string, (client: Socket) => Promise<void>]>([
    [
      "its client closes",
      async (client) => {
        client.destroy();
      },
    ],
    ["close() runs", () => proxy.close()],
  ])(
    "a refused CONNECT whose socket ends before the deadline because %s leaves no linger behind: its timer is cleared",
    async (_title, ending) => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const ended = vi.spyOn(Socket.prototype, "end");
      let client: Socket | undefined;
      try {
        const authority = `127.0.0.1:${upstream.port}`;
        const answer = await refusedHeldOpen(
          port,
          `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`,
        );
        client = answer.socket;
        const [side] = refusedSides(ended);
        expect(answer.status).toBe("HTTP/1.1 407 Proxy Authentication Required");
        expect(vi.getTimerCount()).toBe(1);

        vi.advanceTimersByTime(PROXY_REFUSED_CONNECT_LINGER_MS / 2);
        const sideClosed = closeOf(side as Socket);
        await ending(client);
        await sideClosed;

        expect(side?.destroyed).toBe(true);
        expect(vi.getTimerCount()).toBe(0);
      } finally {
        ended.mockRestore();
        client?.destroy();
      }
    },
  );

  it("an intercepted tunnel idle between requests lives to its own deadline: under tunnelTimeoutMs 10 000 a request 7 s after the first response is served on the same tunnel, and that response said Keep-Alive: timeout=10", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 10_000 });
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
    const socket = await tunnelToUpstream();
    const first = await responseInTunnel(socket, line("/first"));
    const servedAt = performance.now();
    let closedAfterMs: number | undefined;
    socket.once("close", () => {
      closedAfterMs = performance.now() - servedAt;
    });

    await new Promise((resolve) => setTimeout(resolve, 7_000));

    expect(closedAfterMs).toBeUndefined();
    const second = await exchangeInTunnel(socket, line("/second", true));
    expect(second.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/first", "/second"]);
    const head = first.slice(0, first.indexOf("\r\n\r\n"));
    expect(head.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(head).toMatch(/^keep-alive: timeout=10$/im);
  });

  it("a tunnel that stays silent after the handshake is destroyed once its own deadline, tunnelTimeoutMs, passes, and not before", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 2_000 });
    const connecting = Date.now();
    const tunnel = await openTunnel({
      port,
      authority: `127.0.0.1:${upstream.port}`,
      fields: fields(),
      ca: CA.rootPem,
    });
    const socket = tunnel.socket as TLSSocket;

    let closedAfterMs = 0;
    const closed = await new Promise<boolean>((resolve) => {
      const bound = setTimeout(() => resolve(false), 5_000);
      socket.once("close", () => {
        clearTimeout(bound);
        closedAfterMs = Date.now() - connecting;
        resolve(true);
      });
    });
    socket.destroy();

    expect(closed).toBe(true);
    expect(closedAfterMs).toBeGreaterThanOrEqual(1_500);
    expect(upstream.seen).toHaveLength(0);
  });

  it("the upstream budget is no tunnel's deadline: with timeoutMs 200 and no tunnelTimeoutMs a silent tunnel is still open after 600 ms and serves its next request", async () => {
    await proxy.close();
    await startProxy({ timeoutMs: 200 });
    const socket = await tunnelToUpstream();
    let closed = false;
    socket.once("close", () => {
      closed = true;
    });

    await new Promise<void>((resolve) => setTimeout(resolve, 600));

    expect(closed).toBe(false);
    const answer = await exchangeInTunnel(socket, line("/after-silence", true));
    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen).toHaveLength(1);
  });

  it("after a response a tunnel outlives what it advertises: under tunnelTimeoutMs 1 000 a request 3 500 ms after the first response is served 200 on the same tunnel, and each of the two responses said Keep-Alive: timeout=1", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });
    const socket = await tunnelToUpstream();
    const first = await responseInTunnel(socket, line("/first"));
    const servedAt = performance.now();
    let closedAfterMs: number | undefined;
    socket.once("close", () => {
      closedAfterMs = performance.now() - servedAt;
    });

    await new Promise((resolve) => setTimeout(resolve, 3_500));

    expect(closedAfterMs).toBeUndefined();
    const second = await responseInTunnel(socket, line("/second"));
    socket.destroy();
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/first", "/second"]);
    expect(framing(first + second)).toEqual([KEPT, KEPT]);
  });

  it("a tunnel left idle after a response is held tunnelTimeoutMs and PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS: under tunnelTimeoutMs 1 000 it is still open 5 500 ms after that response was read, and the proxy ends it within 10 000 ms", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });
    const socket = await tunnelToUpstream();
    await responseInTunnel(socket, line("/first"));
    const servedAt = performance.now();
    let ended = false;
    socket.once("end", () => {
      ended = true;
    });

    const closedAfterMs = await new Promise<number | undefined>((resolve) => {
      const bound = setTimeout(() => resolve(undefined), 10_000);
      socket.once("close", () => {
        clearTimeout(bound);
        resolve(performance.now() - servedAt);
      });
    });
    socket.destroy();

    expect(closedAfterMs).toBeGreaterThanOrEqual(5_500);
    expect(closedAfterMs).toBeLessThan(10_000);
    // Ended by the proxy: the client's own socket deadline closes it without an `end`.
    expect(ended).toBe(true);
  });

  it("a response that ends its tunnel — the tunnel's token revoked — says Connection: close and no Keep-Alive; the response before it said Keep-Alive: timeout=1", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });
    const verify = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
    double.verifyToken.mockImplementation((token) => {
      if (double.verifyToken.mock.calls.length > 2) throw VaultError.tokenRevoked();
      return verify(token);
    });

    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      line("/one") + line("/two") + line("/three", true),
    );

    expect(framing(answer)).toEqual([
      KEPT,
      { status: "HTTP/1.1 401 Unauthorized", fields: ["connection: close"], sized: true },
    ]);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/one"]);
  });

  it("a request sent with Connection: close inside a tunnel is answered Connection: close, without Keep-Alive", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });

    const answer = await exchangeInTunnel(await tunnelToUpstream(), line("/last", true));

    expect(framing(answer)).toEqual([
      { status: "HTTP/1.1 200 OK", fields: ["connection: close"], sized: false },
    ]);
  });

  it("an HTTP/1.0 request sent with Connection: keep-alive and relayed without a Content-Length is answered Connection: close, without Keep-Alive, and its tunnel closes", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });

    const answer = await exchangeInTunnel(await tunnelToUpstream(), http10("/relayed"));

    expect(framing(answer)).toEqual([
      { status: "HTTP/1.1 200 OK", fields: ["connection: close"], sized: false },
    ]);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/relayed"]);
  });

  it("an HTTP/1.0 request sent with Connection: keep-alive and refused with a Content-Length is answered without Keep-Alive, and its tunnel stays and serves a second request", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });

    const answer = await exchangeInTunnel(
      await tunnelToUpstream(),
      "GET https://example.com/ HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n" +
        line("/second", true),
    );

    expect(framing(answer)).toEqual([
      { status: "HTTP/1.1 400 Bad Request", fields: ["connection: keep-alive"], sized: true },
      { status: "HTTP/1.1 200 OK", fields: ["connection: close"], sized: false },
    ]);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/second"]);
  });

  it("a request in flight longer than tunnelTimeoutMs and the margin together, on a tunnel that served one before, is not cut under it: an upstream that answers after 7 000 ms is relayed 200, and a request 3 500 ms after that response is served on the same tunnel (review focus 2)", async () => {
    await proxy.close();
    await startProxy({ tunnelTimeoutMs: 1_000 });
    upstream.script((req, res) => {
      const answer = (): void => {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
      };
      if (req.url !== "/slow") {
        answer();
        return;
      }
      const held = setTimeout(answer, 7_000);
      res.once("close", () => clearTimeout(held));
    });
    const socket = await tunnelToUpstream();
    const first = await responseInTunnel(socket, line("/first"));
    const askedAt = performance.now();
    const slow = await responseInTunnel(socket, line("/slow"));
    const servedAt = performance.now();
    let closedAfterMs: number | undefined;
    socket.once("close", () => {
      closedAfterMs = performance.now() - servedAt;
    });

    await new Promise((resolve) => setTimeout(resolve, 3_500));

    expect(closedAfterMs).toBeUndefined();
    const last = await responseInTunnel(socket, line("/last"));
    socket.destroy();
    expect(servedAt - askedAt).toBeGreaterThan(1_000 + PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/first", "/slow", "/last"]);
    expect(framing(first + slow + last)).toEqual([KEPT, KEPT, KEPT]);
  });

  it("a tunnelled request whose upstream holds its head past timeoutMs gets the upstream budget's 502, not a cut tunnel", async () => {
    await proxy.close();
    await startProxy({ timeoutMs: 200 });
    upstream.script((_req, res) => {
      const held = setTimeout(() => res.end(), 2_000);
      res.once("close", () => clearTimeout(held));
    });

    const answer = await exchangeInTunnel(await tunnelToUpstream(), line("/slow", true));

    expect(answer.startsWith("HTTP/1.1 502 ")).toBe(true);
    expect(answer).toContain(`"error":"${ErrorCode.PROXY_UPSTREAM_FAILED}"`);
    expect(upstream.seen).toHaveLength(1);
  });
});
