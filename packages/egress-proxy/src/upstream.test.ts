import { once } from "node:events";
import { createServer } from "node:https";
import type { Server } from "node:https";
import { connect, createServer as createTcpServer } from "node:net";
import type { AddressInfo } from "node:net";
import { text } from "node:stream/consumers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Agent } from "undici";
import {
  failureClass,
  forwardUpstream,
  judgedTarget,
  mapLocation,
  parseTarget,
  redactText,
  relayResponseHeaders,
  upstreamRequestHeaders,
} from "./upstream.js";
import type { ParsedTarget } from "./upstream.js";
import { SECRET_VALUE } from "./__fixtures__/engine-double.js";
import { HOSTNAME_CERT_PEM, HOSTNAME_KEY_PEM, deadPort } from "./__fixtures__/upstream-server.js";
import { expectAbsent } from "@harpoc/test-utils";

const needle = (text: string): Uint8Array => new Uint8Array(Buffer.from(text));
const PLAIN_VALUE = "VALUE";
const LONGER_VALUE = "VALUEX";
/** A credential that holds `, `: split there across two lines of one field, neither line holds it. */
const COMMA_VALUE = "pa55, w0rd-split-9f3c";
const USERINFO_PASSWORD = "pw";

/** A field's lines as a client that joins them with `, ` reads the field. */
const asJoined = (value: string | string[] | undefined): string => [value ?? []].flat().join(", ");

function target(requestUrl: string): ParsedTarget {
  const parsed = parseTarget(requestUrl);
  if (!parsed.ok) throw new Error(`refused: ${requestUrl}`);
  return parsed.target;
}

describe("parseTarget", () => {
  it.each([
    ["/api.github.com/user?x=1", "https://api.github.com/user?x=1", "path", undefined],
    ["/api.github.com", "https://api.github.com/", "path", undefined],
    ["/api.github.com?x=1", "https://api.github.com/?x=1", "path", undefined],
    ["/api.github.com:8443/a", "https://api.github.com:8443/a", "path", undefined],
    ["/api.github.com:443/a", "https://api.github.com/a", "path", undefined],
    ["/[::1]:8443/a", "https://[::1]:8443/a", "path", "http://[::1]:8443/a"],
    [
      "/api.github.com//evil.example/x",
      "https://api.github.com//evil.example/x",
      "path",
      undefined,
    ],
    ["http://api.github.com/user", "https://api.github.com/user", "absolute-http", undefined],
    ["http://api.github.com:80/user", "https://api.github.com/user", "absolute-http", undefined],
    [
      "http://api.github.com:8443/user",
      "https://api.github.com:8443/user",
      "absolute-http",
      undefined,
    ],
    [
      "https://api.github.com/user?x=1",
      "https://api.github.com/user?x=1",
      "absolute-https",
      undefined,
    ],
    [
      "/127.0.0.1:9000/x?y=1",
      "https://127.0.0.1:9000/x?y=1",
      "path",
      "http://127.0.0.1:9000/x?y=1",
    ],
    ["/127.0.0.1/x", "https://127.0.0.1/x", "path", "http://127.0.0.1/x"],
    ["/127.0.0.1:80/x", "https://127.0.0.1:80/x", "path", "http://127.0.0.1/x"],
    ["/127.0.0.1:443/x", "https://127.0.0.1/x", "path", "http://127.0.0.1:443/x"],
    ["/127.1:9000/x", "https://127.0.0.1:9000/x", "path", "http://127.0.0.1:9000/x"],
    [
      "http://127.0.0.1:9000/x",
      "https://127.0.0.1:9000/x",
      "absolute-http",
      "http://127.0.0.1:9000/x",
    ],
    ["http://127.0.0.1:80/x", "https://127.0.0.1/x", "absolute-http", "http://127.0.0.1/x"],
    ["/localhost:9000/x", "https://localhost:9000/x", "path", undefined],
    ["/127.0.0.2:9000/x", "https://127.0.0.2:9000/x", "path", undefined],
    ["/[::ffff:127.0.0.1]:9000/x", "https://[::ffff:7f00:1]:9000/x", "path", undefined],
    ["https://127.0.0.1:9000/x", "https://127.0.0.1:9000/x", "absolute-https", undefined],
  ])("%s → %s (%s)", (requestUrl, url, form, plain) => {
    expect(parseTarget(requestUrl)).toEqual({
      ok: true,
      target: {
        url: new URL(url),
        form,
        ...(plain === undefined ? {} : { plain: new URL(plain) }),
      },
    });
  });

  it.each([
    ["an empty target", ""],
    ["no host segment", "/"],
    ["an empty host segment", "//api.github.com/x"],
    ["userinfo in the host segment", "/a@b.example/x"],
    ["a space in the host segment", "/a b/x"],
    ["a port out of range", "/api.github.com:99999/x"],
    ["the asterisk form", "*"],
    ["a scheme other than http(s)", "ftp://api.github.com/x"],
    ["credentials in an absolute URI", `http://user:${USERINFO_PASSWORD}@api.github.com/x`],
  ])("refuses %s", (_label, requestUrl) => {
    expect(parseTarget(requestUrl)).toEqual({
      ok: false,
      message:
        "Not a proxy request target: send http://<proxy>/<host>[:<port>]/<path> or an absolute http:// or https:// URI",
    });
  });
});

describe("judgedTarget", () => {
  it("names the TLS reading, a plain reading's origin and a path placement's prefix, no other placement's", () => {
    const tls = target("https://api.example.com/v1/x?q=1");
    expect(judgedTarget("POST", tls, { type: "path", prefix: "" })).toStrictEqual({
      method: "POST",
      origin: "https://api.example.com",
      path: "/v1/x",
      pathPrefix: "",
    });
    expect(judgedTarget("POST", tls, { type: "query", query_param: "key" })).toStrictEqual({
      method: "POST",
      origin: "https://api.example.com",
      path: "/v1/x",
    });
    expect(judgedTarget("POST", tls, undefined)).toStrictEqual({
      method: "POST",
      origin: "https://api.example.com",
      path: "/v1/x",
    });
    expect(judgedTarget("GET", target("/127.0.0.1:8080/a?b=1"), undefined)).toStrictEqual({
      method: "GET",
      origin: "https://127.0.0.1:8080",
      path: "/a",
      plainOrigin: "http://127.0.0.1:8080",
    });
  });
});

describe("upstreamRequestHeaders", () => {
  it("removes the hop-by-hop fields, the proxy's credential, Host, Expect and every Connection option", () => {
    expect(
      upstreamRequestHeaders({
        connection: "keep-alive, X-Hop",
        "x-hop": "1",
        "keep-alive": "timeout=5",
        "proxy-connection": "Keep-Alive",
        "proxy-authorization": "Bearer t",
        te: "trailers",
        trailer: "x",
        "transfer-encoding": "chunked",
        upgrade: "h2c",
        expect: "100-continue",
        host: "127.0.0.1:3128",
        authorization: "Bearer harpoc:gh-pat",
        "accept-encoding": "gzip",
        "set-cookie": ["a=1", "b=2"],
      }),
    ).toEqual({
      authorization: "Bearer harpoc:gh-pat",
      "accept-encoding": "gzip",
      "set-cookie": ["a=1", "b=2"],
    });
  });
});

describe("redactText", () => {
  it("replaces every occurrence, the leftmost longest needle first", () => {
    const redacted = redactText(
      "a-VALUE-b-VALUEX",
      [needle(PLAIN_VALUE), needle(LONGER_VALUE)],
      "utf8",
    );
    expectAbsent(JSON.stringify(redacted), PLAIN_VALUE);
    expectAbsent(JSON.stringify(redacted), LONGER_VALUE);
    expect(redacted).toEqual({
      text: "a-[REDACTED]-b-[REDACTED]",
      changed: true,
    });
  });

  it("matches a UTF-8 value inside a latin1-decoded header value", () => {
    const value = "pässwört";
    const header = Buffer.from(`token=${value}`, "utf8").toString("latin1");
    expect(redactText(header, [needle(value)], "latin1")).toEqual({
      text: "token=[REDACTED]",
      changed: true,
    });
  });

  it("leaves text without a needle unchanged and reports no change", () => {
    expect(redactText("nothing here", [needle("VALUE"), new Uint8Array()], "utf8")).toEqual({
      text: "nothing here",
      changed: false,
    });
  });
});

describe("mapLocation", () => {
  const path = target("/api.github.com/repos/a/b");
  const absHttp = target("http://api.github.com/repos/a/b");
  const absHttps = target("https://api.github.com/repos/a/b");
  const pathWithQuery = target("/api.github.com/q?token=harpoc:gh-pat&x=1");
  const plain80: ParsedTarget = { url: new URL("http://127.0.0.1/x"), form: "path" };
  const plainV6: ParsedTarget = { url: new URL("http://[::1]/x"), form: "path" };
  const plain9000: ParsedTarget = { url: new URL("http://127.0.0.1:9000/x"), form: "path" };

  it.each([
    [path, "https://api.github.com/repos/c/d", "/api.github.com/repos/c/d"],
    [path, "https://other.example/x?y=1", "/other.example/x?y=1"],
    [path, "/login?next=1", "/api.github.com/login?next=1"],
    [path, "https://objects.example:8443/o?x=1#frag", "/objects.example:8443/o?x=1"],
    [path, "http://plain.example/x", "/plain.example/x"],
    [path, "mailto:a@b.example", "mailto:a@b.example"],
    [absHttp, "https://other.example/x?y=1", "https://other.example/x?y=1"],
    [absHttp, "/login", "/login"],
    [absHttps, "https://other.example/x?y=1", "https://other.example/x?y=1"],
    [pathWithQuery, "", "/api.github.com/q?token=harpoc:gh-pat&x=1"],
    [pathWithQuery, "#frag", "/api.github.com/q?token=harpoc:gh-pat&x=1"],
    [plain80, "/y", "/127.0.0.1:80/y"],
    [plain80, "http://127.0.0.1/z?q=1", "/127.0.0.1:80/z?q=1"],
    [plainV6, "/y", "/[::1]:80/y"],
    [plain9000, "/y", "/127.0.0.1:9000/y"],
    [plain80, "http://other.example/y", "/other.example/y"],
    [plain80, "https://127.0.0.1/y", "/127.0.0.1/y"],
    [path, "http://127.0.0.1/y", "/127.0.0.1/y"],
  ])("maps the Location of row %#", (from, location, mapped) => {
    expect(mapLocation(location, from)).toBe(mapped);
  });
});

describe("relayResponseHeaders", () => {
  const path = target("/api.github.com/user");
  const upstreamHeaders = {
    connection: "keep-alive, x-hop",
    "x-hop": "1",
    "keep-alive": "timeout=5",
    "transfer-encoding": "chunked",
    trailer: "x",
    "proxy-authenticate": 'Basic realm="upstream"',
    "content-length": "42",
    "content-type": "text/plain",
    "set-cookie": ["a=VALUE", "b=2"],
    location: "https://api.github.com/cb?code=VALUE",
  };

  it("brokered: drops the hop-by-hop fields and Content-Length, redacts every value, maps Location", () => {
    const relayed = relayResponseHeaders(upstreamHeaders, path, [needle(PLAIN_VALUE)]);
    expectAbsent(JSON.stringify(relayed), PLAIN_VALUE);
    expect(relayed).toEqual({
      headers: {
        "content-type": "text/plain",
        "set-cookie": ["a=[REDACTED]", "b=2"],
        location: "/api.github.com/cb?code=[REDACTED]",
      },
      changed: true,
    });
  });

  it("brokered on an absolute-form request: Location as sent, its value redacted", () => {
    const absolute = target("http://api.github.com/user");
    const relayed = relayResponseHeaders(
      { location: "https://other.example/cb?code=VALUE" },
      absolute,
      [needle(PLAIN_VALUE)],
    );
    expectAbsent(JSON.stringify(relayed), PLAIN_VALUE);
    expect(relayed).toEqual({
      headers: { location: "https://other.example/cb?code=[REDACTED]" },
      changed: true,
    });
  });

  it("brokered: a Location the target's own query fills in is redacted after the mapping", () => {
    const swapped: ParsedTarget = {
      ...target("/127.0.0.1:4443/q?token=harpoc:gh-pat&x=1"),
      url: new URL(`https://127.0.0.1:4443/q?token=${SECRET_VALUE}&x=1`),
    };
    const relayed = relayResponseHeaders({ location: "" }, swapped, [needle(SECRET_VALUE)]);
    expectAbsent(JSON.stringify(relayed), SECRET_VALUE);
    expect(relayed).toEqual({
      headers: { location: "/127.0.0.1:4443/q?token=[REDACTED]&x=1" },
      changed: true,
    });
  });

  it("brokered: a Location value is redacted before the mapping can re-encode it", () => {
    expect(
      relayResponseHeaders({ location: "https://other.example/cb?code=VAL UE" }, path, [
        needle("VAL UE"),
      ]),
    ).toEqual({ headers: { location: "/other.example/cb?code=[REDACTED]" }, changed: true });
  });

  it("brokered: a value holding `, ` split across two lines of one field leaves as one redacted line", () => {
    const relayed = relayResponseHeaders(
      {
        "x-echo": `Bearer ${COMMA_VALUE}`.split(", "),
        "x-three": ["a", ...COMMA_VALUE.split(", ")],
      },
      path,
      [needle(COMMA_VALUE)],
    );
    expectAbsent(asJoined(relayed.headers["x-echo"]), COMMA_VALUE, "x-echo as a client joins it");
    expectAbsent(asJoined(relayed.headers["x-three"]), COMMA_VALUE, "x-three as a client joins it");
    expect(relayed).toEqual({
      headers: { "x-echo": "Bearer [REDACTED]", "x-three": "a, [REDACTED]" },
      changed: true,
    });
  });

  it("brokered: lines whose join holds no needle stay apart, one redacted within itself included", () => {
    const relayed = relayResponseHeaders(
      {
        "set-cookie": [`a=${PLAIN_VALUE}`, "b=2"],
        "x-scope": ["core", "search"],
        "x-one": [PLAIN_VALUE],
      },
      path,
      [needle(PLAIN_VALUE)],
    );
    expectAbsent(JSON.stringify(relayed), PLAIN_VALUE);
    expect(relayed).toEqual({
      headers: {
        "set-cookie": ["a=[REDACTED]", "b=2"],
        "x-scope": ["core", "search"],
        "x-one": ["[REDACTED]"],
      },
      changed: true,
    });
    expect(
      relayResponseHeaders({ "x-scope": ["core", "search"] }, path, [needle(PLAIN_VALUE)]),
    ).toEqual({ headers: { "x-scope": ["core", "search"] }, changed: false });
  });

  it("pass-through: keeps Content-Length and every value as sent", () => {
    expect(relayResponseHeaders(upstreamHeaders, path, null)).toEqual({
      headers: {
        "content-length": "42",
        "content-type": "text/plain",
        "set-cookie": ["a=VALUE", "b=2"],
        location: "/api.github.com/cb?code=VALUE",
      },
      changed: false,
    });
  });
});

describe("forwardUpstream", () => {
  // The certificate names fixture.example.com only: the request verifies a
  // real hostname, so it can only succeed through the pinned lookup (no DNS).
  let server: Server;
  let serverPort: number;
  const seenHosts: string[] = [];

  beforeAll(async () => {
    server = createServer({ cert: HOSTNAME_CERT_PEM, key: HOSTNAME_KEY_PEM }, (req, res) => {
      seenHosts.push(req.headers.host ?? "");
      res.end("pinned");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    serverPort = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  });

  const budgets = { timeoutMs: 5_000, bodyIdleTimeoutMs: 5_000 };

  it("connects a hostname to the pinned address, verifies it under caPem, and the dispatcher is gone after release", async () => {
    const dispatchers = new Set<Agent>();
    const response = await forwardUpstream({
      url: new URL(`https://fixture.example.com:${serverPort}/x`),
      method: "GET",
      headers: {},
      body: null,
      pqKeyExchange: false,
      resolvedAddresses: ["127.0.0.1"],
      caPem: HOSTNAME_CERT_PEM,
      dispatchers,
      ...budgets,
    });
    expect(response.statusCode).toBe(200);
    expect(await text(response.body)).toBe("pinned");
    expect(seenHosts.at(-1)).toBe(`fixture.example.com:${serverPort}`);
    expect(dispatchers.size).toBe(1);
    await response.release();
    expect(dispatchers.size).toBe(0);
  });

  it("a refused connect rejects and leaves no dispatcher behind", async () => {
    const dispatchers = new Set<Agent>();
    const dead = await deadPort();
    let thrown: unknown;
    try {
      await forwardUpstream({
        url: new URL(`https://127.0.0.1:${dead}/x`),
        method: "GET",
        headers: {},
        body: null,
        pqKeyExchange: false,
        dispatchers,
        ...budgets,
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toMatchObject({ code: "ECONNREFUSED" });
    expect(dispatchers.size).toBe(0);
  });

  it("a server that takes the connection and never answers the TLS hello is given up at the connect budget", async () => {
    const dispatchers = new Set<Agent>();
    const silent = createTcpServer((socket) => socket.on("error", () => undefined));
    await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", resolve));
    const started = performance.now();
    let thrown: unknown;
    try {
      await forwardUpstream({
        url: new URL(`https://127.0.0.1:${(silent.address() as AddressInfo).port}/x`),
        method: "GET",
        headers: {},
        body: null,
        pqKeyExchange: false,
        dispatchers,
        ...budgets,
        timeoutMs: 300,
      });
    } catch (err) {
      thrown = err;
    } finally {
      silent.close();
    }
    // undici's own connect timeout, which a dropped budget leaves in force, is 10 s.
    expect(performance.now() - started).toBeLessThan(5_000);
    expect(failureClass(thrown)).toBe("timeout");
    expect(dispatchers.size).toBe(0);
  });
});

describe("deadPort", () => {
  it("refuses a connect ECONNREFUSED", async () => {
    const client = connect(await deadPort(), "127.0.0.1");
    try {
      await expect(once(client, "connect")).rejects.toMatchObject({ code: "ECONNREFUSED" });
    } finally {
      client.destroy();
    }
  });

  it.skipIf(process.platform === "darwin")(
    "holds its port off macOS, whose bind gives a listener a port only a connected socket holds: a listen on every address of it is refused EADDRINUSE",
    async () => {
      const dead = await deadPort();
      const taker = createTcpServer();
      try {
        taker.listen(dead, "0.0.0.0");
        await expect(once(taker, "listening")).rejects.toMatchObject({ code: "EADDRINUSE" });
      } finally {
        taker.close();
      }
    },
  );
});

describe("failureClass", () => {
  it.each([
    ["refused", ["ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH"]],
    [
      "timeout",
      ["UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "ETIMEDOUT"],
    ],
    [
      "tls",
      [
        "DEPTH_ZERO_SELF_SIGNED_CERT",
        "SELF_SIGNED_CERT_IN_CHAIN",
        "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
        "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
        "CERT_HAS_EXPIRED",
        "ERR_TLS_CERT_ALTNAME_INVALID",
        "EPROTO",
        "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
        "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
        "ERR_SSL_UNSUPPORTED_PROTOCOL",
      ],
    ],
  ])(
    "names the %s class by the error's code alone; an unknown or absent code is undefined",
    (reason, codes) => {
      for (const code of codes) {
        expect(failureClass(Object.assign(new Error("upstream failed"), { code }))).toBe(reason);
      }
      const text = codes.join(" ");
      expect(failureClass(Object.assign(new Error(text), { code: "E_UNLISTED" }))).toBeUndefined();
      expect(failureClass(new Error(text))).toBeUndefined();
      expect(failureClass(null)).toBeUndefined();
      expect(failureClass(undefined)).toBeUndefined();
    },
  );
});
