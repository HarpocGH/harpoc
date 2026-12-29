import type { OutgoingHttpHeaders } from "node:http";
import { format } from "node:util";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ProxyAgent, request } from "undici";
import { createCa } from "@harpoc/cert-manager";
import { ErrorCode } from "@harpoc/shared";
import type { VaultError } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, ProxyReported, ProxyServed } from "./proxy.js";
import { createRedactingTransform, redactBytes } from "./redact.js";
import {
  SECRET_VALUE,
  TOKENS,
  engineDouble,
  outcomes,
  recordingLease,
} from "./__fixtures__/engine-double.js";
import type { EngineDouble, RecordingLease } from "./__fixtures__/engine-double.js";
import {
  PROXY_CLIENT_TIMEOUT_MS,
  inTime,
  proxyRequest,
  proxyStream,
} from "./__fixtures__/proxy-client.js";
import type { ProxyReply } from "./__fixtures__/proxy-client.js";
import {
  FIXTURE_CA_PEM,
  UPSTREAM_TLS,
  deadPort,
  holdResponse,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

/** The proxy's redactor, of the body and of one value: the real one unless a row hands its own. */
vi.mock("./redact.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./redact.js")>();
  return {
    ...actual,
    createRedactingTransform: vi.fn(actual.createRedactingTransform),
    redactBytes: vi.fn(actual.redactBytes),
  };
});

const realRedact = await vi.importActual<typeof import("./redact.js")>("./redact.js");

const MARKER = "[REDACTED]";
const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
/** The proxy signs with the intermediate and serves it after each leaf; the clients trust the root alone. */
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };

/** A policy's `kept_response_headers` as the rows' leases carry them. */
const ENTRIES = ["x-ratelimit-*", "retry-after", "x-echo"];
/** A kept value no other text of a row spells: the absence checks look for it. */
const KEPT_VALUE = "4999-kept-c0ffee";
const RATE_HEADERS = { "x-ratelimit-limit": "5000", "x-ratelimit-remaining": KEPT_VALUE };
/** What the entries keep of an answer carrying `RATE_HEADERS` and the echo of a Bearer placement. */
const KEPT = { ...RATE_HEADERS, "x-echo": `Bearer ${MARKER}` };
/** A credential that holds `, `: an upstream can echo it split across two field lines, neither of which holds it. */
const COMMA_VALUE = "pa55, w0rd-kept-xyz";
/** Two field lines of one name joined: the relay's pass over the join finds no needle and leaves them apart, the pick's keeps it. */
const JOINED_SCOPE = "core, search";
/** A held answer's fields: the credential echoed in a named header, and a named field its `Connection` lists, which the relay drops. */
const HELD_FIELDS = {
  "content-type": "text/plain",
  ...RATE_HEADERS,
  "x-echo": `Bearer ${SECRET_VALUE}`,
  connection: "x-ratelimit-hop",
  "x-ratelimit-hop": "dropped by the relay",
};
const BROKERED = {
  "proxy-authorization": `Bearer ${TOKENS.use}`,
  authorization: "Bearer harpoc:gh-pat",
};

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
  vi.mocked(createRedactingTransform).mockReset();
  vi.mocked(redactBytes).mockReset();
});

/** The upstream answers `status` with `fields` and a body, echoing the request's `Authorization` as `x-echo`. */
function answer(status: number, fields: OutgoingHttpHeaders = RATE_HEADERS): void {
  upstream.script((req, res) => {
    res.writeHead(status, {
      "content-type": "text/plain",
      ...fields,
      "x-echo": req.headers.authorization ?? "",
    });
    res.end("ok");
  });
}

/** The next `resolveForProxy` hands a recording lease of `value` carrying `entries`; `completed` settles at its first `complete`. */
function leaseWith(
  entries: readonly string[],
  value: string = SECRET_VALUE,
): {
  lease: RecordingLease;
  completed: Promise<void>;
} {
  const lease = recordingLease(value, FIXTURE_CA_PEM, false, entries);
  double.resolveForProxy.mockResolvedValueOnce(lease);
  const completed = new Promise<void>((resolve) => {
    lease.complete.mockImplementation(() => resolve());
  });
  return { lease, completed };
}

/** The `headers` of the outcome the lease was first completed with. */
function keptOf(lease: RecordingLease): Readonly<Record<string, string>> | undefined {
  const outcome = lease.complete.mock.calls[0]?.[0];
  return outcome !== undefined && "headers" in outcome ? outcome.headers : undefined;
}

interface Reply {
  status: number;
  headers: Record<string, string | string[] | undefined>;
}

/** The base-URL form on the TCP listener. */
function viaPath(): Promise<ProxyReply> {
  return proxyRequest({ port, path: `/127.0.0.1:${upstream.port}/user`, headers: BROKERED });
}

/** The absolute form, as an `HTTP_PROXY` client writes it. */
function viaAbsolute(): Promise<Reply> {
  return proxyRequest({ port, path: `http://127.0.0.1:${upstream.port}/user`, headers: BROKERED });
}

/** An intercepted tunnel: undici's ProxyAgent, its CONNECT carrying the token, the leaf verified against the CA. */
async function viaTunnel(): Promise<Reply> {
  const agent = new ProxyAgent({
    uri: `http://127.0.0.1:${port}`,
    token: `Bearer ${TOKENS.use}`,
    requestTls: { ca: CA.rootPem },
  });
  agents.push(agent);
  const res = await request(`${upstream.origin}/user`, {
    dispatcher: agent,
    headers: { authorization: BROKERED.authorization },
    headersTimeout: PROXY_CLIENT_TIMEOUT_MS,
  });
  await res.body.text();
  return { status: res.statusCode, headers: res.headers };
}

/** Each kept name's value as the client read it. */
function asRead(reply: Reply, kept: Record<string, string>): Record<string, unknown> {
  return Object.fromEntries(Object.keys(kept).map((name) => [name, reply.headers[name]]));
}

describe("a brokered answer's named headers reach the lease's outcome as the client got them", () => {
  it.each([
    ["the base-URL form", viaPath],
    ["the absolute form", viaAbsolute],
    ["an intercepted tunnel", viaTunnel],
  ])(
    "%s: a named header the upstream echoed the credential in is kept redacted, the other named ones as sent, a field no entry names left out",
    async (_form, via) => {
      const { lease, completed } = leaseWith(ENTRIES);
      answer(200, { ...RATE_HEADERS, "x-other": "unnamed" });

      const reply = await via();
      await inTime(completed, "the lease was not completed");

      expectAbsent(keptOf(lease)?.["x-echo"], SECRET_VALUE, "the kept x-echo");
      expectAbsent(reply.headers["x-echo"], SECRET_VALUE, "the client's x-echo");
      expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
      expect(reply.status).toBe(200);
      expect(outcomes(lease)).toEqual([
        { status: 200, sanitized: true, tls: UPSTREAM_TLS, headers: KEPT },
      ]);
      expect(asRead(reply, KEPT)).toEqual(KEPT);
      expect(reply.headers["x-other"]).toBe("unnamed");
    },
  );

  it.each([
    [429, { ...RATE_HEADERS, "retry-after": "30" }],
    [500, RATE_HEADERS],
    [304, RATE_HEADERS],
  ])("an answer of status %i carries its named headers", async (status, fields) => {
    const { lease, completed } = leaseWith(ENTRIES);
    answer(status, fields);

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");

    expectAbsent(keptOf(lease)?.["x-echo"], SECRET_VALUE, "the kept x-echo");
    const kept = { ...fields, "x-echo": `Bearer ${MARKER}` };
    expect(reply.status).toBe(status);
    expect(outcomes(lease)).toEqual([
      { status, sanitized: true, tls: UPSTREAM_TLS, headers: kept },
    ]);
    expect(asRead(reply, kept)).toEqual(kept);
  });

  it("a body the upstream cuts after its head carries them beside its error: the credential echoed in a header kept redacted, a named field the relay drops not kept", async () => {
    const { lease, completed } = leaseWith(ENTRIES);
    const upstreamSide = holdResponse(
      upstream,
      HELD_FIELDS,
      (req) => `${req.headers.authorization ?? ""}\n`,
    );

    const reply = await proxyStream(
      { port, path: `/127.0.0.1:${upstream.port}/stream`, headers: BROKERED },
      () => upstreamSide.cut(),
    );
    await inTime(completed, "the lease was not completed");

    expectAbsent(keptOf(lease)?.["x-echo"], SECRET_VALUE, "the kept x-echo");
    expectAbsent(reply.body, SECRET_VALUE, "the client's bytes");
    expect(reply.body).toBe(`Bearer ${MARKER}\n`);
    expect(reply.complete).toBe(false);
    expect(reply.headers["x-ratelimit-hop"]).toBeUndefined();
    expect(outcomes(lease)).toEqual([
      {
        status: 200,
        error: ErrorCode.PROXY_UPSTREAM_FAILED,
        sanitized: true,
        tls: UPSTREAM_TLS,
        headers: KEPT,
      },
    ]);
    expect(asRead(reply, KEPT)).toEqual(KEPT);
  });

  it("a body whose redaction fails after its head carries them beside its error: the credential echoed in a header kept redacted, a named field the relay drops not kept", async () => {
    const { lease, completed } = leaseWith(ENTRIES);
    vi.mocked(createRedactingTransform).mockImplementationOnce((values) => {
      const transform = realRedact.createRedactingTransform(values);
      transform._flush = (callback) => callback(new Error("planted redactor fault"));
      return transform;
    });
    const upstreamSide = holdResponse(upstream, HELD_FIELDS, () => "data: one\n\ndata: tail");

    const reply = await proxyStream(
      { port, path: `/127.0.0.1:${upstream.port}/stream`, headers: BROKERED },
      () => upstreamSide.end(),
    );
    await inTime(completed, "the lease was not completed");

    expectAbsent(keptOf(lease)?.["x-echo"], SECRET_VALUE, "the kept x-echo");
    expect(reply.body).toBe("data: one\n\n");
    expect(reply.complete).toBe(false);
    expect(reply.headers["x-ratelimit-hop"]).toBeUndefined();
    expect(outcomes(lease)).toEqual([
      {
        status: 200,
        error: ErrorCode.INTERNAL_ERROR,
        sanitized: true,
        tls: UPSTREAM_TLS,
        headers: KEPT,
      },
    ]);
    expect(asRead(reply, KEPT)).toEqual(KEPT);
  });

  it("several field lines of one name holding no needle are kept joined and unchanged, as the client reads them", async () => {
    const { lease, completed } = leaseWith(ENTRIES);
    answer(200, { "x-ratelimit-scope": ["core", "search"] });

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");

    expect(keptOf(lease)?.["x-ratelimit-scope"]).toBe(JOINED_SCOPE);
    expect(reply.headers["x-ratelimit-scope"]).toBe(JOINED_SCOPE);
  });

  it("a credential holding `, ` that the upstream echoes split across two field lines of a named header reaches the client as one redacted line and is kept redacted, its row sanitized", async () => {
    const { lease, completed } = leaseWith(["x-echo"], COMMA_VALUE);
    upstream.script((req, res) => {
      res.writeHead(200, {
        "content-type": "text/plain",
        "x-echo": (req.headers.authorization ?? "").split(", "),
      });
      res.end("ok");
    });

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");

    expectAbsent(keptOf(lease)?.["x-echo"], COMMA_VALUE, "the kept x-echo");
    expectAbsent(reply.headers["x-echo"], COMMA_VALUE, "the client's x-echo");
    expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${COMMA_VALUE}`);
    expect(reply.raw.split("\n").filter((line) => line.startsWith("x-echo:"))).toEqual([
      `x-echo: Bearer ${MARKER}`,
    ]);
    expect(outcomes(lease)).toEqual([
      {
        status: 200,
        sanitized: true,
        tls: UPSTREAM_TLS,
        headers: { "x-echo": `Bearer ${MARKER}` },
      },
    ]);
  });

  it("a pick whose second redaction throws keeps nothing: the lease completes with the answer the client got, onServed hears it, onError hears nothing", async () => {
    const { lease, completed } = leaseWith(ENTRIES);
    // The relay redacts the lines' join first: the pick's pass over it is the second.
    let joins = 0;
    vi.mocked(redactBytes).mockImplementation((input, values) => {
      if (Buffer.from(input).toString("latin1") === JOINED_SCOPE && (joins += 1) === 2) {
        throw new Error("planted second-pass fault");
      }
      return realRedact.redactBytes(input, values);
    });
    answer(200, { ...RATE_HEADERS, "x-ratelimit-scope": ["core", "search"] });

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");
    await proxy.close();

    expect(reply.status).toBe(200);
    expect(reply.body).toBe("ok");
    expect(joins).toBe(2);
    const [outcome] = outcomes(lease);
    expect(outcomes(lease)).toEqual([{ status: 200, sanitized: true, tls: UPSTREAM_TLS }]);
    expect("headers" in (outcome as object)).toBe(false);
    expect(served).toEqual([
      {
        method: "GET",
        target: upstream.origin,
        status: 200,
        principal: "agent-a",
        handle: "secret://gh-pat",
        tokenless: false,
      },
    ]);
    expect(reports).toEqual([]);
  });

  it("a header never kept is not kept under a `*` entry, though relayed: Set-Cookie under set-*, a mapped Location under loc*", async () => {
    const { lease, completed } = leaseWith(["set-*", "loc*", "x-ratelimit-*"]);
    upstream.script((_req, res) => {
      res.writeHead(200, {
        "content-type": "text/plain",
        ...RATE_HEADERS,
        "set-cookie": "session=abc",
        location: "/next",
      });
      res.end("ok");
    });

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");

    expect(reply.headers["set-cookie"]).toEqual(["session=abc"]);
    expect(reply.headers.location).toBe(`/127.0.0.1:${upstream.port}/next`);
    expect(outcomes(lease)).toEqual([
      { status: 200, sanitized: false, tls: UPSTREAM_TLS, headers: RATE_HEADERS },
    ]);
  });

  it.each([
    [
      "Content-Length, Connection and the option it lists",
      { "content-length": "2", connection: "x-hop", "x-hop": "listed" },
    ],
    ["Transfer-Encoding, Connection and Keep-Alive as node sends them", {}],
  ])("a field the relay does not hand to the client is not kept: %s", async (_title, fields) => {
    const { lease, completed } = leaseWith([
      "content-length",
      "connection",
      "keep-alive",
      "transfer-encoding",
      "x-hop",
      "x-ratelimit-*",
    ]);
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", ...RATE_HEADERS, ...fields });
      res.end("ok");
    });

    const reply = await viaPath();
    await inTime(completed, "the lease was not completed");

    expect(reply.status).toBe(200);
    expect(reply.headers["x-hop"]).toBeUndefined();
    expect(outcomes(lease)).toEqual([
      { status: 200, sanitized: false, tls: UPSTREAM_TLS, headers: RATE_HEADERS },
    ]);
  });
});

describe("an outcome that keeps nothing carries no headers key", () => {
  it("a lease that names no entry completes without headers", async () => {
    const { lease, completed } = leaseWith([]);
    answer(200);

    await viaPath();
    await inTime(completed, "the lease was not completed");

    expect("keptHeaders" in lease).toBe(false);
    const [outcome] = outcomes(lease);
    expect(outcomes(lease)).toEqual([{ status: 200, sanitized: true, tls: UPSTREAM_TLS }]);
    expect("headers" in (outcome as object)).toBe(false);
  });

  it("an answer that carries none of the named headers completes without headers", async () => {
    const { lease, completed } = leaseWith(["x-ratelimit-*"]);
    upstream.script((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "x-other": "unnamed" });
      res.end("ok");
    });

    await viaPath();
    await inTime(completed, "the lease was not completed");

    const [outcome] = outcomes(lease);
    expect(outcomes(lease)).toEqual([{ status: 200, sanitized: false, tls: UPSTREAM_TLS }]);
    expect("headers" in (outcome as object)).toBe(false);
  });

  it("an answer whose head never arrived carries none: the upstream refused, 502, the outcome its code alone", async () => {
    const { lease, completed } = leaseWith(ENTRIES);
    const refused = await deadPort();

    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${refused}/user`,
      headers: BROKERED,
    });
    await inTime(completed, "the lease was not completed");

    expect(reply.status).toBe(502);
    const [outcome] = outcomes(lease);
    expect(outcomes(lease)).toEqual([{ error: ErrorCode.PROXY_UPSTREAM_FAILED }]);
    expect("headers" in (outcome as object)).toBe(false);
  });
});

describe("a lease whose keptHeaders is no list of texts", () => {
  it.each([
    ["null", null],
    ["a text", "x-ratelimit-*"],
    ["a list holding a number", [42]],
  ])(
    "%s completes the lease INTERNAL_ERROR before the swap: the generic 500, nothing sent upstream",
    async (_title, field) => {
      const lease = {
        ...recordingLease(SECRET_VALUE, FIXTURE_CA_PEM),
        keptHeaders: field,
      } as unknown as RecordingLease;
      double.resolveForProxy.mockResolvedValueOnce(lease);
      answer(200);

      const reply = await viaPath();
      await proxy.close();

      expect(reply.status).toBe(500);
      expect(JSON.parse(reply.body)).toEqual({
        error: ErrorCode.INTERNAL_ERROR,
        message: "Internal proxy error",
      });
      expect(upstream.seen).toHaveLength(0);
      expect(outcomes(lease)).toEqual([{ error: ErrorCode.INTERNAL_ERROR }]);
      expect(reports.map(([code, status]) => [code, status])).toEqual([
        [ErrorCode.INTERNAL_ERROR, 500],
      ]);
      expect(served).toEqual([]);
    },
  );
});

// No lease, no CA pin: the fixture CA joins the default store.
describe("a pass-through (the fixture CA trusted by default)", () => {
  let restore: () => void;

  beforeAll(() => {
    restore = trustFixtureCaByDefault();
  });

  afterAll(() => {
    restore();
  });

  it("carries no kept header: no lease is opened, and its answer's named header reaches no engine member and no report, though the client got it", async () => {
    double.resolveForProxy.mockImplementation(async () =>
      recordingLease(SECRET_VALUE, FIXTURE_CA_PEM, false, ENTRIES),
    );
    answer(200);

    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}/user`,
      headers: { "proxy-authorization": `Bearer ${TOKENS.use}` },
    });
    await proxy.close();

    expect(reply.status).toBe(200);
    expect(reply.headers["x-ratelimit-remaining"]).toBe(KEPT_VALUE);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [expect.objectContaining({ principal_id: "agent-a" }), `GET ${upstream.origin}`, undefined],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
    expect(served).toEqual([
      {
        method: "GET",
        target: upstream.origin,
        status: 200,
        principal: "agent-a",
        tokenless: false,
      },
    ]);
    expect(reports).toEqual([]);
  });
});

/** Every line printed through the console or onto stdout or stderr until `restore()`, as it would be printed. */
function printedLines(): { lines: string[]; restore: () => void } {
  const lines: string[] = [];
  const consoles = (["log", "info", "warn", "error", "debug"] as const).map((method) =>
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      lines.push(format(...args));
    }),
  );
  const streams = [process.stdout, process.stderr].map((stream) =>
    vi.spyOn(stream, "write").mockImplementation((chunk: string | Uint8Array) => {
      lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    }),
  );
  return {
    lines,
    restore: () => {
      for (const spy of [...consoles, ...streams]) spy.mockRestore();
    },
  };
}

describe("a kept value goes into the outcome alone", () => {
  it.each(["a whole answer", "a body the upstream cuts after its head"])(
    "%s whose upstream echoes the credential: the kept values appear in no report, no row and no printed line",
    async (kind) => {
      const { lease, completed } = leaseWith(ENTRIES);
      const cut = kind !== "a whole answer";
      const upstreamSide = cut
        ? holdResponse(
            upstream,
            { "content-type": "text/plain", ...RATE_HEADERS },
            (req) => `${req.headers.authorization ?? ""}\n`,
          )
        : undefined;
      if (!cut) answer(200);
      const printed = printedLines();
      try {
        if (upstreamSide === undefined) await viaPath();
        else {
          await proxyStream(
            { port, path: `/127.0.0.1:${upstream.port}/stream`, headers: BROKERED },
            () => upstreamSide.cut(),
          );
        }
        await inTime(completed, "the lease was not completed");
        await proxy.close();
      } finally {
        printed.restore();
      }

      for (const line of printed.lines) {
        expectAbsent(line, KEPT_VALUE, "a line printed during the request");
        expectAbsent(line, SECRET_VALUE, "a line printed during the request");
      }
      for (const err of errors) {
        expectAbsent(err.message, KEPT_VALUE, "an onError message");
        expectAbsent(err.message, SECRET_VALUE, "an onError message");
      }
      expect(keptOf(lease)?.["x-ratelimit-remaining"]).toBe(KEPT_VALUE);
      expect(served).toEqual([
        {
          method: "GET",
          target: upstream.origin,
          status: 200,
          principal: "agent-a",
          handle: "secret://gh-pat",
          tokenless: false,
        },
      ]);
      expect(reports).toEqual(
        cut
          ? [
              [
                ErrorCode.PROXY_UPSTREAM_FAILED,
                502,
                {
                  operation: `GET ${upstream.origin}`,
                  principal: "agent-a",
                  tokenless: false,
                  handle: "secret://gh-pat",
                },
              ],
            ]
          : [],
      );
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
      expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    },
  );
});
