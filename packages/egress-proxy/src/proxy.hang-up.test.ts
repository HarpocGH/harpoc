import { subscribe, unsubscribe } from "node:diagnostics_channel";
import type { ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { connect, createServer as createTcpServer } from "node:net";
import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import { validateUrl } from "@harpoc/core";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { allZero, listenOnLoopback } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import type { EgressProxy, EgressProxyOptions, ProxyServed } from "./proxy.js";
import { createEgressProxy } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import {
  SECRET_VALUE,
  TOKENS,
  engineDouble,
  outcomes,
  recordingLease,
} from "./__fixtures__/engine-double.js";
import type { EngineDouble, RecordingLease } from "./__fixtures__/engine-double.js";
import { inTime, rawProxyConnection } from "./__fixtures__/proxy-client.js";
import { fields, openTunnel } from "./__fixtures__/tunnel-client.js";
import {
  FIXTURE_CA_PEM,
  FIXTURE_KEY_PEM,
  UPSTREAM_TLS,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, validateUrl: vi.fn(actual.validateUrl) };
});

const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };
const BROKERED = ["Authorization: Bearer harpoc:gh-pat"];
const AGENT_A = expect.objectContaining({ principal_id: "agent-a" });
const STILL_OPEN = "the upstream's connection was still open";
const NOT_COMPLETED = "the lease was not completed";

let upstream: UpstreamFixture;
let double: EngineDouble;
let proxy: EgressProxy;
let port: number;
let reported: [ErrorCode, number][];
let served: ProxyServed[];
/** The proxy's response to each request it took: its `close` is the client's end as the proxy sees it. */
let responses: ServerResponse[];
/** The port of each connection undici began. */
let dialled: number[];
const clients: Socket[] = [];
const closers: (() => Promise<void>)[] = [];
let restoreCas: () => void;

const onRequestStart = (message: unknown): void => {
  const { response, socket } = message as { response: ServerResponse; socket: Socket };
  if (socket.localPort === port) responses.push(response);
};
const onBeforeConnect = (message: unknown): void => {
  dialled.push(Number((message as { connectParams: { port: string } }).connectParams.port));
};

beforeAll(async () => {
  upstream = await startUpstream();
  restoreCas = trustFixtureCaByDefault();
  subscribe("http.server.request.start", onRequestStart);
  subscribe("undici:client:beforeConnect", onBeforeConnect);
});

afterAll(async () => {
  unsubscribe("http.server.request.start", onRequestStart);
  unsubscribe("undici:client:beforeConnect", onBeforeConnect);
  restoreCas();
  await upstream.close();
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  double = engineDouble();
  reported = [];
  served = [];
  proxy = createEgressProxy({
    engine: double.engine,
    onError: (err, status) => reported.push([err.code, status]),
    onServed: (each) => served.push(each),
    ...extra,
  });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

beforeEach(async () => {
  upstream.seen.length = 0;
  responses = [];
  dialled = [];
  await startProxy();
});

afterEach(async () => {
  for (const client of clients.splice(0)) client.destroy();
  await proxy.close();
  for (const close of closers.splice(0)) await close();
  vi.restoreAllMocks();
});

interface Moment {
  settled: Promise<void>;
  settle(): void;
}

function moment(): Moment {
  let settle = (): void => undefined;
  const settled = new Promise<void>((resolve) => {
    settle = resolve;
  });
  return { settled, settle };
}

const requestText = (target: number, lines: string[], method = "GET", path = "/x"): string =>
  [
    `${method} /127.0.0.1:${target}${path} HTTP/1.1`,
    "Host: proxy",
    `Proxy-Authorization: Bearer ${TOKENS.use}`,
    ...lines,
    "",
    "",
  ].join("\r\n");

/** A raw client of the proxy with `text` written to it. */
function clientSending(text: string): Socket {
  const client = connect(port, "127.0.0.1");
  clients.push(client);
  client.on("error", () => undefined);
  client.write(text);
  return client;
}

/** The upstream takes each request and answers none: `asked` settles at the first, `closed` with that one's connection. */
function silentUpstream(): { asked: Promise<void>; closed: Promise<void> } {
  const asked = moment();
  const closed = moment();
  upstream.script((req) => {
    req.socket.once("close", closed.settle);
    asked.settle();
  });
  return { asked: asked.settled, closed: closed.settled };
}

/** An upstream of the row's own that answers nothing: `asked` settles at the first bytes of a request's body, `closed` with its connection. */
async function upstreamReadingBody(): Promise<{
  target: number;
  asked: Promise<void>;
  closed: Promise<void>;
}> {
  const asked = moment();
  const closed = moment();
  const { port: target, close } = await listenOnLoopback(
    createHttpsServer({ cert: FIXTURE_CA_PEM, key: FIXTURE_KEY_PEM }, (req) => {
      req.on("error", () => undefined);
      req.socket.once("close", closed.settle);
      req.once("data", asked.settle);
    }),
  );
  closers.push(close);
  return { target, asked: asked.settled, closed: closed.settled };
}

/** The next brokered request's lease and the moment it completes. */
function leaseNext(): { lease: RecordingLease; completed: Promise<void> } {
  const lease = recordingLease();
  const completed = moment();
  lease.complete.mockImplementation(completed.settle);
  double.resolveForProxy.mockResolvedValueOnce(lease);
  return { lease, completed: completed.settled };
}

/** The next validation held until `release`, which then runs `then`. */
function heldValidation(then: (url: string) => Awaited<ReturnType<typeof validateUrl>>): {
  asked: Promise<void>;
  release(): void;
} {
  const asked = moment();
  const released = moment();
  vi.mocked(validateUrl).mockImplementationOnce(async (url) => {
    asked.settle();
    await released.settled;
    return then(url);
  });
  return { asked: asked.settled, release: released.settle };
}

/** `client` gone, and the proxy aware of it. */
async function leave(client: Socket): Promise<void> {
  const seen = moment();
  (responses[0] as ServerResponse).once("close", seen.settle);
  client.destroy();
  await inTime(seen.settled, "the proxy did not see its client go");
}

/** Each buffer a calling-through `Buffer.from` spy made of the value's own text: the needles of a header placement. */
function copiesOfValue(spy: MockInstance<typeof Buffer.from>): Buffer[] {
  return (spy.mock.calls as unknown[][]).flatMap((args, index) =>
    args[0] === SECRET_VALUE ? [spy.mock.results[index]?.value as Buffer] : [],
  );
}

describe("a client that hangs up ahead of its response's head", () => {
  it.each<[string, (client: Socket) => void]>([
    ["closes its connection", (client) => client.destroy()],
    ["resets it", (client) => client.resetAndDestroy()],
    ["half-closes it", (client) => client.end()],
  ])(
    "%s while the upstream holds the request: the upstream's connection closes and the lease completes once with the code, the value and every copy of it zero, nothing reported or served",
    async (_title, hangUp) => {
      const { lease, completed } = leaseNext();
      const from = vi.spyOn(Buffer, "from");
      const { asked, closed } = silentUpstream();
      const client = clientSending(requestText(upstream.port, BROKERED));
      await inTime(asked, "the upstream was not asked");

      hangUp(client);
      await inTime(closed, STILL_OPEN);
      await inTime(completed, NOT_COMPLETED);
      await proxy.close();

      expect(outcomes(lease)).toEqual([
        { error: ErrorCode.PROXY_CLIENT_DISCONNECTED, tls: UPSTREAM_TLS },
      ]);
      const copies = copiesOfValue(from);
      expect(copies.length).toBeGreaterThan(0);
      expect(copies.every((copy) => allZero(copy))).toBe(true);
      expect(allZero(lease.value)).toBe(true);
      expect(reported).toEqual([]);
      expect(served).toEqual([]);
    },
  );

  it("with a part of its body sent: the upstream's connection closes and the lease completes once with the code, nothing reported", async () => {
    const { target, asked, closed } = await upstreamReadingBody();
    const { lease, completed } = leaseNext();
    const head = requestText(target, [...BROKERED, "Content-Length: 1000"], "POST");
    const client = clientSending(`${head}${"b".repeat(64)}`);
    await inTime(asked, "the upstream was not asked");

    client.destroy();
    await inTime(closed, STILL_OPEN);
    await inTime(completed, NOT_COMPLETED);
    await proxy.close();

    expect(outcomes(lease)).toEqual([
      { error: ErrorCode.PROXY_CLIENT_DISCONNECTED, tls: UPSTREAM_TLS },
    ]);
    expect(reported).toEqual([]);
  });

  it("while the upstream's TLS handshake is pending: the connection closes with no request sent, the lease completes once with the code and no TLS facts", async () => {
    const greeted = moment();
    const closed = moment();
    const { port: target, close } = await listenOnLoopback(
      createTcpServer((socket) => {
        socket.once("close", closed.settle);
        socket.once("data", greeted.settle);
      }),
    );
    closers.push(close);
    const { lease, completed } = leaseNext();
    const client = clientSending(requestText(target, BROKERED));
    await inTime(greeted.settled, "the upstream got no hello");

    client.destroy();
    await inTime(closed.settled, STILL_OPEN);
    await inTime(completed, NOT_COMPLETED);
    await proxy.close();

    expect(outcomes(lease)).toEqual([{ error: ErrorCode.PROXY_CLIENT_DISCONNECTED }]);
    expect(reported).toEqual([]);
  });

  it("while the engine resolves its request: nothing is dialled, the lease completes once with the code", async () => {
    const lease = recordingLease();
    const completed = moment();
    lease.complete.mockImplementation(completed.settle);
    const resolving = moment();
    const released = moment();
    double.resolveForProxy.mockImplementationOnce(async () => {
      resolving.settle();
      await released.settled;
      return lease;
    });
    const client = clientSending(requestText(upstream.port, BROKERED));
    silentUpstream();
    await inTime(resolving.settled, "the engine was not asked");

    await leave(client);
    released.settle();
    await inTime(completed.settled, NOT_COMPLETED);
    await proxy.close();

    expect(outcomes(lease)).toEqual([{ error: ErrorCode.PROXY_CLIENT_DISCONNECTED }]);
    expect(allZero(lease.value)).toBe(true);
    expect(dialled).toEqual([]);
    expect(reported).toEqual([]);
  });

  it("while the host of its brokered request is looked up: nothing is dialled, the lease completes once with the code", async () => {
    const { lease, completed } = leaseNext();
    const validation = heldValidation((url) => ({ url: new URL(url) }));
    silentUpstream();
    const client = clientSending(requestText(upstream.port, BROKERED));
    await inTime(validation.asked, "the host was not looked up");

    await leave(client);
    validation.release();
    await inTime(completed, NOT_COMPLETED);
    await proxy.close();

    expect(outcomes(lease)).toEqual([{ error: ErrorCode.PROXY_CLIENT_DISCONNECTED }]);
    expect(dialled).toEqual([]);
    expect(reported).toEqual([]);
  });

  it("while the host of its request without a placeholder is looked up: nothing is dialled, one failed proxy.pass row with the code, nothing reported", async () => {
    const recorded = moment();
    double.auditProxyPass.mockImplementation(recorded.settle);
    const validation = heldValidation((url) => ({ url: new URL(url) }));
    silentUpstream();
    const client = clientSending(requestText(upstream.port, []));
    await inTime(validation.asked, "the host was not looked up");

    await leave(client);
    validation.release();
    await inTime(recorded.settled, "no proxy.pass row was written");
    await new Promise((resolve) => setImmediate(resolve));

    expect(dialled).toEqual([]);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [AGENT_A, `GET ${upstream.origin}`, ErrorCode.PROXY_CLIENT_DISCONNECTED],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(reported).toEqual([]);
  });

  it("while the upstream holds its request without a placeholder: the upstream's connection closes, the proxy.pass row stays the succeeded one, nothing reported or served", async () => {
    const { asked, closed } = silentUpstream();
    const client = clientSending(requestText(upstream.port, []));
    await inTime(asked, "the upstream was not asked");

    client.destroy();
    await inTime(closed, STILL_OPEN);
    await proxy.close();

    expect(double.auditProxyPass.mock.calls).toEqual([
      [AGENT_A, `GET ${upstream.origin}`, undefined],
    ]);
    expect(reported).toEqual([]);
    expect(served).toEqual([]);
  });

  it("inside an intercepted tunnel: the upstream's connection closes and the lease completes once with the code", async () => {
    await proxy.close();
    await startProxy({ ca: CA_OPTIONS });
    const { lease, completed } = leaseNext();
    const { asked, closed } = silentUpstream();
    const authority = `127.0.0.1:${upstream.port}`;
    const tunnel = await openTunnel({ port, authority, fields: fields(), ca: CA.rootPem });
    const socket = tunnel.socket as TLSSocket;
    clients.push(socket);
    socket.write(`GET /x HTTP/1.1\r\nHost: ${authority}\r\n${BROKERED.join("\r\n")}\r\n\r\n`);
    await inTime(asked, "the upstream was not asked");

    socket.destroy();
    await inTime(closed, STILL_OPEN);
    await inTime(completed, NOT_COMPLETED);
    await proxy.close();

    expect(outcomes(lease)).toEqual([
      { error: ErrorCode.PROXY_CLIENT_DISCONNECTED, tls: UPSTREAM_TLS },
    ]);
    expect(reported).toEqual([]);
  });

  it("with two requests sent on one connection and neither answered: both upstream connections close, each lease completes once with the code", async () => {
    const both = moment();
    const bothClosed = moment();
    let asked = 0;
    let closed = 0;
    upstream.script((req) => {
      req.socket.once("close", () => {
        closed += 1;
        if (closed === 2) bothClosed.settle();
      });
      asked += 1;
      if (asked === 2) both.settle();
    });
    const text = requestText(upstream.port, BROKERED);
    const client = clientSending(`${text}${text}`);
    await inTime(both.settled, "the upstream was not asked twice");

    client.destroy();
    await inTime(bothClosed.settled, "an upstream connection was still open");
    await proxy.close();

    const disconnected = [{ error: ErrorCode.PROXY_CLIENT_DISCONNECTED, tls: UPSTREAM_TLS }];
    expect(double.leases.map((lease) => outcomes(lease))).toEqual([disconnected, disconnected]);
    expect(reported).toEqual([]);
  });
});

describe("a connection that closes ahead of the head with its client still there", () => {
  it("node's 400 to a malformed chunk of the request's body: the client reads it, the upstream's connection closes and the lease completes once with the code, nothing reported", async () => {
    const { target, asked, closed } = await upstreamReadingBody();
    const { lease, completed } = leaseNext();
    const { socket: client, answer } = rawProxyConnection(port);
    clients.push(client);
    const head = requestText(target, [...BROKERED, "Transfer-Encoding: chunked"], "POST");
    client.write(`${head}5\r\nhello\r\n`);
    await inTime(asked, "the upstream was not asked");

    client.write("no chunk size\r\n");
    await inTime(closed, STILL_OPEN);
    await inTime(completed, NOT_COMPLETED);

    expect((await answer).split("\r\n")[0]).toBe("HTTP/1.1 400 Bad Request");
    expect(outcomes(lease)).toEqual([
      { error: ErrorCode.PROXY_CLIENT_DISCONNECTED, tls: UPSTREAM_TLS },
    ]);
    expect(reported).toEqual([]);
  });

  it("the upstream's cut of an earlier response on the connection: that request keeps its cut and its report, the later one's upstream connection closes and its lease completes once with the code", async () => {
    const cutting = moment();
    const held = moment();
    const heldClosed = moment();
    let cut = (): void => undefined;
    upstream.script((req, res) => {
      if (req.url === "/held") {
        req.socket.once("close", heldClosed.settle);
        held.settle();
        return;
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("one\n");
      cut = () => res.socket?.destroy();
      cutting.settle();
    });
    const { socket: client, answer } = rawProxyConnection(port);
    clients.push(client);
    const begun = moment();
    client.once("data", begun.settle);
    client.write(
      `${requestText(upstream.port, BROKERED, "GET", "/cut")}${requestText(upstream.port, BROKERED, "GET", "/held")}`,
    );
    await inTime(held.settled, "the upstream was not asked for the later request");
    await inTime(cutting.settled, "the upstream was not asked for the earlier request");
    await inTime(begun.settled, "the client got no byte of the earlier response");

    cut();
    await inTime(heldClosed.settled, STILL_OPEN);
    await proxy.close();

    expect((await answer).split("\r\n")[0]).toBe("HTTP/1.1 200 OK");
    expect(double.leases.map((lease) => outcomes(lease))).toEqual([
      [
        {
          status: 200,
          error: ErrorCode.PROXY_UPSTREAM_FAILED,
          sanitized: false,
          tls: UPSTREAM_TLS,
        },
      ],
      [{ error: ErrorCode.PROXY_CLIENT_DISCONNECTED, tls: UPSTREAM_TLS }],
    ]);
    expect(reported).toEqual([[ErrorCode.PROXY_UPSTREAM_FAILED, 502]]);
  });
});

describe("what a hang-up ahead of the head is not", () => {
  it("close() while the upstream holds the request: the lease completes once PROXY_UPSTREAM_FAILED, reported once", async () => {
    const { lease } = leaseNext();
    const { asked } = silentUpstream();
    clientSending(requestText(upstream.port, BROKERED));
    await inTime(asked, "the upstream was not asked");

    await proxy.close();

    expect(outcomes(lease)).toEqual([
      { error: ErrorCode.PROXY_UPSTREAM_FAILED, tls: UPSTREAM_TLS },
    ]);
    expect(reported).toEqual([[ErrorCode.PROXY_UPSTREAM_FAILED, 502]]);
  });

  it("a target its validation refuses once the client of a brokered request has gone: the lease completes once with the refusal's code, reported", async () => {
    const { lease, completed } = leaseNext();
    const validation = heldValidation(() => {
      throw new VaultError(ErrorCode.SSRF_BLOCKED, "Refused by the held validation");
    });
    const client = clientSending(requestText(upstream.port, BROKERED));
    await inTime(validation.asked, "the host was not looked up");

    await leave(client);
    validation.release();
    await inTime(completed, NOT_COMPLETED);

    expect(outcomes(lease)).toEqual([{ error: ErrorCode.SSRF_BLOCKED }]);
    expect(reported).toEqual([[ErrorCode.SSRF_BLOCKED, 403]]);
  });

  it("a target its validation refuses once the client of a request without a placeholder has gone: its access.denied row and its charge, no proxy.pass row, reported", async () => {
    const budget = new RefusalBudget();
    const charge = vi.spyOn(budget, "charge");
    await proxy.close();
    await startProxy({ refusalBudget: budget });
    const denied = moment();
    double.auditProxyRefusal.mockImplementation(denied.settle);
    const validation = heldValidation(() => {
      throw new VaultError(ErrorCode.SSRF_BLOCKED, "Refused by the held validation");
    });
    const client = clientSending(requestText(upstream.port, []));
    await inTime(validation.asked, "the host was not looked up");

    await leave(client);
    validation.release();
    await inTime(denied.settled, "no access.denied row was written");
    await proxy.close();

    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [AGENT_A, `GET ${upstream.origin}`, ErrorCode.SSRF_BLOCKED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    expect(reported).toEqual([[ErrorCode.SSRF_BLOCKED, 403]]);
  });
});
