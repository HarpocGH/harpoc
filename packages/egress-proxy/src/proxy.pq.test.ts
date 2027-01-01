import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { promises as dnsPromises } from "node:dns";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { RequestListener } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createConnection, createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server, Socket, TcpNetConnectOpts } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSecureContext } from "node:tls";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import { VaultEngine } from "@harpoc/core";
import type { ProxyOutcome } from "@harpoc/core";
import {
  AuditEventType,
  ErrorCode,
  TokenPrincipalType,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import {
  allZero,
  expectVaultError,
  pqPeerOptions,
  pqPeerRows,
  startPqHttpsServer,
  startServerWithoutTls13,
  stubbedDerivations,
} from "@harpoc/test-utils";
import type { PqHttpsServer, PqPeer } from "@harpoc/test-utils";
import type { ProxyCaOptions, ProxyClassicalOptions } from "./ca.js";
import type { PassConnectDenyEntry, PassConnectEntry, PassConnectSpec } from "./pass-connect.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported, ProxyServed } from "./proxy.js";
import { createEgressProxy } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import {
  SECRET_VALUE,
  TOKENS,
  engineDouble,
  outcomes,
  recordingLease,
  verifyAs,
} from "./__fixtures__/engine-double.js";
import type { EngineDouble, RecordingLease } from "./__fixtures__/engine-double.js";
import { onPlatform } from "./__fixtures__/platform.js";
import { proxyRequest, proxyStream } from "./__fixtures__/proxy-client.js";
import { scanThrowsIn } from "./__fixtures__/scan-fault.js";
import { ESTABLISHED, exchangeInTunnel, fields, openTunnel } from "./__fixtures__/tunnel-client.js";
import {
  FIXTURE_CA_PEM,
  FIXTURE_KEY_PEM,
  HOSTNAME_CERT_PEM,
  HOSTNAME_KEY_PEM,
  deadPort,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";

vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);
vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});
/** The dial of a blind tunnel, which one row redirects to its server on loopback. */
vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, createConnection: vi.fn(actual.createConnection) };
});

const realNet = await vi.importActual<typeof import("node:net")>("node:net");

const PAIR = { cert: FIXTURE_CA_PEM, key: FIXTURE_KEY_PEM };
const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };

const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" } as const;
const REFUSED = VaultError.pqKeyExchangeRequired("refused");
const CONTEXT = VaultError.pqKeyExchangeRequired("context");
const NODE = VaultError.pqKeyExchangeRequired("node");
const PLACEHOLDER = "Bearer harpoc:gh";

let double: EngineDouble;
let proxy: EgressProxy;
let port: number;
let reports: [ErrorCode, string, number, ProxyReported | undefined][];
let served: ProxyServed[];
let scanSeam: MockInstance | undefined;
const closers: (() => Promise<unknown>)[] = [];

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    onError: (err, status, reported) => reports.push([err.code, err.message, status, reported]),
    onServed: (each) => served.push(each),
    ...extra,
  });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

beforeEach(async () => {
  double = engineDouble();
  reports = [];
  served = [];
  await startProxy();
});

afterEach(async () => {
  await proxy.close();
  for (const close of closers.splice(0).reverse()) await close();
  scanSeam?.mockRestore();
  scanSeam = undefined;
  vi.mocked(createSecureContext).mockReset();
});

async function peerAt(peer: PqPeer): Promise<PqHttpsServer> {
  const server = await startPqHttpsServer(peer, PAIR);
  closers.push(server.close);
  return server;
}

/** Listens on loopback until the row ends; its sockets go with it. */
async function listening(server: Server): Promise<number> {
  const sockets = new Set<Socket>();
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
  });
  closers.push(
    () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}

/** A server of the hybrid groups alone that answers every request with `answer`; its port. */
const hybridAnswering = (answer: RequestListener): Promise<number> =>
  listening(createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, answer));

/** The port of a server that resets each connection at its client's hello. */
const resettingPort = (): Promise<number> =>
  listening(createTcpServer((socket) => socket.once("data", () => socket.resetAndDestroy())));

/** A server without TLS that counts what reaches it. */
async function plainServer(): Promise<{ port: number; requests: number; connections: number }> {
  const seen = { port: 0, requests: 0, connections: 0 };
  const server = createHttpServer((_req, res) => {
    seen.requests += 1;
    res.end("{}");
  });
  server.on("connection", () => (seen.connections += 1));
  seen.port = await listening(server);
  return seen;
}

/** The upstream's socket of each connection the proxy makes, until the row ends. */
function upstreamSockets(): Socket[] {
  const sockets: Socket[] = [];
  const onConnected = (message: unknown): void => {
    sockets.push((message as { socket: Socket }).socket);
  };
  subscribe("undici:client:connected", onConnected);
  closers.push(() => Promise.resolve(unsubscribe("undici:client:connected", onConnected)));
  return sockets;
}

interface Leased {
  value?: string;
  caPem?: string | null;
  plainHttp?: boolean;
  pqKeyExchange?: boolean;
}

/** The next brokered request's lease: of a policy with the field and the upstream's CA pinned, unless a row says otherwise. */
function leaseNext({
  value = SECRET_VALUE,
  caPem = FIXTURE_CA_PEM,
  plainHttp = false,
  pqKeyExchange = true,
}: Leased = {}): RecordingLease {
  const lease = recordingLease(value, caPem, plainHttp, [], undefined, pqKeyExchange);
  double.resolveForProxy.mockResolvedValueOnce(lease);
  return lease;
}

/** The lease's outcome once it has one: a client can hold its whole answer before the proxy completes the lease. */
async function completed(lease: RecordingLease): Promise<ProxyOutcome[]> {
  await vi.waitFor(() => expect(lease.complete).toHaveBeenCalled());
  return outcomes(lease);
}

interface Answer {
  status: number;
  body: { error?: string; message?: string };
}

const brokeredTo = (upstream: number, token: string = TOKENS.use) => ({
  port,
  path: `/127.0.0.1:${upstream}/user`,
  headers: { "proxy-authorization": `Bearer ${token}`, authorization: PLACEHOLDER },
});

async function broker(upstream: number, token?: string): Promise<Answer> {
  const reply = await proxyRequest(brokeredTo(upstream, token));
  return { status: reply.status, body: JSON.parse(reply.body) as Answer["body"] };
}

/** A request with `lines` among its fields inside a tunnel the proxy intercepts, opened with `opening`. */
async function sendInTunnel(
  upstream: number,
  lines: string[],
  opening: string[] = fields(),
): Promise<Answer> {
  const authority = `127.0.0.1:${upstream}`;
  const tunnel = await openTunnel({ port, authority, fields: opening, ca: CA.rootPem });
  expect(tunnel.established.split("\r\n")[0]).toBe(ESTABLISHED);
  const answer = await exchangeInTunnel(
    tunnel.socket as TLSSocket,
    ["GET /user HTTP/1.1", `Host: ${authority}`, ...lines, "Connection: close", "", ""].join(
      "\r\n",
    ),
  );
  const status = Number(answer.split(" ")[1]);
  const body = answer.slice(answer.indexOf("\r\n\r\n") + 4);
  return { status, body: status === 200 ? {} : (JSON.parse(body) as Answer["body"]) };
}

const brokerInTunnel = (upstream: number, token?: string): Promise<Answer> =>
  sendInTunnel(upstream, [`Authorization: ${PLACEHOLDER}`], fields(token));

/** An answer's refusal thrown as the error it names, so that `pqPeerRows` reads it. */
async function orThrown(answered: Promise<Answer>): Promise<void> {
  const { status, body } = await answered;
  if (status !== 200) throw new VaultError(body.error as ErrorCode, body.message as string);
}

const refusal = (err: VaultError): Answer => ({
  status: 502,
  body: { error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, message: err.message },
});

/** What a TLS alert 40 raises on the socket that reads it. */
const alert40 = (): Error =>
  Object.assign(
    new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40"),
    { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
  );

const peers = {
  start: (peer: PqPeer) => startPqHttpsServer(peer, PAIR),
  reached: (server: PqHttpsServer) => server.requests,
  agreed: (server: PqHttpsServer) => server.agreed,
  stop: (server: PqHttpsServer) => server.close(),
};

describe("a brokered request under the lease's requirement", () => {
  pqPeerRows({
    ...peers,
    use: (server) => {
      leaseNext();
      return orThrown(broker(server.port));
    },
  });

  it.each(["classical-tls13", "tls12"] as const)(
    "%s: 502 with the fixed text, reported once, the lease completed with the code alone, no refusal charged",
    async (peer) => {
      await proxy.close();
      await startProxy({ refusalBudget: new RefusalBudget(1) });
      const server = await peerAt(peer);
      const leases = [leaseNext(), leaseNext()];

      const answers = [await broker(server.port), await broker(server.port)];

      expect(answers).toStrictEqual([refusal(REFUSED), refusal(REFUSED)]);
      for (const lease of leases) {
        expect(await completed(lease)).toStrictEqual([
          { error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED },
        ]);
        expect(allZero(lease.value)).toBe(true);
      }
      const report = [
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        REFUSED.message,
        502,
        {
          operation: `GET https://127.0.0.1:${server.port}`,
          principal: "agent-a",
          tokenless: false,
          handle: "secret://gh",
        },
      ];
      expect(reports).toStrictEqual([report, report]);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(served).toStrictEqual([]);
    },
  );

  it.each(["exchange", "a"])(
    "the refusal's text is the vault's own and unscanned, whatever the value: %s",
    async (value) => {
      const server = await peerAt("classical-tls13");
      leaseNext({ value });

      expect(await broker(server.port)).toStrictEqual(refusal(REFUSED));
      expect(reports.map(([, message]) => message)).toStrictEqual([REFUSED.message]);
    },
  );

  it("a lease that names the plain reading beside the requirement: refused, nothing dialled", async () => {
    const plain = await plainServer();
    const lease = leaseNext({ caPem: null, plainHttp: true });

    expect(await broker(plain.port)).toStrictEqual(refusal(CONTEXT));

    expect(plain).toMatchObject({ requests: 0, connections: 0 });
    expect(await completed(lease)).toStrictEqual([{ error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED }]);
  });

  it("a Node without the groups: refused, nothing dialled, the lease completed", async () => {
    const plain = await plainServer();
    const lease = leaseNext();
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    expect(await broker(plain.port)).toStrictEqual(refusal(NODE));

    expect(plain).toMatchObject({ requests: 0, connections: 0 });
    expect(await completed(lease)).toStrictEqual([{ error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED }]);
  });

  it("one request's requirement and facts are its own: a classical upstream is refused to the one lease and served to the next", async () => {
    const server = await peerAt("classical-tls13");
    const required = leaseNext();
    expect(await broker(server.port)).toStrictEqual(refusal(REFUSED));
    const free = leaseNext({ pqKeyExchange: false });
    expect((await broker(server.port)).status).toBe(200);

    expect(await completed(required)).toStrictEqual([
      { error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED },
    ]);
    expect(await completed(free)).toStrictEqual([
      {
        status: 200,
        sanitized: false,
        tls: { tls_version: "TLSv1.3", tls_group: "X25519" },
      },
    ]);
  });
});

describe("a brokered request in an intercepted tunnel meets the same requirement", () => {
  pqPeerRows({
    ...peers,
    use: (server) => {
      leaseNext();
      return orThrown(brokerInTunnel(server.port));
    },
  });

  it("the refusal and the facts are a base-URL request's", async () => {
    const classical = await peerAt("classical-tls13");
    const hybrid = await peerAt("hybrid-only");
    const refused = leaseNext();
    expect(await brokerInTunnel(classical.port)).toStrictEqual(refusal(REFUSED));
    const lease = leaseNext();
    expect((await brokerInTunnel(hybrid.port)).status).toBe(200);

    expect(await completed(refused)).toStrictEqual([{ error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED }]);
    expect(await completed(lease)).toStrictEqual([{ status: 200, sanitized: false, tls: HYBRID }]);
  });
});

it.each(["http", "https"])(
  "a brokered request in the absolute form, an %s:// line, meets the same requirement",
  async (scheme) => {
    const classical = await peerAt("classical-tls13");
    const hybrid = await peerAt("hybrid-only");
    const send = async (upstream: number): Promise<Answer> => {
      const { headers } = brokeredTo(upstream);
      const reply = await proxyRequest({
        port,
        path: `${scheme}://127.0.0.1:${upstream}/user`,
        headers,
      });
      return { status: reply.status, body: JSON.parse(reply.body) as Answer["body"] };
    };

    const refused = leaseNext();
    expect(await send(classical.port)).toStrictEqual(refusal(REFUSED));
    expect(classical).toMatchObject({ requests: 0, agreed: 0 });
    const lease = leaseNext();
    expect((await send(hybrid.port)).status).toBe(200);
    expect(hybrid.requests).toBe(1);

    expect(await completed(refused)).toStrictEqual([{ error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED }]);
    expect(await completed(lease)).toStrictEqual([{ status: 200, sanitized: false, tls: HYBRID }]);
  },
);

describe("what a brokered request's connection negotiated goes into its lease's outcome", () => {
  it.each([
    ["hybrid-only", true, HYBRID],
    ["hybrid-only", false, HYBRID],
    ["classical-tls13", false, { tls_version: "TLSv1.3", tls_group: "X25519" }],
    ["tls12", false, { tls_version: "TLSv1.2", tls_group: "X25519" }],
  ] as const)("%s, the requirement %s", async (peer, pqKeyExchange, tls) => {
    const server = await peerAt(peer);
    const lease = leaseNext({ pqKeyExchange });

    expect((await broker(server.port)).status).toBe(200);

    expect(await completed(lease)).toStrictEqual([{ status: 200, sanitized: false, tls }]);
  });

  it("a plain upstream without the requirement: an outcome without facts", async () => {
    const plain = await plainServer();
    const lease = leaseNext({ caPem: null, plainHttp: true, pqKeyExchange: false });

    expect((await broker(plain.port)).status).toBe(200);

    expect(await completed(lease)).toStrictEqual([{ status: 200, sanitized: false }]);
  });

  it("a connection cut before its answer keeps PROXY_UPSTREAM_FAILED, its outcome the facts", async () => {
    const upstream = await hybridAnswering((req) => req.socket.destroy());
    const lease = leaseNext();

    expect(await broker(upstream)).toMatchObject({
      status: 502,
      body: { error: ErrorCode.PROXY_UPSTREAM_FAILED },
    });

    expect(await completed(lease)).toStrictEqual([
      { error: ErrorCode.PROXY_UPSTREAM_FAILED, tls: HYBRID },
    ]);
  });

  it("a fault of the vault's own behind the connection: the generic 500, its outcome the facts", async () => {
    const upstream = await hybridAnswering((_req, res) =>
      res.writeHead(200, { "x-planted": "scanned" }).end(),
    );
    const lease = leaseNext();
    scanSeam = scanThrowsIn(SECRET_VALUE, "scanned", new Error("a planted fault"));

    expect(await broker(upstream)).toMatchObject({
      status: 500,
      body: { error: ErrorCode.INTERNAL_ERROR },
    });

    expect(await completed(lease)).toStrictEqual([
      { error: ErrorCode.INTERNAL_ERROR, tls: HYBRID },
    ]);
  });
});

describe("every other failure under the requirement keeps the proxy's code", () => {
  const failed = (upstream: number, reason: string): Answer => ({
    status: 502,
    body: {
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      message: `Egress proxy upstream request failed (${reason}): https://127.0.0.1:${upstream}`,
    },
  });

  it("a certificate the pinned CA did not sign", async () => {
    const server = await peerAt("hybrid-only");
    const lease = leaseNext({ caPem: HOSTNAME_CERT_PEM });

    expect(await broker(server.port)).toStrictEqual(failed(server.port, "tls"));

    expect(server.requests).toBe(0);
    expect(await completed(lease)).toStrictEqual([{ error: ErrorCode.PROXY_UPSTREAM_FAILED }]);
  });

  it.each([
    ["a dead port", deadPort],
    ["a reset in the handshake", resettingPort],
  ])("%s", async (_what, startedPort) => {
    const upstream = await startedPort();
    const lease = leaseNext();

    expect(await broker(upstream)).toStrictEqual(failed(upstream, "refused"));

    expect(await completed(lease)).toStrictEqual([{ error: ErrorCode.PROXY_UPSTREAM_FAILED }]);
  });

  it("an upstream whose TLS library knows no TLS 1.3 is the refusal under the requirement, and one that answers TLS 1.1 a tls failure without it", async () => {
    const old = await startServerWithoutTls13();
    const older = await startServerWithoutTls13("TLSv1.1");
    closers.push(old.close, older.close);
    const required = leaseNext();
    expect(await broker(old.port)).toStrictEqual(refusal(REFUSED));
    const free = leaseNext({ pqKeyExchange: false });
    expect(await broker(older.port)).toStrictEqual(failed(older.port, "tls"));

    expect(await completed(required)).toStrictEqual([
      { error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED },
    ]);
    expect(await completed(free)).toStrictEqual([{ error: ErrorCode.PROXY_UPSTREAM_FAILED }]);
  });

  // node's TLS server has no way to send an alert of its choice, so the upstream socket is given its error.
  describe("an alert 40 after the agreed handshake keeps the proxy's code, its outcome the facts", () => {
    it("ahead of the answer's head", async () => {
      const sockets = upstreamSockets();
      const upstream = await hybridAnswering(() => sockets[0]?.destroy(alert40()));
      const lease = leaseNext();

      expect(await broker(upstream)).toStrictEqual(failed(upstream, "tls"));

      expect(sockets).toHaveLength(1);
      expect(await completed(lease)).toStrictEqual([
        { error: ErrorCode.PROXY_UPSTREAM_FAILED, tls: HYBRID },
      ]);
    });

    it("behind it", async () => {
      const sockets = upstreamSockets();
      const upstream = await hybridAnswering((_req, res) => {
        res.writeHead(200, { "content-type": "text/plain" });
        res.write("first\n");
      });
      const lease = leaseNext();

      const reply = await proxyStream(brokeredTo(upstream), () => sockets[0]?.destroy(alert40()));
      await proxy.close();

      expect([reply.status, reply.complete]).toStrictEqual([200, false]);
      expect(sockets).toHaveLength(1);
      expect(await completed(lease)).toStrictEqual([
        { status: 200, error: ErrorCode.PROXY_UPSTREAM_FAILED, sanitized: false, tls: HYBRID },
      ]);
      expect(reports.map(([code, message]) => [code, message])).toStrictEqual([
        [ErrorCode.PROXY_UPSTREAM_FAILED, failed(upstream, "tls").body.message],
      ]);
    });
  });
});

/** `of` with its fields as accessors of its class, and the name of each one read, in order. */
const throughAccessors = <T extends object>(of: T): { given: T; reads: string[] } => {
  const reads: string[] = [];
  const accessors = Object.entries(of).map(([name, value]) => [
    name,
    {
      get: () => {
        reads.push(name);
        return value as unknown;
      },
    },
  ]);
  const prototype = Object.defineProperties({}, Object.fromEntries(accessors)) as object;
  return { given: Object.create(prototype) as T, reads };
};

describe("a request without a placeholder under its agent's pq=require", () => {
  const AGENT = "agent-a";
  const OTHER_TOKEN = "tok-other";
  const TOOL_TOKEN = "tok-tool";
  const UID = 1001;
  const UNRESOLVED = "nowhere.example";
  /** The name `HOSTNAME_CERT_PEM` holds, which the resolver answers with a public address no row dials. */
  const NAMED = "fixture.example.com";
  const PUBLIC = "203.0.113.7";
  const FLAG = { pqKeyExchange: true };
  const caller = (principal_id = AGENT, principal_type = "agent") => ({
    principal_type,
    principal_id,
    token_id: "jti-1",
    token_expires_at: 4_102_444_800_000,
    interface: "proxy",
    remote_address: "127.0.0.1",
  });
  const row = (upstream: number, ...rest: unknown[]) => [
    caller(),
    `GET https://127.0.0.1:${upstream}`,
    ...rest,
  ];
  let restoreStore: () => void;
  let lookup: MockInstance;

  const spec = (agent: string, pq?: "require"): PassConnectSpec => ({
    agent,
    entries: [{ host: "*", port: 443 }],
    ...(pq === undefined ? {} : { pq }),
  });

  async function restart(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
    await proxy.close();
    await startProxy({ passConnect: [spec(AGENT, "require")], ...extra });
  }

  // A request without a placeholder pins no CA: the fixture CA joins the default store.
  beforeAll(() => {
    restoreStore = trustFixtureCaByDefault();
  });

  afterAll(() => {
    restoreStore();
  });

  beforeEach(async () => {
    verifyAs(double, OTHER_TOKEN, { sub: "agent-b" });
    verifyAs(double, TOOL_TOKEN, { principal_type: TokenPrincipalType.TOOL });
    lookup = vi.spyOn(dnsPromises, "lookup").mockImplementation((async (hostname: string) => {
      if (hostname === NAMED) return [{ address: PUBLIC, family: 4 }];
      throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
    }) as unknown as typeof dnsPromises.lookup);
    await restart();
  });

  afterEach(() => {
    lookup.mockRestore();
    vi.mocked(createConnection).mockReset();
  });

  async function pass(target: string | number, token: string = TOKENS.use): Promise<Answer> {
    const reply = await proxyRequest({
      port,
      path: typeof target === "number" ? `/127.0.0.1:${target}/user` : target,
      headers: { "proxy-authorization": `Bearer ${token}` },
    });
    return { status: reply.status, body: JSON.parse(reply.body) as Answer["body"] };
  }

  const passInTunnel = (upstream: number): Promise<Answer> => sendInTunnel(upstream, []);

  describe("outside a tunnel", () => {
    pqPeerRows({ ...peers, use: (server) => orThrown(pass(server.port)) });
  });

  describe("in an intercepted tunnel", () => {
    pqPeerRows({ ...peers, use: (server) => orThrown(passInTunnel(server.port)) });
  });

  it.each([
    ["classical-tls13", pass],
    ["tls12", pass],
    ["classical-tls13", passInTunnel],
  ] as const)(
    "%s: 502 with the fixed text, reported once, no refusal charged, its proxy.pass row with the flag and no facts",
    async (peer, send) => {
      await restart({ refusalBudget: new RefusalBudget(1) });
      const server = await peerAt(peer);

      const answers = [await send(server.port), await send(server.port)];

      expect(answers).toStrictEqual([refusal(REFUSED), refusal(REFUSED)]);
      const written = row(server.port, undefined, FLAG);
      expect(double.auditProxyPass.mock.calls).toStrictEqual([written, written]);
      const report = [
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        REFUSED.message,
        502,
        { operation: `GET https://127.0.0.1:${server.port}`, principal: AGENT, tokenless: false },
      ];
      expect(reports).toStrictEqual([report, report]);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(served).toStrictEqual([]);
    },
  );

  it("hybrid-only: served, its one proxy.pass row written before the key exchange, with the flag and no facts", async () => {
    const server = await peerAt("hybrid-only");
    const agreedAtTheRow: number[] = [];
    double.auditProxyPass.mockImplementation(() => {
      agreedAtTheRow.push(server.agreed);
    });

    expect((await pass(server.port)).status).toBe(200);

    expect(agreedAtTheRow).toStrictEqual([0]);
    expect(server).toMatchObject({ requests: 1, agreed: 1 });
    expect(double.auditProxyPass.mock.calls).toStrictEqual([row(server.port, undefined, FLAG)]);
  });

  it("a request whose validation is refused leaves its failed proxy.pass row with the flag too", async () => {
    expect(await pass(`/${UNRESOLVED}/user`)).toMatchObject({
      status: 502,
      body: { error: ErrorCode.DNS_RESOLUTION_FAILED },
    });

    expect(double.auditProxyPass.mock.calls).toStrictEqual([
      [caller(), `GET https://${UNRESOLVED}`, ErrorCode.DNS_RESOLUTION_FAILED, FLAG],
    ]);
  });

  it("a request served without a token, in its agent's tunnel, meets the requirement of that agent's spec", async () => {
    await restart({ peerUid: async () => UID });
    onPlatform("linux", () => proxy.trustPeerUid(UID, AGENT, ["gh"]));
    const server = await peerAt("classical-tls13");

    expect(await sendInTunnel(server.port, [], [])).toStrictEqual(refusal(REFUSED));

    expect(server).toMatchObject({ requests: 0, agreed: 0 });
    expect(double.auditProxyPass.mock.calls).toStrictEqual([
      [
        proxySocketCaller(AGENT, ["gh"], "uid"),
        `GET https://127.0.0.1:${server.port}`,
        undefined,
        FLAG,
      ],
    ]);
  });

  it.each(["http", "https"])(
    "a request in the absolute form, an %s:// line, meets the same requirement on TLS",
    async (scheme) => {
      const classical = await peerAt("classical-tls13");
      const hybrid = await peerAt("hybrid-only");

      expect(await pass(`${scheme}://127.0.0.1:${classical.port}/user`)).toStrictEqual(
        refusal(REFUSED),
      );
      expect((await pass(`${scheme}://127.0.0.1:${hybrid.port}/user`)).status).toBe(200);

      expect(classical).toMatchObject({ requests: 0, agreed: 0 });
      expect(double.auditProxyPass.mock.calls).toStrictEqual([
        row(classical.port, undefined, FLAG),
        row(hybrid.port, undefined, FLAG),
      ]);
    },
  );

  it("an http:// line to a server without TLS never goes out in clear: a TLS hello reaches it and no request, its row on the https origin with the flag", async () => {
    const plain = await plainServer();

    expect(await pass(`http://127.0.0.1:${plain.port}/user`)).toMatchObject({
      status: 502,
      body: { error: ErrorCode.PROXY_UPSTREAM_FAILED },
    });

    expect(plain).toMatchObject({ requests: 0, connections: 1 });
    expect(double.auditProxyPass.mock.calls).toStrictEqual([row(plain.port, undefined, FLAG)]);
  });

  it("a Node without the groups: refused, nothing dialled, its row with the flag", async () => {
    const plain = await plainServer();
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    expect(await pass(plain.port)).toStrictEqual(refusal(NODE));

    expect(plain).toMatchObject({ requests: 0, connections: 0 });
    expect(double.auditProxyPass.mock.calls).toStrictEqual([row(plain.port, undefined, FLAG)]);
  });

  describe("a spec whose fields are accessors of its class, not properties of its own", () => {
    it("its pq that is not require refuses the creation", async () => {
      const { given } = throughAccessors({ ...spec(AGENT), pq: "yes" as "require" });

      const error = await expectVaultError(
        () => createEgressProxy({ engine: double.engine, passConnect: [given] }),
        ErrorCode.INVALID_INPUT,
      );

      expect(error.message).toBe(
        `Egress proxy: the blind-tunnel spec of agent "${AGENT}" has a pq that is not "require"`,
      );
    });

    it("its pq=require is recorded and holds its agent's requests, each field read once", async () => {
      // `Required`, so that a member the type gains is asked for here, and the reads below then ask
      // the proxy's copy of the spec for it: the copy names each member and would drop it in silence.
      const whole: Required<PassConnectSpec> = {
        ...spec(AGENT),
        deny: [{ host: "denied.example" }],
        tunnels: 2,
        rate: 3,
        pq: "require",
      };
      const { given, reads } = throughAccessors(whole);
      double.auditServerStart.mockClear();
      await restart({ passConnect: [given] });
      const server = await peerAt("classical-tls13");

      expect(await pass(server.port)).toStrictEqual(refusal(REFUSED));

      expect(server).toMatchObject({ requests: 0, agreed: 0 });
      expect(double.auditProxyPass.mock.calls).toStrictEqual([row(server.port, undefined, FLAG)]);
      expect(
        double.auditServerStart.mock.calls.map(([options]) => options.passConnect),
      ).toStrictEqual([
        [
          {
            agent: AGENT,
            hosts: ["*:443"],
            deny: ["denied.example"],
            tunnels: 2,
            rate: 3,
            pq: "require",
          },
        ],
      ]);
      expect(reads.sort()).toStrictEqual(Object.keys(whole).sort());
    });

    it("so are the members of its entries and of its deny: recorded and enforced, each read once", async () => {
      const admitted: Required<PassConnectEntry> = { host: "*", port: 443 };
      const denied: Required<PassConnectDenyEntry> = { host: NAMED, port: 443 };
      const entry = throughAccessors(admitted);
      const deny = throughAccessors(denied);
      double.auditServerStart.mockClear();
      await restart({
        passConnect: [{ ...spec(AGENT, "require"), entries: [entry.given], deny: [deny.given] }],
      });

      expect((await pass(`/${NAMED}/user`)).status).toBe(403);

      expect(lookup).toHaveBeenCalledTimes(0);
      expect(
        double.auditServerStart.mock.calls.map(([options]) => options.passConnect),
      ).toStrictEqual([
        [{ agent: AGENT, hosts: ["*:443"], deny: [`${NAMED}:443`], pq: "require" }],
      ]);
      expect({ entry: entry.reads.sort(), deny: deny.reads.sort() }).toStrictEqual({
        entry: Object.keys(admitted).sort(),
        deny: Object.keys(denied).sort(),
      });
    });
  });

  describe("every other failure keeps the proxy's code, its row the flag", () => {
    const failed = (upstream: number, reason: string): Answer => ({
      status: 502,
      body: {
        error: ErrorCode.PROXY_UPSTREAM_FAILED,
        message: `Egress proxy upstream request failed (${reason}): https://127.0.0.1:${upstream}`,
      },
    });
    const untrusted = async (): Promise<number> => {
      const server = await startPqHttpsServer("hybrid-only", {
        cert: HOSTNAME_CERT_PEM,
        key: HOSTNAME_KEY_PEM,
      });
      closers.push(server.close);
      return server.port;
    };

    it.each([
      ["a certificate no trusted CA signed", untrusted, "tls"],
      ["a dead port", deadPort, "refused"],
      ["a reset in the handshake", resettingPort, "refused"],
    ])("%s", async (_what, startedPort, reason) => {
      const upstream = await startedPort();

      expect(await pass(upstream)).toStrictEqual(failed(upstream, reason));

      expect(double.auditProxyPass.mock.calls).toStrictEqual([row(upstream, undefined, FLAG)]);
    });

    it("an alert 40 after the agreed handshake", async () => {
      const sockets = upstreamSockets();
      const upstream = await hybridAnswering(() => sockets[0]?.destroy(alert40()));

      expect(await pass(upstream)).toStrictEqual(failed(upstream, "tls"));

      expect(sockets).toHaveLength(1);
      expect(double.auditProxyPass.mock.calls).toStrictEqual([row(upstream, undefined, FLAG)]);
    });
  });

  describe("what the spec does not judge passes as before", () => {
    it.each([
      ["another agent's request", OTHER_TOKEN, caller("agent-b")],
      ["a tool's of the agent's spelling", TOOL_TOKEN, caller(AGENT, "tool")],
    ])("%s", async (_whose, token, by) => {
      await restart({ passConnect: [spec(AGENT, "require"), spec("agent-b")] });
      const server = await peerAt("classical-tls13");

      expect((await pass(server.port, token)).status).toBe(200);

      expect(server.requests).toBe(1);
      expect(double.auditProxyPass.mock.calls).toStrictEqual([
        [by, `GET https://127.0.0.1:${server.port}`, undefined],
      ]);
    });

    it("the same agent's blind tunnel to a tls12 server, its proxy.pass row without the flag", async () => {
      const server = await startPqHttpsServer("tls12", {
        cert: HOSTNAME_CERT_PEM,
        key: HOSTNAME_KEY_PEM,
      });
      closers.push(server.close);
      vi.mocked(createConnection).mockImplementation(((options: TcpNetConnectOpts) =>
        realNet.createConnection(
          options.host === PUBLIC ? { ...options, host: "127.0.0.1", port: server.port } : options,
        )) as typeof createConnection);

      const authority = `${NAMED}:443`;
      const { established, socket } = await openTunnel({
        port,
        authority,
        fields: fields(),
        ca: HOSTNAME_CERT_PEM,
      });
      expect(established).toBe(ESTABLISHED);
      const tunnelled = socket as TLSSocket;
      const version = tunnelled.getProtocol();
      const answer = await exchangeInTunnel(
        tunnelled,
        `GET /user HTTP/1.1\r\nHost: ${NAMED}\r\nConnection: close\r\n\r\n`,
      );

      expect(answer.split("\r\n")[0]).toBe("HTTP/1.1 200 OK");
      expect(version).toBe("TLSv1.2");
      expect(server.requests).toBe(1);
      expect(vi.mocked(createConnection).mock.calls.map(([options]) => options)).toMatchObject([
        { host: PUBLIC, port: 443 },
      ]);
      expect(double.auditProxyPass.mock.calls).toStrictEqual([
        [caller(), `CONNECT ${authority}`, undefined],
      ]);
    });

    it("the same agent's brokered request, which follows its secret's policy alone", async () => {
      const server = await peerAt("classical-tls13");
      const lease = leaseNext({ pqKeyExchange: false });

      expect((await broker(server.port)).status).toBe(200);

      expect(await completed(lease)).toStrictEqual([
        { status: 200, sanitized: false, tls: { tls_version: "TLSv1.3", tls_group: "X25519" } },
      ]);
      expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    });
  });
});

describe("classical options whose fields are accessors of their class, not properties of their own", () => {
  it("their chain is served and the start row names it, not expired, each field read once", async () => {
    const classicalCa = createCa({ permittedHosts: HOSTS, validityDays: 29, algorithm: "p-384" });
    // `Required`, as a spec's own row has it: a member the type gains is asked of the proxy's copy.
    const whole: Required<ProxyClassicalOptions> = {
      agents: ["agent-b"],
      chain: { certPem: classicalCa.certPem, keyPem: classicalCa.keyPem },
      keyAlgorithm: "EC P-384",
    };
    const { given, reads } = throughAccessors(whole);
    verifyAs(double, "tok-classical", { sub: "agent-b" });
    double.auditServerStart.mockClear();
    await proxy.close();
    await startProxy({ classical: given });

    const { established, socket } = await openTunnel({
      port,
      authority: "127.0.0.1:443",
      fields: fields("tok-classical"),
      ca: classicalCa.rootPem,
    });
    const leaf = socket?.getPeerX509Certificate();
    socket?.destroy();

    expect({
      answer: established.split("\r\n")[0],
      curve: leaf?.publicKey.asymmetricKeyDetails?.namedCurve,
      recorded: double.auditServerStart.mock.calls.map(([options]) => options.proxyCa),
    }).toStrictEqual({
      answer: ESTABLISHED,
      curve: "secp384r1",
      recorded: [
        {
          algorithm: "ML-DSA-65",
          classical: { algorithm: "EC P-384", agents: ["agent-b"] },
        },
      ],
    });
    expect(reads.sort()).toStrictEqual(Object.keys(whole).sort());
  });
});

describe("against a real engine, from the stored policy to the row", () => {
  const HANDLE = "secret://gh";
  let tempDir: string;
  let engine: VaultEngine;
  let token: string;

  beforeEach(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "harpoc-proxy-pq-"));
    engine = new VaultEngine({
      dbPath: join(tempDir, "test.vault.db"),
      sessionPath: join(tempDir, "session.json"),
    });
    await engine.initVault("password");
    engine.registerAgent({ name: "agent-a" });
    token = engine.createToken("agent-a", ["use"]);
    await engine.createSecret({
      name: "gh",
      type: "api_key",
      value: new Uint8Array(Buffer.from(SECRET_VALUE)),
    });
    engine.grantPolicy(
      {
        secretId: await engine.resolveSecretId(HANDLE),
        principalType: "agent",
        principalId: "agent-a",
        permissions: ["use"],
      },
      "test-admin",
    );
    await proxy.close();
    await startProxy({ engine, refusalBudget: new RefusalBudget(1) });
  });

  afterEach(async () => {
    try {
      await proxy.close();
      await engine.destroy();
    } finally {
      rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  async function allow(origin: string, pqKeyExchange: boolean): Promise<void> {
    await engine.setInjectionPolicy(HANDLE, {
      url_allowlist: [`${origin}/*`],
      proxy: true,
      pq_key_exchange: pqKeyExchange,
    });
    if (origin.startsWith("https:")) {
      await engine.setConnectionConfig(HANDLE, { http: { ca_pem: FIXTURE_CA_PEM } });
    }
  }

  /** Each `secret.use` row's outcome and detail, once every request is through: `close()` waits for them. */
  async function rows(): Promise<[boolean, Record<string, unknown> | null][]> {
    await proxy.close();
    return engine
      .queryAudit({ eventType: AuditEventType.SECRET_USE })
      .map((row) => [row.success, row.detail]);
  }

  const request = (upstream: number) => ({
    context: "proxy",
    method: "GET",
    origin: `https://127.0.0.1:${upstream}`,
    path: "/user",
    interface: "proxy",
  });

  it("the Argon2 stub answers the engine's key derivations", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it.each([
    ["the base-URL form", broker],
    ["an intercepted tunnel", brokerInTunnel],
  ])(
    "%s: a refused exchange leaves one failed row with the flag, a served one its row with the flag and the facts",
    async (_form, send) => {
      const classical = await peerAt("classical-tls13");
      const hybrid = await peerAt("hybrid-only");

      await allow(`https://127.0.0.1:${classical.port}`, true);
      expect(await send(classical.port, token)).toStrictEqual(refusal(REFUSED));
      await allow(`https://127.0.0.1:${hybrid.port}`, true);
      expect((await send(hybrid.port, token)).status).toBe(200);

      expect(classical).toMatchObject({ requests: 0, agreed: 0 });
      const flagged = { pq_key_exchange: true, ca_pinned: true };
      expect(await rows()).toStrictEqual([
        [true, { ...request(hybrid.port), ...flagged, status: 200, ...HYBRID }],
        [
          false,
          {
            ...request(classical.port),
            ...flagged,
            error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
          },
        ],
      ]);
    },
  );

  it("without the field a classical upstream is served, its row the facts alone", async () => {
    const classical = await peerAt("classical-tls13");
    await allow(`https://127.0.0.1:${classical.port}`, false);

    expect((await broker(classical.port, token)).status).toBe(200);

    expect(await rows()).toStrictEqual([
      [
        true,
        {
          ...request(classical.port),
          ca_pinned: true,
          status: 200,
          tls_version: "TLSv1.3",
          tls_group: "X25519",
        },
      ],
    ]);
  });

  it("the plain reading: 502 with the context's text, nothing dialled and no refusal charged, its failed row on the http origin", async () => {
    const plain = await plainServer();
    await allow(`http://127.0.0.1:${plain.port}`, true);

    expect(await broker(plain.port, token)).toStrictEqual(refusal(CONTEXT));
    expect(await broker(plain.port, token)).toStrictEqual(refusal(CONTEXT));

    expect(plain).toMatchObject({ requests: 0, connections: 0 });
    const row = [
      false,
      {
        ...request(plain.port),
        origin: `http://127.0.0.1:${plain.port}`,
        plain_http: true,
        pq_key_exchange: true,
        error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      },
    ] as [boolean, Record<string, unknown>];
    expect(await rows()).toStrictEqual([row, row]);
    expect(engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED })).toHaveLength(0);
  });

  it("a Node without the groups: 502 from the judgement, nothing dialled and no refusal charged, its failed row no lease's", async () => {
    const plain = await plainServer();
    await allow(`https://127.0.0.1:${plain.port}`, true);
    vi.mocked(createSecureContext).mockImplementation(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    expect(await broker(plain.port, token)).toStrictEqual(refusal(NODE));
    expect(await broker(plain.port, token)).toStrictEqual(refusal(NODE));

    expect(plain).toMatchObject({ requests: 0, connections: 0 });
    // A lease's row would carry `ca_pinned`: the CA is read behind the judgement's refusals.
    const row = [
      false,
      {
        ...request(plain.port),
        pq_key_exchange: true,
        error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      },
    ] as [boolean, Record<string, unknown>];
    expect(await rows()).toStrictEqual([row, row]);
  });

  it("an own request's check answers that refusal as its verdict, uncharged", async () => {
    const plain = await plainServer();
    const url = `http://127.0.0.1:${plain.port}/user`;
    await allow(`http://127.0.0.1:${plain.port}`, true);
    const check = {
      port,
      path: `/.harpoc/check?${new URLSearchParams({ secret: HANDLE, url }).toString()}`,
      headers: { "proxy-authorization": `Bearer ${token}` },
    };

    for (const reply of [await proxyRequest(check), await proxyRequest(check)]) {
      expect(reply.status).toBe(200);
      expect(JSON.parse(reply.body)).toStrictEqual({
        allowed: false,
        error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        policy_updated_at: expect.any(Number),
      });
    }
    expect(engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED })).toHaveLength(0);
  });
});
