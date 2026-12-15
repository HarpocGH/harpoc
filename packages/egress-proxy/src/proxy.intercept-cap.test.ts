import { Socket, createConnection } from "node:net";
import type { Server, TcpNetConnectOpts } from "node:net";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
  MAX_PROXY_INTERCEPT_TUNNELS,
  MAX_PROXY_PASS_TUNNELS,
  PROXY_REFUSED_CONNECT_LINGER_MS,
  VaultError,
} from "@harpoc/shared";
import { createLeafCache } from "./ca.js";
import type { LeafCache, ProxyCaOptions } from "./ca.js";
import { createTunnelHost } from "./connect.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { engineDouble, verifyAs } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { onPlatform } from "./__fixtures__/platform.js";
import { PROXY_CLIENT_TIMEOUT_MS } from "./__fixtures__/proxy-client.js";
import {
  ESTABLISHED,
  closeOf,
  connectClients,
  connectText,
  emitted,
  fields,
  refusedHeldOpen,
  refusedSides,
} from "./__fixtures__/tunnel-client.js";
import type { Blind } from "./__fixtures__/tunnel-client.js";

/** A blind tunnel's dial reaches the suite's upstream. */
vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, createConnection: vi.fn(actual.createConnection) };
});

/** The proxy's leaf cache, its `contextFor` counted. */
vi.mock("./ca.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./ca.js")>();
  return { ...actual, createLeafCache: vi.fn(actual.createLeafCache) };
});

/** The proxy's tunnel host, the raw socket of each tunnel it opens recorded. */
vi.mock("./connect.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./connect.js")>();
  return { ...actual, createTunnelHost: vi.fn(actual.createTunnelHost) };
});

const real = await vi.importActual<typeof import("node:net")>("node:net");
const realCa = await vi.importActual<typeof import("./ca.js")>("./ca.js");
const realConnect = await vi.importActual<typeof import("./connect.js")>("./connect.js");

const AGENT = "agent-a";
const OTHER_AGENT = "agent-b";
const OTHER_TOKEN = "tok-other";
const PATTERNS = ["api-key"];
const UID = 1001;
const CA_HOSTS = ["ca.example"];
const CA = createCa({ permittedHosts: CA_HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: CA_HOSTS };
/** A host among the CA's names: its CONNECT is intercepted. */
const INTERCEPTED = "ca.example:443";
/** A documentation address outside the CA's names, carried blind under agent-a's spec and dialled at the suite's upstream. */
const PUBLIC = "203.0.113.7";
const MAX = MAX_PROXY_INTERCEPT_TUNNELS;
/** How many connections a row opens at once: on win32 a burst of 256 overflows the listener's accept backlog, and the connections past it are refused before the proxy sees them. */
const BURST = 64;
const TOO_MANY = "HTTP/1.1 429 Too Many Requests";
const CAP_TEXT = `Intercepted tunnel limit exceeded: ${MAX} open tunnels per principal`;
/** What a report names of agent-a's token at an intercepted CONNECT. */
const TOKEN_REPORTED: ProxyReported = {
  principal: AGENT,
  tokenless: false,
  operation: `CONNECT ${INTERCEPTED}`,
};
/** What a report names of agent-a admitted by its uid at an intercepted CONNECT. */
const UID_REPORTED: ProxyReported = {
  principal: AGENT,
  tokenless: true,
  trustedBy: "uid",
  operation: `CONNECT ${INTERCEPTED}`,
};
/** Bytes that are no TLS record, where the tunnel waits for a TLS hello. */
const NO_HELLO = "GET / HTTP/1.1\r\nHost: ca.example\r\n\r\n";

let double: EngineDouble;
let budget: RefusalBudget;
let charge: MockInstance<RefusalBudget["charge"]>;
let proxy: EgressProxy;
let port: number;
let reports: [ErrorCode, number, ProxyReported | undefined][];
/** The proxy's leaf cache's `contextFor`, calling through. */
let contextFor: Mock<LeafCache["contextFor"]>;
/** The raw socket of each tunnel the proxy's tunnel host opened, in order. */
let tunnelSides: Socket[];
/** Awaited by the uid lookup, handed the proxy's side of the CONNECT, before it names `UID`. */
let lookupHold: (side: Socket) => Promise<void>;
let upstream: Server;
let upstreamPort: number;
/** The connections the suite's upstream accepted. */
const upstreamSockets: Socket[] = [];
const proxies: EgressProxy[] = [];
const clients: Socket[] = [];

/** A blind tunnel's dial, at the suite's upstream whatever address it names. */
function dial(options: TcpNetConnectOpts): Socket {
  return real.createConnection({
    host: "127.0.0.1",
    port: upstreamPort,
    allowHalfOpen: options.allowHalfOpen ?? false,
  });
}

beforeAll(async () => {
  upstream = real.createServer((socket) => {
    socket.on("error", () => socket.destroy());
    upstreamSockets.push(socket);
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()));
  upstreamPort = (upstream.address() as { port: number }).port;
});

afterAll(async () => {
  await new Promise<void>((resolve) => upstream.close(() => resolve()));
});

beforeEach(() => {
  reports = [];
  tunnelSides = [];
  lookupHold = async () => undefined;
  vi.mocked(createLeafCache).mockImplementation((options) => {
    const cache = realCa.createLeafCache(options);
    contextFor = vi.fn((host: string) => cache.contextFor(host));
    return { ...cache, contextFor };
  });
  vi.mocked(createTunnelHost).mockImplementation((handler, tunnelTimeoutMs) => {
    const host = realConnect.createTunnelHost(handler, tunnelTimeoutMs);
    return {
      ...host,
      open(socket, head, tunnel, context) {
        tunnelSides.push(socket);
        host.open(socket, head, tunnel, context);
      },
    };
  });
  vi.mocked(createConnection).mockImplementation(dial as unknown as typeof createConnection);
});

/**
 * The proxy closes first: its side then holds each connection's TIME_WAIT, under its own port,
 * where a client that closed first would hold one of the host's dynamic ports for each of the
 * hundreds of connections a row opens.
 */
afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(proxies.splice(0).map((created) => created.close()));
  for (const client of clients.splice(0)) client.destroy();
  for (const socket of upstreamSockets.splice(0)) socket.destroy();
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  double = engineDouble();
  verifyAs(double, OTHER_TOKEN, { sub: OTHER_AGENT });
  budget = new RefusalBudget();
  charge = vi.spyOn(budget, "charge");
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    refusalBudget: budget,
    onError: (err, status, reported) => {
      reports.push([err.code, status, reported]);
    },
    ...extra,
  });
  proxies.push(proxy);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** A proxy that also serves agent-a's CONNECT without `Proxy-Authorization` by its uid: the lookup seam names `UID` once `lookupHold` settles. */
async function startTrustingUid(): Promise<void> {
  const peerUid: PeerUidLookup = async (side) => {
    await lookupHold(side);
    return UID;
  };
  await startProxy({ peerUid });
  onPlatform("linux", () => proxy.trustPeerUid(UID, AGENT, PATTERNS));
}

const { connectBlind, refusedConnect } = connectClients({ port: () => port, clients });

/** A CONNECT whose client ends its side in the same write and keeps the other open: every byte the proxy sent, once the proxy closed the connection. */
function halfClosed(text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = real.connect({ port, host: "127.0.0.1", allowHalfOpen: true });
    clients.push(socket);
    const chunks: Buffer[] = [];
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => {
      reject(new Error("the proxy never closed the half-closed CONNECT"));
      socket.destroy();
    });
    socket.on("error", () => undefined);
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
    socket.end(text);
  });
}

/** The proxy's raw socket of the tunnel `client` opened. */
function sideOf(client: Socket): Socket {
  return tunnelSides.find((side) => side.remotePort === client.localPort) as Socket;
}

/** `count` intercepted CONNECTs, `BURST` at a time, each with `lines`; the tunnels stay open. */
async function openTunnels(count: number, lines: string[] = fields()): Promise<Blind[]> {
  const open: Blind[] = [];
  while (open.length < count) {
    const burst = Math.min(BURST, count - open.length);
    const opened = await Promise.all(
      Array.from({ length: burst }, () => connectBlind(INTERCEPTED, { fields: lines })),
    );
    open.push(...opened);
  }
  return open;
}

/** Exactly `free` places left: `free` intercepted CONNECTs open their tunnels and the next is 429; the tunnels stay open. */
async function expectFreePlaces(free: number, lines: string[] = fields()): Promise<void> {
  const open = await openTunnels(free, lines);
  expect(open.map((blind) => blind.head)).toEqual(Array.from({ length: free }, () => ESTABLISHED));
  const over = await connectBlind(INTERCEPTED, { fields: lines });
  expect(over.head.split("\r\n")[0]).toBe(TOO_MANY);
}

/** Destroy `client`'s end of its tunnel and settle once the proxy's raw socket of it closed. */
async function closeTunnel(client: Socket): Promise<void> {
  const gone = closeOf(sideOf(client));
  client.destroy();
  await gone;
}

describe("intercepted tunnels — at most MAX_PROXY_INTERCEPT_TUNNELS open per principal", () => {
  it("the 256th CONNECT of one principal opens its tunnel and the next is 429 RATE_LIMIT_EXCEEDED with retry-after: 1, reported limit intercepted — no access.denied row, no charge, and no leaf asked for it", async () => {
    await startProxy();

    const open = await openTunnels(MAX);
    const over = await refusedConnect(INTERCEPTED);

    expect(open.map((blind) => blind.head)).toEqual(Array.from({ length: MAX }, () => ESTABLISHED));
    expect(over.lines[0]).toBe(TOO_MANY);
    expect(over.lines).toContain("retry-after: 1");
    expect(over.body).toEqual({ error: ErrorCode.RATE_LIMIT_EXCEEDED, message: CAP_TEXT });
    expect(reports).toEqual([
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429, { ...TOKEN_REPORTED, limit: "intercepted" }],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
    expect(contextFor).toHaveBeenCalledTimes(MAX);
  });

  it("a tunnel whose client closes gives its place back: the next CONNECT opens, and the one after it is 429", async () => {
    await startProxy();
    const open = await openTunnels(MAX);

    await closeTunnel((open[0] as Blind).socket);
    const next = await connectBlind(INTERCEPTED);
    const over = await connectBlind(INTERCEPTED);

    expect(next.head).toBe(ESTABLISHED);
    expect(over.head.split("\r\n")[0]).toBe(TOO_MANY);
  });

  it("a CONNECT refused at the cap whose client holds it open takes no place: one tunnel closes and the next CONNECT opens while the refused socket is still open; once its linger destroys it the cap is still full", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await startProxy();
    const open = await openTunnels(MAX);
    const ended = vi.spyOn(Socket.prototype, "end");
    let held: { status: string; socket: Socket };
    let refusedSide: Socket | undefined;
    try {
      held = await refusedHeldOpen(port, connectText(INTERCEPTED));
      [refusedSide] = refusedSides(ended);
    } finally {
      ended.mockRestore();
    }
    clients.push(held.socket);
    expect(held.status).toBe(TOO_MANY);

    await closeTunnel((open[0] as Blind).socket);
    const next = await connectBlind(INTERCEPTED);

    expect(next.head).toBe(ESTABLISHED);
    expect(refusedSide?.destroyed).toBe(false);
    expect(held.socket.destroyed).toBe(false);

    const lingered = closeOf(refusedSide as Socket);
    vi.advanceTimersByTime(PROXY_REFUSED_CONNECT_LINGER_MS);
    await lingered;
    await expectFreePlaces(0);
  });

  it("principals are counted apart: at agent-a's cap agent-b's first CONNECT opens its tunnel", async () => {
    await startProxy();
    await expectFreePlaces(MAX);

    const other = await connectBlind(INTERCEPTED, { fields: fields(OTHER_TOKEN) });

    expect(other.head).toBe(ESTABLISHED);
  });

  it("an agent's CONNECTs by a token and without one, admitted by its uid, share one count: 128 of each fill it, the next of either is 429, the tokenless one reported with the way it came in", async () => {
    await startTrustingUid();

    const byToken = await openTunnels(MAX / 2);
    const byUid = await openTunnels(MAX / 2, []);
    const overToken = await refusedConnect(INTERCEPTED);
    const overUid = await refusedConnect(INTERCEPTED, []);

    expect([...byToken, ...byUid].map((blind) => blind.head)).toEqual(
      Array.from({ length: MAX }, () => ESTABLISHED),
    );
    expect([overToken.lines[0], overUid.lines[0]]).toEqual([TOO_MANY, TOO_MANY]);
    expect(reports).toEqual([
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429, { ...TOKEN_REPORTED, limit: "intercepted" }],
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429, { ...UID_REPORTED, limit: "intercepted" }],
    ]);
  });

  it("the agent's open blind tunnels under its spec take no place, nor its intercepted tunnels one of theirs: beside 63 blind tunnels 256 intercepted open and the next is 429, and the 64th blind tunnel still opens", async () => {
    await startProxy({ passConnect: [{ agent: AGENT, entries: [{ host: PUBLIC, port: 443 }] }] });
    const blindTunnels = await Promise.all(
      Array.from({ length: MAX_PROXY_PASS_TUNNELS - 1 }, () => connectBlind(`${PUBLIC}:443`)),
    );

    await expectFreePlaces(MAX);
    const last = await connectBlind(`${PUBLIC}:443`);

    expect(blindTunnels.map((blind) => blind.head)).toEqual(
      Array.from({ length: MAX_PROXY_PASS_TUNNELS - 1 }, () => ESTABLISHED),
    );
    expect(last.head).toBe(ESTABLISHED);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(MAX_PROXY_PASS_TUNNELS);
  });

  it("a leaf that cannot be made and a client that half-closed before its tunnel opened give their places back: after a 410 CERT_EXPIRED and a tokenless CONNECT ended unanswered past its leaf, the cap is reached at the 256th tunnel", async () => {
    await startTrustingUid();
    contextFor.mockImplementationOnce(() => {
      throw VaultError.certExpired();
    });

    const expired = await refusedConnect(INTERCEPTED);
    lookupHold = (side) => emitted(side, "end");
    const answer = await halfClosed(connectText(INTERCEPTED, []));
    lookupHold = async () => undefined;

    expect(expired.lines[0]).toBe("HTTP/1.1 410 Gone");
    expect(expired.body.error).toBe(ErrorCode.CERT_EXPIRED);
    expect(answer).toBe("");
    expect(contextFor).toHaveBeenCalledTimes(2);
    await expectFreePlaces(MAX);
    expect(reports).toEqual([
      [ErrorCode.CERT_EXPIRED, 410, TOKEN_REPORTED],
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429, { ...TOKEN_REPORTED, limit: "intercepted" }],
    ]);
  });

  it("at the cap a CONNECT the proxy answers while a closing tunnel's close is still pending is 429, and that close then frees exactly one place", async () => {
    await startProxy();
    const open = await openTunnels(MAX);
    const client = (open[0] as Blind).socket;
    const side = sideOf(client);
    const emit = side.emit.bind(side);
    let release = (): void => undefined;
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    const held = vi.spyOn(side, "emit").mockImplementation(((
      event: string | symbol,
      ...args: unknown[]
    ): boolean => {
      if (event !== "close") return emit(event, ...args);
      void released.then(() => emit(event, ...args));
      return true;
    }) as Socket["emit"]);

    client.destroy();
    let gone: Promise<void> | undefined;
    try {
      const answer = await connectBlind(INTERCEPTED);

      expect(answer.head.split("\r\n")[0]).toBe(TOO_MANY);
      expect(held.mock.calls.some(([event]) => event === "close")).toBe(true);
      gone = closeOf(side);
    } finally {
      release();
      held.mockRestore();
    }
    await gone;
    await expectFreePlaces(1);
  });

  it("a tunnel whose client sends bytes that are no TLS hello after its 200 fails its handshake and gives its place back: filling to the cap again takes exactly that place", async () => {
    await startProxy();
    const open = await openTunnels(MAX);
    const failing = open[0] as Blind;

    const gone = closeOf(sideOf(failing.socket));
    failing.socket.write(NO_HELLO);
    await gone;
    await failing.closed;

    await expectFreePlaces(1);
  });
});
