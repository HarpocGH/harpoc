import { createConnection } from "node:net";
import type { Server, Socket, TcpNetConnectOpts } from "node:net";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import { ErrorCode, TokenPrincipalType } from "@harpoc/shared";
import { watchUnhandled } from "@harpoc/test-utils";
import type { ProxyCaOptions, ProxyClassicalOptions } from "./ca.js";
import { createTunnelHost } from "./connect.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { TOKENS, engineDouble, verifyAs } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { onPlatform } from "./__fixtures__/platform.js";
import {
  ESTABLISHED,
  closeOf,
  connectClients,
  fields,
  openEagerTunnel,
  openTunnel,
} from "./__fixtures__/tunnel-client.js";
import type { TunnelCall, TunnelOpen } from "./__fixtures__/tunnel-client.js";

/** A blind tunnel's dial reaches the suite's upstream. */
vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, createConnection: vi.fn(actual.createConnection) };
});

/** The proxy's tunnel host, the raw socket of each tunnel it opens recorded. */
vi.mock("./connect.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./connect.js")>();
  return { ...actual, createTunnelHost: vi.fn(actual.createTunnelHost) };
});

const real = await vi.importActual<typeof import("node:net")>("node:net");
const realConnect = await vi.importActual<typeof import("./connect.js")>("./connect.js");

/** `TOKENS.use`'s agent: no classical consumer. */
const AGENT = "agent-a";
/** The agent the classical chain is for. */
const CLASSICAL_AGENT = "agent-b";
const OTHER_AGENT = "agent-c";
const CLASSICAL_TOKEN = "tok-classical";
const OTHER_TOKEN = "tok-other";
/** A `user` and a `tool` subject spelled as the classical agent. */
const USER_TOKEN = "tok-user";
const TOOL_TOKEN = "tok-tool";
const UID = 1001;

const HOST = "ca.example";
const AUTHORITY = `${HOST}:443`;
/** A documentation address among the CAs' names, dialled at the suite's upstream where it is carried blind. */
const PUBLIC = "203.0.113.7";
const HOSTS = [HOST, PUBLIC];
/** A target outside the CAs' names. */
const OUTSIDE = "evil.example:443";
const PRIMARY = createCa({ permittedHosts: HOSTS, validityDays: 30, algorithm: "ml-dsa-65" });
const CLASSICAL = createCa({ permittedHosts: HOSTS, validityDays: 29, algorithm: "p-384" });
const CA_OPTIONS: ProxyCaOptions = {
  certPem: PRIMARY.certPem,
  keyPem: PRIMARY.keyPem,
  hosts: HOSTS,
};
const CLASSICAL_OPTIONS: ProxyClassicalOptions = {
  agents: [CLASSICAL_AGENT],
  chain: { certPem: CLASSICAL.certPem, keyPem: CLASSICAL.keyPem },
  keyAlgorithm: "EC P-384",
};
/** The classical CA has expired: the daemon hands the proxy no chain. */
const EXPIRED_OPTIONS: ProxyClassicalOptions = {
  agents: [CLASSICAL_AGENT],
  keyAlgorithm: "EC P-384",
};
const EXPIRED_TEXT =
  "CONNECT is not enabled for this agent: the classical proxy CA has expired (harpoc proxy ca init --classical --force, then restart server start --proxy); the plain-HTTP rewrite mode answers http://<proxy>/<host>/<path> and absolute http:// URIs";
/** The refusal of `OUTSIDE`, a live CA's and an expired one's alike. */
const OUTSIDE_BODY = {
  error: ErrorCode.PROXY_CONNECT_DENIED,
  message:
    "CONNECT to evil.example:443 is outside the proxy CA's name constraints (harpoc proxy ca init --name-constraints <host>…)",
};
/** A TLS record's first bytes: a handshake begun and never sent whole. */
const PARTIAL_HELLO = Buffer.from([0x16, 0x03, 0x01, 0x00, 0xc8, 0x01]);

type Client = Pick<TunnelCall, "ecdhCurve" | "maxVersion">;
type HandshakeFailed = NonNullable<EgressProxyOptions["onHandshakeFailed"]>;

let double: EngineDouble;
let charge: MockInstance<RefusalBudget["charge"]>;
let onHandshakeFailed: Mock<HandshakeFailed>;
let proxy: EgressProxy;
let port: number;
let reports: [ErrorCode, number, ProxyReported | undefined][];
/** The proxy's raw socket of each tunnel it opened, and its close behind the tunnel host's own listeners, in order. */
let sides: { socket: Socket; closed: Promise<void> }[];
let upstream: Server;
let upstreamPort: number;
const upstreamSockets: Socket[] = [];
const proxies: EgressProxy[] = [];
const clients: Socket[] = [];

const { connectBlind, refusedConnect } = connectClients({ port: () => port, clients });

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
  sides = [];
  onHandshakeFailed = vi.fn<HandshakeFailed>();
  vi.mocked(createTunnelHost).mockImplementation((handler, tunnelTimeoutMs) => {
    const host = realConnect.createTunnelHost(handler, tunnelTimeoutMs);
    return {
      ...host,
      open(socket, ...rest) {
        host.open(socket, ...rest);
        sides.push({ socket, closed: closeOf(socket) });
      },
    };
  });
  vi.mocked(createConnection).mockImplementation(dial as unknown as typeof createConnection);
});

afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(proxies.splice(0).map((created) => created.close()));
  for (const client of clients.splice(0)) client.destroy();
  for (const socket of upstreamSockets.splice(0)) socket.destroy();
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  double = engineDouble();
  verifyAs(double, CLASSICAL_TOKEN, { sub: CLASSICAL_AGENT });
  verifyAs(double, OTHER_TOKEN, { sub: OTHER_AGENT });
  verifyAs(double, USER_TOKEN, { sub: CLASSICAL_AGENT, principal_type: TokenPrincipalType.USER });
  verifyAs(double, TOOL_TOKEN, { sub: CLASSICAL_AGENT, principal_type: TokenPrincipalType.TOOL });
  const budget = new RefusalBudget();
  charge = vi.spyOn(budget, "charge");
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    classical: CLASSICAL_OPTIONS,
    refusalBudget: budget,
    onHandshakeFailed,
    onError: (err, status, reported) => {
      reports.push([err.code, status, reported]);
    },
    ...extra,
  });
  proxies.push(proxy);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** What a CONNECT to the CAs' host is given, the client trusting `ca` alone. */
function call(token: string, ca: string, client: Client = {}): TunnelCall {
  return { port, authority: AUTHORITY, fields: fields(token), ca, ...client };
}

/** agent-a's tunnel, its client trusting the primary root alone. */
const primaryTunnel = (client: Client = {}, token: string = TOKENS.use): Promise<TunnelOpen> =>
  openTunnel(call(token, PRIMARY.rootPem, client));

/** agent-b's tunnel, its client trusting the classical root alone. */
const classicalTunnel = (client: Client = {}): Promise<TunnelOpen> =>
  openTunnel(call(CLASSICAL_TOKEN, CLASSICAL.rootPem, client));

interface Presented {
  type: string | undefined;
  curve: string | undefined;
  protocol: string | null;
  group: unknown;
  authorized: boolean;
  serial: string | undefined;
}

/** What the tunnel's leaf and its handshake were, the client's end destroyed after. */
function presented(tunnel: TunnelOpen): Presented {
  const socket = tunnel.socket as TLSSocket;
  const leaf = socket.getPeerX509Certificate();
  const answer = {
    type: leaf?.publicKey.asymmetricKeyType,
    curve: leaf?.publicKey.asymmetricKeyDetails?.namedCurve,
    protocol: socket.getProtocol(),
    group: (socket.getEphemeralKeyInfo() as { name?: string } | null)?.name,
    authorized: socket.authorized,
    serial: leaf?.serialNumber,
  };
  socket.destroy();
  return answer;
}

/** The leaf's key and the handshake of the primary chain, and of the classical one, each verified under its own root. */
const ON_PRIMARY = {
  type: "ml-dsa-65",
  curve: undefined,
  protocol: "TLSv1.3",
  group: "X25519MLKEM768",
  authorized: true,
};
const ON_CLASSICAL = {
  type: "ec",
  curve: "secp384r1",
  protocol: "TLSv1.3",
  authorized: true,
};

/** Every tunnel the proxy opened so far has closed on its side, its close heard there. */
async function sidesClosed(): Promise<void> {
  await Promise.all(sides.map((side) => side.closed));
}

/** A CONNECT whose client, after its `200`, sends `bytes` where given and ends the connection, its handshake never whole. */
async function leaves(token: string, bytes?: Buffer): Promise<void> {
  const blind = await connectBlind(AUTHORITY, { fields: fields(token) });
  expect(blind.head).toBe(ESTABLISHED);
  if (bytes === undefined) blind.socket.end();
  else blind.socket.end(bytes);
  await sidesClosed();
}

/** agent-a's client that speaks TLS 1.2 at most: the proxy ends its handshake. */
async function refusedByProxy(token: string = TOKENS.use): Promise<void> {
  await expect(primaryTunnel({ maxVersion: "TLSv1.2" }, token)).rejects.toMatchObject({
    code: "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
  });
  await sidesClosed();
}

/** agent-a's client that begins its handshake and stays silent until the tunnel's own deadline, here its event. */
async function cutByDeadline(): Promise<void> {
  const blind = await connectBlind(AUTHORITY);
  const side = sides.at(-1)?.socket as Socket;
  const before = side.bytesRead;
  blind.socket.write(PARTIAL_HELLO);
  await vi.waitFor(() => expect(side.bytesRead).toBeGreaterThan(before));
  side.emit("timeout");
  await sidesClosed();
}

describe("the chain of an intercepted tunnel follows its principal", () => {
  it.each([
    ["agent-a first", [AGENT, CLASSICAL_AGENT, AGENT, CLASSICAL_AGENT]],
    ["agent-b first", [CLASSICAL_AGENT, AGENT, CLASSICAL_AGENT, AGENT]],
  ])(
    "one host, two principals, two chains, %s: agent-a gets an ML-DSA-65 leaf on TLS 1.3 and agent-b, named classical, a P-384 leaf, twice each, each the leaf it got before; agent-b may use TLS 1.2",
    async (_order, order) => {
      await startProxy();

      const seen: Record<string, Presented[]> = { [AGENT]: [], [CLASSICAL_AGENT]: [] };
      for (const agent of order) {
        const tunnel = await (agent === AGENT ? primaryTunnel() : classicalTunnel());
        seen[agent]?.push(presented(tunnel));
      }

      const [primaryLeaf, primaryAgain] = seen[AGENT] ?? [];
      const [classicalLeaf, classicalAgain] = seen[CLASSICAL_AGENT] ?? [];
      expect(primaryLeaf).toMatchObject(ON_PRIMARY);
      expect(classicalLeaf).toMatchObject(ON_CLASSICAL);
      expect(primaryAgain).toEqual(primaryLeaf);
      expect(classicalAgain).toEqual(classicalLeaf);
      expect(presented(await classicalTunnel({ maxVersion: "TLSv1.2" }))).toMatchObject({
        ...ON_CLASSICAL,
        protocol: "TLSv1.2",
        serial: classicalLeaf?.serial,
      });
    },
  );

  it.each<[string, Client, string]>([
    [
      "that offers X25519 alone",
      { ecdhCurve: "X25519" },
      "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
    ],
    ["that offers P-384 alone", { ecdhCurve: "P-384" }, "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE"],
    [
      "that speaks TLS 1.2 at most",
      { maxVersion: "TLSv1.2" },
      "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
    ],
  ])(
    "the default chain is held to TLS 1.3 and the hybrid groups: a client %s fails its handshake on it, and is served on the classical one",
    async (_title, client, code) => {
      await startProxy();

      await expect(primaryTunnel(client)).rejects.toMatchObject({ code });

      expect(presented(await classicalTunnel(client))).toMatchObject({
        type: "ec",
        curve: "secp384r1",
        authorized: true,
      });
    },
  );

  it("on the classical chain a TLS 1.2 client has to offer P-384, the leaf's curve, among its groups: with X25519 and P-256 alone its handshake fails, with P-384 beside X25519 it is served", async () => {
    await startProxy();

    await expect(
      classicalTunnel({ maxVersion: "TLSv1.2", ecdhCurve: "X25519:P-256" }),
    ).rejects.toMatchObject({ code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" });

    const served = await classicalTunnel({ maxVersion: "TLSv1.2", ecdhCurve: "X25519:P-384" });
    expect(presented(served)).toMatchObject({
      ...ON_CLASSICAL,
      protocol: "TLSv1.2",
      group: "X25519",
    });
  });

  it.each([
    ["user", USER_TOKEN],
    ["tool", TOOL_TOKEN],
  ])(
    "a token that is no agent's gets the primary chain under a named agent's id (%s)",
    async (_type, token) => {
      await startProxy();

      expect(presented(await primaryTunnel({}, token))).toMatchObject(ON_PRIMARY);
    },
  );

  it("an agent admitted without a token, by its declared uid, gets the chain its name gets: agent-b the classical one (the platform stubbed to linux)", async () => {
    await startProxy({ peerUid: async () => UID });
    onPlatform("linux", () => proxy.trustPeerUid(UID, CLASSICAL_AGENT, ["api-key"]));

    const tunnel = await openTunnel({
      port,
      authority: AUTHORITY,
      fields: [],
      ca: CLASSICAL.rootPem,
    });

    expect(presented(tunnel)).toMatchObject(ON_CLASSICAL);
  });
});

describe("a classical CA that ends while the proxy runs", () => {
  it("is 410 CERT_EXPIRED for its agent, though its leaf for the host was cached, reported with caller and operation; agent-a is served its chain as before", async () => {
    const short = createCa({ permittedHosts: HOSTS, validityDays: 1, algorithm: "p-384" });
    await startProxy({
      classical: {
        ...CLASSICAL_OPTIONS,
        chain: { certPem: short.certPem, keyPem: short.keyPem },
      },
    });
    const before = presented(await openTunnel(call(CLASSICAL_TOKEN, short.rootPem)));
    const primaryBefore = presented(await primaryTunnel());
    expect(before).toMatchObject(ON_CLASSICAL);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 2 * 86_400_000);

    const ended = await refusedConnect(AUTHORITY, fields(CLASSICAL_TOKEN));

    expect(ended.lines[0]).toBe("HTTP/1.1 410 Gone");
    expect(ended.body.error).toBe(ErrorCode.CERT_EXPIRED);
    expect(reports).toEqual([
      [
        ErrorCode.CERT_EXPIRED,
        410,
        { principal: CLASSICAL_AGENT, tokenless: false, operation: `CONNECT ${AUTHORITY}` },
      ],
    ]);
    expect(primaryBefore).toMatchObject(ON_PRIMARY);
    expect(presented(await primaryTunnel())).toEqual(primaryBefore);
  });
});

describe("an expired classical CA: the proxy holds its agents' names and no chain", () => {
  /** What the named agent's refusal of `OUTSIDE` leaves: its one row and its report. */
  const DENIED_ROW = [
    expect.objectContaining({ principal_id: CLASSICAL_AGENT, interface: "proxy" }),
    `CONNECT ${OUTSIDE}`,
    ErrorCode.PROXY_CONNECT_DENIED,
  ];
  const DENIED_REPORT = [
    ErrorCode.PROXY_CONNECT_DENIED,
    403,
    {
      principal: CLASSICAL_AGENT,
      tokenless: false,
      operation: `CONNECT ${OUTSIDE}`,
      reason: "ca",
    },
  ];
  const expiredReport = (authority: string) => [
    ErrorCode.INVALID_INPUT,
    501,
    { principal: CLASSICAL_AGENT, tokenless: false, operation: `CONNECT ${authority}` },
  ];

  it("the named agent's CONNECT to a host among the CA's names is 501 INVALID_INPUT, with no row and no charge, reported with its caller and its operation; agent-a is intercepted as before", async () => {
    await startProxy({ classical: EXPIRED_OPTIONS });

    const answer = await refusedConnect(AUTHORITY, fields(CLASSICAL_TOKEN));

    expect(answer.lines[0]).toBe("HTTP/1.1 501 Not Implemented");
    expect(answer.body).toEqual({ error: ErrorCode.INVALID_INPUT, message: EXPIRED_TEXT });
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
    expect(reports).toEqual([expiredReport(AUTHORITY)]);
    expect(presented(await primaryTunnel())).toMatchObject(ON_PRIMARY);
  });

  it("the named agent's CONNECT to a host outside the CA's names is 403 PROXY_CONNECT_DENIED in the reason ca's words, as beside a live one: one access.denied row, one charge and one report, a repeat in the window answered alike without any", async () => {
    await startProxy({ classical: EXPIRED_OPTIONS });

    const answers = [
      await refusedConnect(OUTSIDE, fields(CLASSICAL_TOKEN)),
      await refusedConnect(OUTSIDE, fields(CLASSICAL_TOKEN)),
    ];

    expect(answers.map(({ lines, body }) => [lines[0], body])).toEqual([
      ["HTTP/1.1 403 Forbidden", OUTSIDE_BODY],
      ["HTTP/1.1 403 Forbidden", OUTSIDE_BODY],
    ]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([DENIED_ROW]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(reports).toEqual([DENIED_REPORT]);
  });

  it("with a passConnect spec of its own the named agent is served as without a CA: a host among the CA's names that the spec admits is a blind tunnel with its proxy.pass row, one it does not admit 403 PROXY_CONNECT_DENIED reason spec; agent-a is intercepted as before", async () => {
    await startProxy({
      classical: EXPIRED_OPTIONS,
      passConnect: [{ agent: CLASSICAL_AGENT, entries: [{ host: PUBLIC, port: 443 }] }],
    });

    const blind = await connectBlind(`${PUBLIC}:443`, { fields: fields(CLASSICAL_TOKEN) });
    const denied = await refusedConnect(AUTHORITY, fields(CLASSICAL_TOKEN));

    expect(blind.head).toBe(ESTABLISHED);
    expect(sides).toHaveLength(0);
    expect(double.auditProxyPass.mock.calls.map(([, operation]) => operation)).toEqual([
      `CONNECT ${PUBLIC}:443`,
    ]);
    expect(denied.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(denied.body.error).toBe(ErrorCode.PROXY_CONNECT_DENIED);
    expect(reports).toEqual([
      [
        ErrorCode.PROXY_CONNECT_DENIED,
        403,
        {
          principal: CLASSICAL_AGENT,
          tokenless: false,
          operation: `CONNECT ${AUTHORITY}`,
          reason: "spec",
        },
      ],
    ]);
    expect(presented(await primaryTunnel())).toMatchObject(ON_PRIMARY);
  });

  it("another agent's passConnect spec does not carry the named agent, whatever it admits: a host among the CA's names stays 501, one outside them is 403 PROXY_CONNECT_DENIED reason ca with its row and its charge", async () => {
    await startProxy({
      classical: EXPIRED_OPTIONS,
      passConnect: [
        {
          agent: AGENT,
          entries: [
            { host: PUBLIC, port: 443 },
            { host: "evil.example", port: 443 },
          ],
        },
      ],
    });

    const expired = await refusedConnect(`${PUBLIC}:443`, fields(CLASSICAL_TOKEN));
    const denied = await refusedConnect(OUTSIDE, fields(CLASSICAL_TOKEN));

    expect([expired.lines[0], expired.body.message]).toEqual([
      "HTTP/1.1 501 Not Implemented",
      EXPIRED_TEXT,
    ]);
    expect([denied.lines[0], denied.body]).toEqual(["HTTP/1.1 403 Forbidden", OUTSIDE_BODY]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([DENIED_ROW]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(reports).toEqual([expiredReport(`${PUBLIC}:443`), DENIED_REPORT]);
  });
});

describe("onHandshakeFailed", () => {
  it("a handshake that fails on the primary chain is reported once an agent: agent-a's first of three, one the proxy ended, one its client ended and one the tunnel's deadline cut, with its name and the chain's algorithm alone, then another agent's", async () => {
    await startProxy();

    await refusedByProxy();
    await leaves(TOKENS.use, PARTIAL_HELLO);
    await cutByDeadline();
    expect(onHandshakeFailed.mock.calls).toStrictEqual([
      [{ agent: AGENT, keyAlgorithm: "ML-DSA-65" }],
    ]);

    await refusedByProxy(OTHER_TOKEN);

    expect(onHandshakeFailed.mock.calls).toStrictEqual([
      [{ agent: AGENT, keyAlgorithm: "ML-DSA-65" }],
      [{ agent: OTHER_AGENT, keyAlgorithm: "ML-DSA-65" }],
    ]);
  });

  it.each<[string, () => Promise<void>]>([
    ["its client ends it", () => leaves(TOKENS.use, PARTIAL_HELLO)],
    ["the tunnel's deadline cuts it", cutByDeadline],
  ])("agent-a's first failed handshake is reported where %s", async (_title, fails) => {
    await startProxy();

    await fails();

    expect(onHandshakeFailed.mock.calls).toStrictEqual([
      [{ agent: AGENT, keyAlgorithm: "ML-DSA-65" }],
    ]);
  });

  it.each<[string, string]>([
    ["a plain HTTP request", `GET / HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`],
    ["a CONNECT again", `CONNECT ${AUTHORITY} HTTP/1.1\r\nHost: ${AUTHORITY}\r\n\r\n`],
    ["an SSH client's banner", "SSH-2.0-OpenSSH_10.0\r\n"],
  ])(
    "a client that speaks no TLS behind its 200, %s, is not reported and does not spend its agent's call: a TLS handshake of the same agent that fails later is",
    async (_title, text) => {
      await startProxy();

      await leaves(TOKENS.use, Buffer.from(text, "latin1"));
      expect(sides).toHaveLength(1);
      expect(onHandshakeFailed).toHaveBeenCalledTimes(0);

      await refusedByProxy();
      expect(onHandshakeFailed.mock.calls).toStrictEqual([
        [{ agent: AGENT, keyAlgorithm: "ML-DSA-65" }],
      ]);
    },
  );

  it.each([
    ["one zero byte", Buffer.from([0])],
    ['the four bytes "GET "', Buffer.from("GET ", "latin1")],
  ])(
    "fewer bytes than a TLS record's header cannot be told from a hello's: a client that sends %s and leaves is reported",
    async (_title, bytes) => {
      await startProxy();

      await leaves(TOKENS.use, bytes);

      expect(onHandshakeFailed.mock.calls).toStrictEqual([
        [{ agent: AGENT, keyAlgorithm: "ML-DSA-65" }],
      ]);
    },
  );

  it("a TLS hello sent in the CONNECT's own write counts as the client's first byte: the handshake the proxy then ends is reported", async () => {
    await startProxy();

    await expect(
      openEagerTunnel(call(TOKENS.use, PRIMARY.rootPem, { maxVersion: "TLSv1.2" })),
    ).rejects.toMatchObject({ code: "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION" });
    await sidesClosed();

    expect(onHandshakeFailed.mock.calls).toStrictEqual([
      [{ agent: AGENT, keyAlgorithm: "ML-DSA-65" }],
    ]);
  });

  it.each<[string, () => Promise<unknown>]>([
    ["a classical agent's failed handshake", () => leaves(CLASSICAL_TOKEN, PARTIAL_HELLO)],
    [
      "a handshake that completes, its client gone after it",
      async () => {
        const tunnel = await primaryTunnel();
        // Ended, not destroyed: a destroy can drop the client's Finished, and the handshake with it.
        tunnel.socket?.end();
        await sidesClosed();
      },
    ],
    ["a client that leaves after its 200 without a TLS byte", () => leaves(TOKENS.use)],
    ["a user's failed handshake", () => refusedByProxy(USER_TOKEN)],
    ["a tool's failed handshake", () => refusedByProxy(TOOL_TOKEN)],
  ])(
    "is never called for %s, and is for agent-a's failed handshake after it",
    async (_title, runs) => {
      await startProxy();

      await runs();
      expect(sides).toHaveLength(1);
      expect(onHandshakeFailed).toHaveBeenCalledTimes(0);

      await refusedByProxy();
      expect(onHandshakeFailed).toHaveBeenCalledTimes(1);
    },
  );

  it("a handshake that close() cuts is not reported", async () => {
    await startProxy();
    const blind = await connectBlind(AUTHORITY);
    const side = sides[0]?.socket as Socket;
    const before = side.bytesRead;
    blind.socket.write(PARTIAL_HELLO);
    await vi.waitFor(() => expect(side.bytesRead).toBeGreaterThan(before));

    await proxy.close();
    await sidesClosed();

    expect(onHandshakeFailed).toHaveBeenCalledTimes(0);
  });

  it.each<[string, () => void]>([
    [
      "throws",
      () => {
        throw new Error("hook failed");
      },
    ],
    ["returns a rejected promise", () => Promise.reject(new Error("hook failed"))],
  ])(
    "a hook that %s goes nowhere: nothing goes unhandled and the agent's next CONNECT is served",
    async (_title, answer) => {
      let calls = 0;
      // No `vi.fn`: it handles the rejection of a promise it returns.
      await startProxy({
        onHandshakeFailed: () => {
          calls += 1;
          return answer();
        },
      });
      const unhandled = watchUnhandled();
      try {
        await expect(primaryTunnel({ maxVersion: "TLSv1.2" })).rejects.toThrow();
        await vi.waitFor(() => expect(calls).toBe(1));
        await new Promise((resolve) => setImmediate(resolve));
      } finally {
        unhandled.stop();
      }

      expect(unhandled.exceptions).toHaveLength(0);
      expect(unhandled.rejections).toHaveLength(0);
      expect(presented(await primaryTunnel())).toMatchObject(ON_PRIMARY);
    },
  );
});
