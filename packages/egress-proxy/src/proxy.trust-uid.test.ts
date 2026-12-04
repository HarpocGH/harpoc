import type { Socket } from "node:net";
import { getDefaultHighWaterMark } from "node:stream";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
  PROXY_PEER_LOOKUP_REPORT_MS,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import { createPeerUidLookup } from "./peer-uid.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { SECRET_VALUE, TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import {
  PROXY_CLIENT_TIMEOUT_MS,
  overflowThenEnd,
  proxyRequest,
  rawProxyConnection,
  rawProxyExchange,
  rawProxyExchangeEnding,
} from "./__fixtures__/proxy-client.js";
import { exchangeInTunnel, openEagerTunnel, openTunnel } from "./__fixtures__/tunnel-client.js";
import {
  CAN_SET_DEFAULT_CA,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

const CONSUMER = "agent1";
const PATTERNS = ["api-key"];
const UID = 1001;
const TRUSTED = proxySocketCaller(CONSUMER, PATTERNS);
const BUDGET_KEY = "agent:agent1";
const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };
const CHALLENGES = [
  'proxy-authenticate: Basic realm="harpoc"',
  'proxy-authenticate: Bearer realm="harpoc"',
];
const MISSING = { error: ErrorCode.INVALID_TOKEN, message: "Missing Proxy-Authorization header" };
const MALFORMED = {
  error: ErrorCode.INVALID_TOKEN,
  message: "Malformed Proxy-Authorization header",
};
/** The first bytes of a TLS record a client sends before the proxy's answer. */
const HELLO_BYTES = "\x16\x03\x01\x00\x05hello";
/** 999 fields after `Host`, so the next one is a request's 1 001st. */
const PADDING = Array.from({ length: 999 }, (_, i) => `p${String(i)}: a`);
const TABLE_HEADER =
  "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

let upstream: UpstreamFixture;
let double: EngineDouble;
let budget: RefusalBudget;
let charge: MockInstance<RefusalBudget["charge"]>;
let lookup: Mock<PeerUidLookup>;
let proxy: EgressProxy;
let port: number;
let errors: [ErrorCode, number][];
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
  errors = [];
});

afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(proxies.splice(0).map((created) => created.close()));
});

function makeProxy(extra: Partial<EgressProxyOptions> = {}): void {
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    refusalBudget: budget,
    peerUid: lookup,
    onError: (err, status) => errors.push([err.code, status]),
    ...extra,
  });
  proxies.push(proxy);
}

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  makeProxy(extra);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** `run` while `process.platform` reads `platform`: trustPeerUid's platform test reads it at the call. */
function onPlatform<T>(platform: NodeJS.Platform, run: () => T): T {
  const real = process.platform;
  Object.defineProperty(process, "platform", { value: platform, configurable: true });
  try {
    return run();
  } finally {
    Object.defineProperty(process, "platform", { value: real, configurable: true });
  }
}

function trust(patterns: readonly string[] = PATTERNS, consumer = CONSUMER): void {
  onPlatform("linux", () => proxy.trustPeerUid(UID, consumer, patterns));
}

const authority = (): string => `127.0.0.1:${upstream.port}`;
const connectText = (): string => `CONNECT ${authority()} HTTP/1.1\r\nHost: ${authority()}\r\n\r\n`;
const inTunnel = (fields = ""): string =>
  `GET /v1/messages HTTP/1.1\r\nHost: ${authority()}\r\nx-api-key: harpoc:api-key\r\n${fields}Connection: close\r\n\r\n`;
const headerless = (fields: string[] = [], target: number = port) =>
  openTunnel({ port: target, authority: authority(), fields, ca: CA.rootPem });

/** The status line and fields of a raw answer. */
function headOf(answer: string): string[] {
  return answer.slice(0, answer.indexOf("\r\n\r\n")).split("\r\n");
}

/** A header-less CONNECT after a refused trustPeerUid: 407, the lookup never asked. */
async function expectNothingTrusted(): Promise<void> {
  const answer = await headerless();
  expect(answer.established.startsWith("HTTP/1.1 407 ")).toBe(true);
  expect(lookup).not.toHaveBeenCalled();
}

/** The client's own line of /proc/net/tcp (LE) for an accepted socket: its remote end as local, its local end as remote. */
function clientLine(socket: Socket, uid: number): string {
  const column = (p: number | undefined): string =>
    `0100007F:${(p ?? 0).toString(16).toUpperCase().padStart(4, "0")}`;
  return `   7: ${column(socket.remotePort)} ${column(socket.localPort)} 01 00000000:00000000 00:00000000 00000000 ${String(uid).padStart(5)}        0 4242 1 0000000000000000 20 4 30 10 -1`;
}

/** Settles once the accepted socket has emitted `event` (an `error` before it does not reject); rejects when the read is aborted. */
function emitted(socket: Socket, event: "end" | "close", signal: AbortSignal): Promise<void> {
  if (event === "end" ? socket.readableEnded : socket.destroyed) return Promise.resolve();
  return new Promise((resolve, reject) => {
    socket.once(event, () => resolve());
    signal.addEventListener("abort", () => reject(new Error("the read was aborted")), {
      once: true,
    });
  });
}

/** No product event marks a client's end the proxy did not see: a bounded wait in which it could have. */
const unseen = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 100));

/**
 * The real lookup over a written table: each read waits for `hold` with the
 * socket last asked, then lists that socket's client line under `UID`;
 * `reading` settles when the first read begins.
 */
function heldLookup(
  hold: (socket: Socket, signal: AbortSignal) => Promise<unknown>,
  timeoutMs?: number,
): { peerUid: PeerUidLookup; reading: Promise<void> } {
  let asked: Socket | undefined;
  let begin = (): void => undefined;
  const reading = new Promise<void>((resolve) => {
    begin = resolve;
  });
  async function* table(path: string, signal: AbortSignal): AsyncIterable<string> {
    const socket = asked as Socket;
    begin();
    await hold(socket, signal);
    yield TABLE_HEADER;
    if (path === "/proc/net/tcp") yield clientLine(socket, UID);
  }
  const real = createPeerUidLookup({
    lines: table,
    platform: "linux",
    order: "LE",
    ...(timeoutMs === undefined ? {} : { timeoutMs }),
  });
  return {
    peerUid: (socket) => {
      asked = socket;
      return real(socket);
    },
    reading,
  };
}

describe("trustPeerUid", () => {
  it("writes one server.start row naming the consumer, the uid and the TCP listener's port and host, after the listener's own", async () => {
    await startProxy();

    trust();

    expect(double.auditServerStart.mock.calls).toEqual([
      [{ transport: "proxy", tokenless: false, port, host: "127.0.0.1" }],
      [
        {
          transport: "proxy",
          tokenless: true,
          consumer: CONSUMER,
          uid: UID,
          port,
          host: "127.0.0.1",
        },
      ],
    ]);
  });

  it("an unwritable start row is the refusal: no uid is trusted", async () => {
    await startProxy();
    double.auditServerStart.mockImplementationOnce(() => {
      throw VaultError.vaultLocked();
    });

    await expectVaultError(() => trust(), ErrorCode.VAULT_LOCKED);

    await expectNothingTrusted();
  });

  it.each(["win32", "darwin"] as const)(
    "on %s is refused INVALID_INPUT, writes no row and trusts no uid",
    async (platform) => {
      await startProxy();

      const err = await expectVaultError(
        () => onPlatform(platform, () => proxy.trustPeerUid(UID, CONSUMER, PATTERNS)),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message).toBe(
        `Egress proxy: a trusted uid is not supported on ${platform} (the peer's uid is read from Linux's /proc/net/tcp): uid 1001`,
      );
      expect(double.auditServerStart).toHaveBeenCalledTimes(1);
      await expectNothingTrusted();
    },
  );

  it("an empty list of secret-name patterns is refused INVALID_INPUT, writes no row and trusts no uid", async () => {
    await startProxy();

    const err = await expectVaultError(() => trust([]), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe(
      "Egress proxy: a trusted uid needs at least one secret-name pattern: uid 1001",
    );
    expect(double.auditServerStart).toHaveBeenCalledTimes(1);
    await expectNothingTrusted();
  });

  it("on a proxy that is closed is refused INVALID_INPUT and writes no row", async () => {
    await startProxy();
    await proxy.close();

    const err = await expectVaultError(() => trust(), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe("Egress proxy: the proxy is closed: uid 1001");
    expect(double.auditServerStart).toHaveBeenCalledTimes(1);
  });

  it("on a proxy with no TCP listener is refused INVALID_INPUT and writes no row", async () => {
    makeProxy();

    const err = await expectVaultError(() => trust(), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe("Egress proxy: a trusted uid needs the TCP listener: uid 1001");
    expect(double.auditServerStart).not.toHaveBeenCalled();
  });

  it("a uid already trusted is refused INVALID_INPUT, writes no row and keeps its consumer", async () => {
    await startProxy();
    trust();

    const err = await expectVaultError(() => trust(PATTERNS, "agent2"), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe("Egress proxy: uid 1001 is already trusted");
    expect(double.auditServerStart).toHaveBeenCalledTimes(2);
    const tunnel = await headerless();
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED]]);
    tunnel.socket?.destroy();
  });
});

describe("a CONNECT on the TCP listener where a uid is declared", () => {
  it("without Proxy-Authorization, whose lookup names the declared uid, is the consumer's: 200 after one gate call; the request inside it is gated again and resolved under the consumer's proxySocketCaller, its lease completed; a Proxy-Authorization sent inside it is ignored and never goes upstream; nothing verified", async () => {
    await startProxy();
    trust();

    const tunnel = await headerless();
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED]]);

    const answer = await exchangeInTunnel(
      tunnel.socket as TLSSocket,
      inTunnel(`Proxy-Authorization: Bearer ${TOKENS.revoked}\r\n`),
    );

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen).toHaveLength(1);
    expect(upstream.seen[0]?.headers["x-api-key"]).toBe(SECRET_VALUE);
    expect(upstream.seen[0]?.headers["proxy-authorization"]).toBeUndefined();
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED], [TRUSTED]]);
    expect(double.resolveForProxy.mock.calls[0]?.[1]).toEqual(TRUSTED);
    await vi.waitFor(() => expect(double.leases[0]?.complete).toHaveBeenCalled());
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.verifyToken).not.toHaveBeenCalled();
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["another uid", UID + 1],
    ["uid 0", 0],
    ["no uid", undefined],
  ])(
    "without Proxy-Authorization, whose lookup answers %s, is 407 with both challenges: nothing gated or verified",
    async (_title, answered) => {
      lookup.mockResolvedValue(answered);
      await startProxy();
      trust();

      const answer = await headerless();

      const lines = answer.established.split("\r\n");
      expect(lines[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
      expect(lines.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual(CHALLENGES);
      expect(JSON.parse(answer.body ?? "")).toEqual(MISSING);
      expect(lookup).toHaveBeenCalledTimes(1);
      expect(double.assertProxyConsumer).not.toHaveBeenCalled();
      expect(double.verifyToken).not.toHaveBeenCalled();
    },
  );

  it("whose lookup fails is 503 PROXY_PEER_LOOKUP_FAILED with retry-after: 1 every time, reported once in PROXY_PEER_LOOKUP_REPORT_MS under a faked clock however many fail", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    lookup.mockRejectedValue(VaultError.proxyPeerLookupFailed());
    await startProxy();
    trust();
    const failed = async (): Promise<string[]> => {
      const answer = await rawProxyExchange(port, connectText());
      const head = headOf(answer);
      expect(head[0]).toBe("HTTP/1.1 503 Service Unavailable");
      expect(head.filter((line) => line.startsWith("retry-after: "))).toEqual(["retry-after: 1"]);
      expect(head.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual([]);
      expect(JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4))).toEqual({
        error: ErrorCode.PROXY_PEER_LOOKUP_FAILED,
        message: "The peer lookup failed",
      });
      return head;
    };

    for (let i = 0; i < 3; i++) await failed();
    expect(errors).toEqual([[ErrorCode.PROXY_PEER_LOOKUP_FAILED, 503]]);
    vi.advanceTimersByTime(PROXY_PEER_LOOKUP_REPORT_MS - 1);
    await failed();
    expect(errors).toHaveLength(1);
    vi.advanceTimersByTime(1);
    await failed();
    await failed();

    expect(errors).toEqual([
      [ErrorCode.PROXY_PEER_LOOKUP_FAILED, 503],
      [ErrorCode.PROXY_PEER_LOOKUP_FAILED, 503],
    ]);
    expect(lookup).toHaveBeenCalledTimes(6);
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
  });

  it("a header-less plain request from the declared uid is 407 with both challenges: the lookup not called, nothing gated or sent upstream", async () => {
    await startProxy();
    trust();

    const reply = await proxyRequest({
      port,
      path: `/127.0.0.1:${upstream.port}/v1/messages`,
      headers: { "x-api-key": "harpoc:api-key" },
    });

    expect(reply.status).toBe(407);
    expect(reply.headers["proxy-authenticate"]).toBe('Basic realm="harpoc", Bearer realm="harpoc"');
    expect(JSON.parse(reply.body)).toEqual(MISSING);
    expect(lookup).not.toHaveBeenCalled();
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
    expect(upstream.seen).toHaveLength(0);
  });

  it.each([
    ["the listener the uid was declared on", false],
    ["a TCP listener bound after the declaration", true],
  ])(
    "whose Proxy-Authorization is its 1 001st header field is judged by that header, on %s: 401, never the consumer; the lookup not called",
    async (_title, later) => {
      await startProxy();
      trust();
      const target = later ? (await proxy.listenTcp(0, "127.0.0.1")).port : port;

      const answer = await headerless([...PADDING, "Proxy-Authorization: Bearer"], target);

      expect(answer.established.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
      expect(JSON.parse(answer.body ?? "")).toEqual(MALFORMED);
      expect(lookup).not.toHaveBeenCalled();
      expect(double.assertProxyConsumer).not.toHaveBeenCalled();
    },
  );

  it("a malformed Proxy-Authorization is 401, never the consumer: the lookup not called, nothing gated", async () => {
    await startProxy();
    trust();

    const answer = await headerless(["Proxy-Authorization: Bearer"]);

    expect(answer.established.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toEqual(MALFORMED);
    expect(lookup).not.toHaveBeenCalled();
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
  });

  it("a valid token sent unasked is judged by its token: no lookup, the request inside the tunnel verified again and never gated", async () => {
    await startProxy();
    trust();

    const tunnel = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(double.verifyToken.mock.calls).toEqual([[TOKENS.use], [TOKENS.use]]);
    expect(double.resolveForProxy.mock.calls[0]?.[1]).toEqual({
      principal_type: "agent",
      principal_id: "agent-a",
      interface: "proxy",
      remote_address: "127.0.0.1",
    });
    expect(lookup).not.toHaveBeenCalled();
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
  });
});

describe("no uid declared", () => {
  it("the lookup is never called, and the TCP listener keeps node's cap: a Proxy-Authorization as the 1 001st field is never judged", async () => {
    await startProxy();

    const bare = await headerless();
    const capped = await headerless([...PADDING, "Proxy-Authorization: Bearer"]);

    expect(bare.established.startsWith("HTTP/1.1 407 ")).toBe(true);
    // Node 24.13.1 drops a field past its cap (a header-less CONNECT, 407), on Windows and on Linux; 24.23.0 refuses the head 431 (seen on Linux).
    expect([
      "HTTP/1.1 407 Proxy Authentication Required",
      "HTTP/1.1 431 Request Header Fields Too Large",
    ]).toContain(capped.established.split("\r\n")[0]);
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe("the engine's gate on the uid's tunnel", () => {
  it("an inactive agent is 403 AGENT_INACTIVE at the CONNECT after one access.denied row naming CONNECT <host>:<port> and one charge; no tunnel", async () => {
    await startProxy();
    trust();
    double.assertProxyConsumer.mockImplementation(() => {
      throw VaultError.agentInactive(CONSUMER);
    });

    const answer = await headerless();

    expect(answer.established.startsWith("HTTP/1.1 403 Forbidden\r\n")).toBe(true);
    expect(answer.socket).toBeUndefined();
    expect(JSON.parse(answer.body ?? "")).toMatchObject({ error: ErrorCode.AGENT_INACTIVE });
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TRUSTED, `CONNECT ${authority()}`, ErrorCode.AGENT_INACTIVE],
    ]);
    expect(charge.mock.calls).toEqual([[BUDGET_KEY]]);
    expect(double.resolveForProxy).not.toHaveBeenCalled();
  });

  it("an agent deactivated after its tunnel opened: the request inside it is 403 AGENT_INACTIVE after one row naming the request and one charge; nothing resolved or sent upstream", async () => {
    await startProxy();
    trust();
    const tunnel = await headerless();
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    double.assertProxyConsumer.mockImplementation(() => {
      throw VaultError.agentInactive(CONSUMER);
    });

    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 403 ")).toBe(true);
    expect(answer).toContain(`"error":"${ErrorCode.AGENT_INACTIVE}"`);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TRUSTED, `GET ${upstream.origin}`, ErrorCode.AGENT_INACTIVE],
    ]);
    expect(charge.mock.calls).toEqual([[BUDGET_KEY]]);
    expect(double.resolveForProxy).not.toHaveBeenCalled();
    expect(upstream.seen).toHaveLength(0);
  });

  describe.skipIf(!CAN_SET_DEFAULT_CA)(
    "a pass-through inside it (the fixture CA trusted by default)",
    () => {
      let restore: () => void;

      beforeAll(() => {
        restore = trustFixtureCaByDefault();
      });

      afterAll(() => {
        restore();
      });

      it("meets the gate again and leaves one proxy.pass row as the tokenless consumer before the upstream records the request; nothing resolved", async () => {
        await startProxy();
        trust();
        const seenAtRow: number[] = [];
        double.auditProxyPass.mockImplementation(() => {
          seenAtRow.push(upstream.seen.length);
        });
        const tunnel = await headerless();

        const answer = await exchangeInTunnel(
          tunnel.socket as TLSSocket,
          `GET /plain HTTP/1.1\r\nHost: ${authority()}\r\nConnection: close\r\n\r\n`,
        );

        expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
        expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED], [TRUSTED]]);
        expect(double.auditProxyPass.mock.calls).toEqual([
          [TRUSTED, `GET ${upstream.origin}`, undefined],
        ]);
        expect(seenAtRow).toEqual([0]);
        expect(double.resolveForProxy).not.toHaveBeenCalled();
      });
    },
  );
});

describe("the client's bytes and its end while the lookup is held (review focus 1 and 2)", () => {
  it("a client that writes its TLS hello in the CONNECT's own write, the lookup held for 50 ms: the handshake completes and the tunnel serves", async () => {
    lookup.mockImplementation(() => new Promise((resolve) => setTimeout(() => resolve(UID), 50)));
    await startProxy();
    trust();

    const tunnel = await openEagerTunnel({
      port,
      authority: authority(),
      fields: [],
      ca: CA.rootPem,
    });
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen).toHaveLength(1);
  });

  it("a client that writes its TLS hello right after the CONNECT, while the lookup is held for 50 ms: the hello arrives during the hold, the handshake completes and the tunnel serves", async () => {
    let atCall = 0;
    let atRelease = 0;
    let called = (): void => undefined;
    const lookedUp = new Promise<void>((resolve) => {
      called = resolve;
    });
    lookup.mockImplementation((socket) => {
      atCall = socket.bytesRead;
      called();
      return new Promise((resolve) =>
        setTimeout(() => {
          atRelease = socket.bytesRead;
          resolve(UID);
        }, 50),
      );
    });
    await startProxy();
    trust();

    const tunnel = await openEagerTunnel({
      port,
      authority: authority(),
      fields: [],
      ca: CA.rootPem,
      helloAfter: lookedUp,
    });
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    expect(atRelease).toBeGreaterThan(atCall);
    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen).toHaveLength(1);
  });

  it("with the real lookup, its table held 50 ms: a client whose TLS hello arrives during the read gets the uid's tunnel and the handshake completes", async () => {
    let grew = false;
    const held = heldLookup(async (socket) => {
      const before = socket.bytesRead;
      await new Promise((resolve) => setTimeout(resolve, 50));
      grew = socket.bytesRead > before;
    });
    await startProxy({ peerUid: held.peerUid });
    trust();

    const tunnel = await openEagerTunnel({
      port,
      authority: authority(),
      fields: [],
      ca: CA.rootPem,
      helloAfter: held.reading,
    });
    expect(tunnel.established).toBe("HTTP/1.1 200 Connection Established");
    expect(grew).toBe(true);
    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED], [TRUSTED]]);
  });

  it.each([
    ["in the CONNECT's own write", HELLO_BYTES, ""],
    ["during the read, where they wait unread behind the CONNECT", "", HELLO_BYTES],
  ])(
    "with the real lookup held: a client that sends its hello bytes %s and then half-closes is 407 — the lookup saw the half-close — with no 200 and no tunnel; the next CONNECT is served",
    async (_title, early, late) => {
      const held = heldLookup((socket, signal) => emitted(socket, "end", signal), 1_000);
      await startProxy({ peerUid: held.peerUid });
      trust();

      const answer = await rawProxyExchangeEnding(
        port,
        connectText() + early,
        held.reading,
        "end",
        late,
      );

      const head = headOf(answer);
      expect(head[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
      expect(head.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual(CHALLENGES);
      expect(answer.includes("200 Connection Established")).toBe(false);
      expect(double.assertProxyConsumer).not.toHaveBeenCalled();
      const next = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
      expect(next.established).toBe("HTTP/1.1 200 Connection Established");
      next.socket?.destroy();
    },
  );

  it("with the real lookup held: a client that sends its hello bytes during the read and then resets is answered nothing — no gate, no row, nothing reported, no unhandled error; the next CONNECT is served", async () => {
    const held = heldLookup((socket, signal) => emitted(socket, "close", signal), 1_000);
    await startProxy({ peerUid: held.peerUid });
    trust();

    const answer = await rawProxyExchangeEnding(
      port,
      connectText(),
      held.reading,
      "reset",
      HELLO_BYTES,
    );

    expect(answer).toBe("");
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(errors).toEqual([]);
    const next = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
    expect(next.established).toBe("HTTP/1.1 200 Connection Established");
    next.socket?.destroy();
  });

  it.each([
    ["the doubled lookup", "half-closes", "end"],
    ["the doubled lookup", "resets", "reset"],
    ["the real lookup, its table held", "half-closes", "end"],
    ["the real lookup, its table held", "resets", "reset"],
  ] as const)(
    "%s: a client that sends past the hold's mark while the lookup is pending and then %s is closed unanswered at the mark — no gate, no tunnel, no 200, nothing reported; the next CONNECT is served",
    async (kind, _title, ending) => {
      let issued = (): void => undefined;
      const ended = new Promise<void>((resolve) => {
        issued = resolve;
      });
      let proxySide: Socket | undefined;
      let asked = (): void => undefined;
      const asking = new Promise<void>((resolve) => {
        asked = resolve;
      });
      let looked = (): void => undefined;
      const lookedUp = new Promise<void>((resolve) => {
        looked = resolve;
      });
      const hold = (socket: Socket, signal: AbortSignal): Promise<unknown> => {
        proxySide = socket;
        asked();
        return Promise.race([emitted(socket, "close", signal), ended.then(unseen)]);
      };
      const inner: PeerUidLookup =
        kind === "the doubled lookup"
          ? async (socket) => {
              await hold(socket, new AbortController().signal);
              return UID;
            }
          : heldLookup(hold).peerUid;
      await startProxy({ peerUid: (socket) => inner(socket).finally(looked) });
      trust();

      const client = rawProxyConnection(port);
      client.socket.write(connectText());
      await asking;
      await overflowThenEnd(client.socket, proxySide as Socket, ending);
      issued();
      await lookedUp;
      await new Promise((resolve) => setImmediate(resolve));

      expect((await client.answer).length).toBe(0);
      expect(double.assertProxyConsumer).not.toHaveBeenCalled();
      expect(errors).toEqual([]);
      const next = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
      expect(next.established).toBe("HTTP/1.1 200 Connection Established");
      next.socket?.destroy();
    },
  );

  it("a client whose bytes behind the CONNECT reach the hold's mark, those read with the CONNECT itself counted, is closed unanswered — no gate, no tunnel, nothing reported", async () => {
    const written = Buffer.concat([
      Buffer.from(connectText()),
      Buffer.alloc(getDefaultHighWaterMark(false), 0x61),
    ]);
    let proxySide: Socket | undefined;
    lookup.mockImplementation(async (socket) => {
      proxySide = socket;
      const deadline = Date.now() + PROXY_CLIENT_TIMEOUT_MS;
      while (!socket.destroyed && socket.bytesRead < written.length) {
        if (Date.now() > deadline) throw new Error("the proxy never read the client's bytes");
        await new Promise((resolve) => setImmediate(resolve));
      }
      return UID;
    });
    await startProxy();
    trust();

    const client = rawProxyConnection(port);
    client.socket.write(written);

    expect((await client.answer).length).toBe(0);
    await new Promise((resolve) => setImmediate(resolve));
    expect(proxySide?.destroyed).toBe(true);
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
    expect(errors).toEqual([]);
  });

  it("close() while a lookup is held destroys the CONNECT's connection and resolves without waiting for it; the lookup's later answer opens nothing", async () => {
    let called = (): void => undefined;
    const lookedUp = new Promise<void>((resolve) => {
      called = resolve;
    });
    let answerLookup: (uid: number | undefined) => void = () => undefined;
    lookup.mockImplementation(() => {
      called();
      return new Promise((resolve) => {
        answerLookup = resolve;
      });
    });
    await startProxy();
    trust();
    const exchanged = rawProxyExchange(port, connectText());
    await lookedUp;

    await proxy.close();

    expect(await exchanged).toBe("");
    answerLookup(UID);
    await new Promise((resolve) => setImmediate(resolve));
    expect(double.assertProxyConsumer).not.toHaveBeenCalled();
  });
});
