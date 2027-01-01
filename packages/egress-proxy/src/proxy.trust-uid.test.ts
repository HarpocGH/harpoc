import { mkdtempSync, rmSync } from "node:fs";
import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
  MAX_PROXY_UNTRUSTED_UID_REPORTS,
  PROXY_CONNECT_HOLD_BYTES,
  PROXY_PEER_LOOKUP_REPORT_MS,
  PROXY_UNTRUSTED_UID_REPORT_MS,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import { createPeerUidLookup } from "./peer-uid.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported, ProxyServed } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { SECRET_VALUE, TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { onPlatform } from "./__fixtures__/platform.js";
import {
  MISSING_ANSWER,
  OVERFLOW_BYTES,
  PROXY_CLIENT_TIMEOUT_MS,
  overflowThenEnd,
  proxyRequest,
  rawProxyConnection,
  rawProxyExchange,
  rawProxyExchangeEnding,
} from "./__fixtures__/proxy-client.js";
import {
  ESTABLISHED,
  answerInTunnel,
  connectText,
  exchangeInTunnel,
  fields,
  openEagerTunnel,
  openTunnel,
} from "./__fixtures__/tunnel-client.js";
import { startUpstream, trustFixtureCaByDefault } from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

const CONSUMER = "agent1";
const PATTERNS = ["api-key"];
const UID = 1001;
const MARKER = "zq-foreign-text-marker";
const TRUSTED = proxySocketCaller(CONSUMER, PATTERNS, "uid");
const BUDGET_KEY = "agent:agent1";
const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };
const CHALLENGES = [
  'proxy-authenticate: Basic realm="harpoc"',
  'proxy-authenticate: Bearer realm="harpoc"',
];
const MISSING = { error: ErrorCode.INVALID_TOKEN, message: "Missing Proxy-Authorization header" };
const EXPIRED = { error: ErrorCode.TOKEN_EXPIRED, message: "Token expired" };
const MALFORMED = {
  error: ErrorCode.INVALID_TOKEN,
  message: "Malformed Proxy-Authorization header",
};
const NOT_SERVED = {
  error: ErrorCode.ACCESS_DENIED,
  message: "Access denied: The trusted uid does not serve this secret",
};
/** What a report names of the uid's consumer. */
const CONSUMER_REPORTED: ProxyReported = { principal: CONSUMER, tokenless: true, trustedBy: "uid" };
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
/** Each report's object, in the order of `errors`. */
let named: (ProxyReported | undefined)[];
let served: ProxyServed[];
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
  named = [];
  served = [];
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
    onError: (err, status, reported) => {
      errors.push([err.code, status]);
      named.push(reported);
    },
    onServed: (each) => served.push(each),
    ...extra,
  });
  proxies.push(proxy);
}

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  makeProxy(extra);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** `proxy.trustPeerUid(uid, consumer, patterns)` while `process.platform` reads `platform`: its platform test reads it at the call. */
function trustOn(
  platform: NodeJS.Platform,
  patterns: readonly string[] = PATTERNS,
  consumer = CONSUMER,
  uid = UID,
): void {
  onPlatform(platform, () => proxy.trustPeerUid(uid, consumer, patterns));
}

function trust(patterns: readonly string[] = PATTERNS, consumer = CONSUMER, uid = UID): void {
  trustOn("linux", patterns, consumer, uid);
}

const authority = (): string => `127.0.0.1:${upstream.port}`;
const inTunnel = (extra = ""): string =>
  `GET /v1/messages HTTP/1.1\r\nHost: ${authority()}\r\nx-api-key: harpoc:api-key\r\n${extra}Connection: close\r\n\r\n`;
const headerless = (lines: string[] = [], target: number = port) =>
  openTunnel({ port: target, authority: authority(), fields: lines, ca: CA.rootPem });

/** The status line and fields of a raw answer. */
function headOf(answer: string): string[] {
  return answer.slice(0, answer.indexOf("\r\n\r\n")).split("\r\n");
}

/** A header-less CONNECT after a refused trustPeerUid: 407, the lookup never asked. */
async function expectNothingTrusted(): Promise<void> {
  const answer = await headerless();
  expect(answer.established.startsWith("HTTP/1.1 407 ")).toBe(true);
  expect(lookup).toHaveBeenCalledTimes(0);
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
      [
        {
          transport: "proxy",
          tokenless: false,
          port,
          host: "127.0.0.1",
          proxyCa: { algorithm: "ML-DSA-65" },
        },
      ],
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

  it("a start row that throws no VaultError is INTERNAL_ERROR in fixed words, never its text: no uid is trusted", async () => {
    await startProxy();
    double.auditServerStart.mockImplementationOnce(() => {
      throw new Error(MARKER);
    });

    const err = await expectVaultError(() => trust(), ErrorCode.INTERNAL_ERROR);
    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(
      "Egress proxy: the start for uid 1001 could not be recorded (unknown error)",
    );

    await expectNothingTrusted();
  });

  it.each(["win32", "darwin"] as const)(
    "on %s is refused INVALID_INPUT, writes no row and trusts no uid",
    async (platform) => {
      await startProxy();

      const err = await expectVaultError(() => trustOn(platform), ErrorCode.INVALID_INPUT);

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
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("a uid already trusted is refused INVALID_INPUT, writes no row and keeps its consumer", async () => {
    await startProxy();
    trust();

    const err = await expectVaultError(() => trust(PATTERNS, "agent2"), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe("Egress proxy: uid 1001 is already trusted");
    expect(double.auditServerStart).toHaveBeenCalledTimes(2);
    const tunnel = await headerless();
    expect(tunnel.established).toBe(ESTABLISHED);
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED]]);
    tunnel.socket?.destroy();
  });
});

describe("a CONNECT on the TCP listener where a uid is declared", () => {
  it("without Proxy-Authorization, whose lookup names the declared uid, is the consumer's: 200 after one gate call; the request inside it is gated again and resolved under the consumer's proxySocketCaller, its lease completed; a Proxy-Authorization sent inside it is ignored and never goes upstream; nothing verified", async () => {
    await startProxy();
    trust();

    const tunnel = await headerless();
    expect(tunnel.established).toBe(ESTABLISHED);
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
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it("without Proxy-Authorization, whose lookup names the declared uid: the request inside its tunnel is served as tokenless, its principal the consumer, the way it came in its uid", async () => {
    await startProxy();
    trust();
    const tunnel = await headerless();
    expect(tunnel.established).toBe(ESTABLISHED);

    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    await vi.waitFor(() => expect(served).toHaveLength(1));
    expect(served).toStrictEqual([
      {
        method: "GET",
        target: upstream.origin,
        status: 200,
        principal: CONSUMER,
        handle: "secret://api-key",
        tokenless: true,
        trustedBy: "uid",
      },
    ]);
  });

  it.each([
    ["another uid", UID + 1, UID + 1],
    ["uid 0", 0, 0],
    ["no uid", undefined, null],
  ])(
    "without Proxy-Authorization, whose lookup answers %s, is the missing credential's 407 byte for byte, reported with that uid (null for none) and its target: nothing gated or verified, no row, no charge",
    async (_title, answered, uid) => {
      lookup.mockResolvedValue(answered);
      await startProxy();
      trust();

      const answer = await headerless();

      expect(`${answer.established}\r\n\r\n${answer.body ?? ""}`).toBe(MISSING_ANSWER);
      expect(errors).toEqual([[ErrorCode.INVALID_TOKEN, 407]]);
      expect(named).toStrictEqual([{ uid, operation: `CONNECT ${authority()}` }]);
      expect(lookup).toHaveBeenCalledTimes(1);
      expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
      expect(double.verifyToken).toHaveBeenCalledTimes(0);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
      expect(charge).toHaveBeenCalledTimes(0);
    },
  );

  it("whose lookup fails is 503 PROXY_PEER_LOOKUP_FAILED with retry-after: 1 every time, reported once in PROXY_PEER_LOOKUP_REPORT_MS under a faked clock however many fail", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    lookup.mockRejectedValue(VaultError.proxyPeerLookupFailed());
    await startProxy();
    trust();
    const failed = async (): Promise<string[]> => {
      const answer = await rawProxyExchange(port, connectText(authority(), []));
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
    expect(named).toEqual([undefined, undefined]);
    expect(lookup).toHaveBeenCalledTimes(6);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
  });

  it("a header-less plain request from the declared uid is 407 with both challenges, reported with nothing beside its code: the lookup not called, nothing gated or sent upstream", async () => {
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
    expect(errors).toEqual([[ErrorCode.INVALID_TOKEN, 407]]);
    expect(named).toEqual([undefined]);
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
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
      expect(lookup).toHaveBeenCalledTimes(0);
      expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
    },
  );

  it("on a kept-alive connection that answered one request before the trust, a CONNECT whose malformed Proxy-Authorization is its 1 001st header field is judged by that header: 401, never the consumer; the lookup not called", async () => {
    await startProxy();
    const { socket, answer } = rawProxyConnection(port);
    const answered = new Promise<void>((resolve) => socket.once("data", () => resolve()));
    socket.write(
      `GET /${authority()}/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:${String(port)}\r\n\r\n`,
    );
    await answered;
    trust();

    socket.write(connectText(authority(), [...PADDING, "Proxy-Authorization: Bearer"]));
    const both = await answer;

    expect(both.match(/HTTP\/1\.1 \d{3} [^\r]*/g)).toEqual([
      "HTTP/1.1 407 Proxy Authentication Required",
      "HTTP/1.1 401 Unauthorized",
    ]);
    expect(JSON.parse(both.slice(both.lastIndexOf("\r\n\r\n") + 4))).toEqual(MALFORMED);
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
  });

  it("a malformed Proxy-Authorization is 401, never the consumer: the lookup not called, nothing gated", async () => {
    await startProxy();
    trust();

    const answer = await headerless(["Proxy-Authorization: Bearer"]);

    expect(answer.established.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toEqual(MALFORMED);
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
  });

  it("a valid token sent unasked is judged by its token: no lookup, the request inside the tunnel verified again and never gated", async () => {
    await startProxy();
    trust();

    const tunnel = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
    expect(tunnel.established).toBe(ESTABLISHED);
    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(double.verifyToken.mock.calls).toEqual([[TOKENS.use], [TOKENS.use]]);
    expect(double.resolveForProxy.mock.calls[0]?.[1]).toEqual({
      principal_type: "agent",
      principal_id: "agent-a",
      token_id: "jti-1",
      token_expires_at: 4_102_444_800_000,
      interface: "proxy",
      remote_address: "127.0.0.1",
    });
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
  });
});

describe("a CONNECT on proxy.sock where a uid is declared", () => {
  // A proxy.sock exists on POSIX only: proxy.listen.test.ts holds its refusal on Windows.
  it.skipIf(process.platform === "win32")(
    "without Proxy-Authorization is the missing credential's 407 byte for byte, reported with nothing beside its code: the lookup, which would name the declared uid, never called; nothing gated, no row, no charge — and the same CONNECT on the TCP listener after it is 200, the lookup called once",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "harpoc-uid-sock-"));
      try {
        await startProxy();
        trust();
        const path = join(dir, "proxy.sock");
        await proxy.listenSocket(path);

        const answer = await openTunnel({
          socketPath: path,
          authority: authority(),
          fields: [],
          ca: CA.rootPem,
        });
        answer.socket?.destroy();

        expect(`${answer.established}\r\n\r\n${answer.body ?? ""}`).toBe(MISSING_ANSWER);
        expect(errors).toEqual([[ErrorCode.INVALID_TOKEN, 407]]);
        expect(named).toStrictEqual([undefined]);
        expect(lookup).toHaveBeenCalledTimes(0);
        expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
        expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
        expect(charge).toHaveBeenCalledTimes(0);

        const onTcp = await headerless();
        onTcp.socket?.destroy();

        expect(onTcp.established.split("\r\n")[0]).toBe(ESTABLISHED);
        expect(lookup).toHaveBeenCalledTimes(1);
      } finally {
        await proxy.close();
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );
});

describe("no uid declared", () => {
  it("the lookup is never called, and the TCP listener reads every field: a malformed Proxy-Authorization as the 1 001st field is judged, 401", async () => {
    await startProxy();

    const bare = await headerless();
    const judged = await headerless([...PADDING, "Proxy-Authorization: Bearer"]);

    expect(bare.established.startsWith("HTTP/1.1 407 ")).toBe(true);
    expect(judged.established.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
    expect(JSON.parse(judged.body ?? "")).toEqual(MALFORMED);
    expect(lookup).toHaveBeenCalledTimes(0);
  });

  // A proxy.sock exists on POSIX only: proxy.listen.test.ts holds its refusal on Windows.
  it.skipIf(process.platform === "win32")(
    "a proxy.sock keeps node's cap: a Proxy-Authorization as the 1 001st field is never judged",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "harpoc-uid-sock-"));
      try {
        makeProxy();
        const path = join(dir, "proxy.sock");
        await proxy.listenSocket(path);

        const capped = await openTunnel({
          socketPath: path,
          authority: authority(),
          fields: [...PADDING, "Proxy-Authorization: Bearer"],
          ca: CA.rootPem,
        });
        capped.socket?.destroy();

        // node drops a field past its cap (a header-less CONNECT, 407) or refuses the head 431, by its release
        expect([
          "HTTP/1.1 407 Proxy Authentication Required",
          "HTTP/1.1 431 Request Header Fields Too Large",
        ]).toContain(capped.established.split("\r\n")[0]);
      } finally {
        await proxy.close();
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  it("a header-less CONNECT is the missing credential's 407 byte for byte, reported with nothing beside its code: the lookup never called", async () => {
    await startProxy();

    const answer = await rawProxyExchange(port, connectText(authority(), []));

    expect(answer).toBe(MISSING_ANSWER);
    expect(errors).toEqual([[ErrorCode.INVALID_TOKEN, 407]]);
    expect(named).toEqual([undefined]);
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
  });
});

describe("a header-less CONNECT from a uid no spec names: the missing credential's 407, its report naming the uid where due (§ 5.3)", () => {
  /** The uid these rows declare: the lookup's `UID` is one no spec names here. */
  const DECLARED = 1000;
  const TARGET = "example.com:443";
  const reportedFor = (uid: number | null): ProxyReported => ({
    uid,
    operation: `CONNECT ${TARGET}`,
  });
  const refusedAt = (target = TARGET): Promise<string> =>
    rawProxyExchange(port, connectText(target, []));

  async function startDeclaring(): Promise<void> {
    await startProxy();
    trust(PATTERNS, CONSUMER, DECLARED);
  }

  /** No row, no charge, nothing gated or verified. */
  function expectUnrecorded(): void {
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
  }

  it.each([
    ["uid 1001", UID, UID],
    ["no uid (the key null)", undefined, null],
  ])(
    "whose lookup names %s is reported with it and its target at 0 ms, with nothing beside its code 30 s later, with both again at exactly PROXY_UNTRUSTED_UID_REPORT_MS under a faked clock; each the missing credential's 407 byte for byte, no row, no charge",
    async (_title, answered, uid) => {
      vi.useFakeTimers({ toFake: ["performance"] });
      lookup.mockResolvedValue(answered);
      await startDeclaring();

      expect(performance.now()).toBe(0);
      const answers = [await refusedAt()];
      vi.advanceTimersByTime(30_000);
      answers.push(await refusedAt());
      vi.advanceTimersByTime(PROXY_UNTRUSTED_UID_REPORT_MS - 30_000);
      answers.push(await refusedAt());

      expect(answers).toEqual([MISSING_ANSWER, MISSING_ANSWER, MISSING_ANSWER]);
      expect(errors).toEqual([
        [ErrorCode.INVALID_TOKEN, 407],
        [ErrorCode.INVALID_TOKEN, 407],
        [ErrorCode.INVALID_TOKEN, 407],
      ]);
      expect(named).toStrictEqual([reportedFor(uid), undefined, reportedFor(uid)]);
      expect(lookup).toHaveBeenCalledTimes(3);
      expectUnrecorded();
    },
  );

  it("64 keys in one minute, null among them, are each reported once and a sixty-fifth uid with nothing beside its code; in the next minute the sixty-fifth and a key of the last minute are reported again, under a faked clock; each the missing credential's 407 byte for byte, no row, no charge", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    const numbered = Array.from(
      { length: MAX_PROXY_UNTRUSTED_UID_REPORTS - 1 },
      (_, i) => 2000 + i,
    );
    const sixtyFifth = 2000 + numbered.length;
    const lookedUp: (number | undefined)[] = [
      ...numbered,
      undefined,
      sixtyFifth,
      sixtyFifth,
      undefined,
    ];
    lookup.mockImplementation(async () => lookedUp.shift());
    await startDeclaring();

    const answers: string[] = [];
    for (let i = 0; i <= MAX_PROXY_UNTRUSTED_UID_REPORTS; i++) answers.push(await refusedAt());
    vi.advanceTimersByTime(PROXY_UNTRUSTED_UID_REPORT_MS);
    answers.push(await refusedAt(), await refusedAt());

    expect(lookedUp).toEqual([]);
    expect(answers).toHaveLength(MAX_PROXY_UNTRUSTED_UID_REPORTS + 3);
    expect(answers.filter((answer) => answer !== MISSING_ANSWER)).toEqual([]);
    expect(errors).toEqual(answers.map(() => [ErrorCode.INVALID_TOKEN, 407]));
    expect(named).toStrictEqual([
      ...numbered.map(reportedFor),
      reportedFor(null),
      undefined,
      reportedFor(sixtyFifth),
      reportedFor(null),
    ]);
    expectUnrecorded();
  });

  it("a target without a port is reported with its uid alone: the missing credential's 407 byte for byte, no row, no charge", async () => {
    await startDeclaring();

    const answer = await refusedAt("example.com");

    expect(answer).toBe(MISSING_ANSWER);
    expect(errors).toEqual([[ErrorCode.INVALID_TOKEN, 407]]);
    expect(named).toStrictEqual([{ uid: UID }]);
    expectUnrecorded();
  });

  it("a CONNECT closed unanswered at the hold's mark while its uid is looked up is reported nothing and fills no key: the uid's next CONNECT is reported with it", async () => {
    lookup.mockImplementationOnce(async (socket) => {
      const deadline = Date.now() + PROXY_CLIENT_TIMEOUT_MS;
      while (!socket.destroyed) {
        if (Date.now() > deadline) throw new Error("the proxy never closed the connection");
        await new Promise((resolve) => setImmediate(resolve));
      }
      return UID;
    });
    await startDeclaring();

    const client = rawProxyConnection(port);
    client.socket.write(
      Buffer.concat([Buffer.from(connectText(TARGET, [])), Buffer.alloc(OVERFLOW_BYTES, 0x61)]),
    );
    expect((await client.answer).length).toBe(0);
    await new Promise((resolve) => setImmediate(resolve));
    expect(errors).toEqual([]);
    const answer = await refusedAt();

    expect(answer).toBe(MISSING_ANSWER);
    expect(errors).toEqual([[ErrorCode.INVALID_TOKEN, 407]]);
    expect(named).toStrictEqual([reportedFor(UID)]);
    expect(lookup).toHaveBeenCalledTimes(2);
    expectUnrecorded();
  });

  it("a CONNECT that carries Proxy-Authorization is judged by it, never by its uid: an expired token's 407 is reported with nothing beside its code, the lookup not called", async () => {
    await startDeclaring();

    const answer = await rawProxyExchange(port, connectText(TARGET, fields(TOKENS.expired)));

    expect(headOf(answer)[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
    expect(JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4))).toEqual(EXPIRED);
    expect(errors).toEqual([[ErrorCode.TOKEN_EXPIRED, 407]]);
    expect(named).toEqual([undefined]);
    expect(lookup).toHaveBeenCalledTimes(0);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(charge).toHaveBeenCalledTimes(0);
  });

  // A trusted socket exists on POSIX only (proxy.trusted-socket.test.ts).
  it.skipIf(process.platform === "win32")(
    "on a trusted socket a CONNECT that carries Proxy-Authorization is judged by it: an expired token's 407 is reported with nothing beside its code, the lookup not called",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "harpoc-uid-407-"));
      try {
        await startDeclaring();
        const path = join(dir, "proxy-trusted.sock");
        await proxy.listenTrustedSocket(path, CONSUMER, PATTERNS);

        const answer = await rawProxyExchange(path, connectText(TARGET, fields(TOKENS.expired)));

        expect(headOf(answer)[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
        expect(JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4))).toEqual(EXPIRED);
        expect(errors).toEqual([[ErrorCode.TOKEN_EXPIRED, 407]]);
        expect(named).toEqual([undefined]);
        expect(lookup).toHaveBeenCalledTimes(0);
        expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
        expect(charge).toHaveBeenCalledTimes(0);
      } finally {
        await proxy.close();
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );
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
    expect(named).toEqual([{ operation: `CONNECT ${authority()}`, ...CONSUMER_REPORTED }]);
    expect(charge.mock.calls).toEqual([[BUDGET_KEY]]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
  });

  it("a raw fault of the gate at the CONNECT is the generic 500, reported with nothing beside its code", async () => {
    await startProxy();
    trust();
    double.assertProxyConsumer.mockImplementation(() => {
      throw new Error("not a refusal");
    });

    const answer = await headerless();

    expect(answer.established.startsWith("HTTP/1.1 500 Internal Server Error\r\n")).toBe(true);
    expect(JSON.parse(answer.body ?? "")).toEqual({
      error: ErrorCode.INTERNAL_ERROR,
      message: "Internal proxy error",
    });
    expect(errors).toEqual([[ErrorCode.INTERNAL_ERROR, 500]]);
    expect(named).toEqual([undefined]);
  });

  it("an agent deactivated after its tunnel opened: the request inside it is 403 AGENT_INACTIVE after one row naming the request and one charge; nothing resolved or sent upstream", async () => {
    await startProxy();
    trust();
    const tunnel = await headerless();
    expect(tunnel.established).toBe(ESTABLISHED);
    double.assertProxyConsumer.mockImplementation(() => {
      throw VaultError.agentInactive(CONSUMER);
    });

    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 403 ")).toBe(true);
    expect(answer).toContain(`"error":"${ErrorCode.AGENT_INACTIVE}"`);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TRUSTED, `GET ${upstream.origin}`, ErrorCode.AGENT_INACTIVE],
    ]);
    expect(named).toEqual([{ operation: `GET ${upstream.origin}`, ...CONSUMER_REPORTED }]);
    expect(charge.mock.calls).toEqual([[BUDGET_KEY]]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  it.each([
    [ErrorCode.AGENT_INACTIVE, 403, () => VaultError.agentInactive(CONSUMER)],
    [ErrorCode.AGENT_NOT_FOUND, 404, () => VaultError.agentNotFound(CONSUMER)],
  ] as const)(
    "an agent that ends behind that gate: %s (%i) out of resolveForProxy stays a refusal of the consumer, charged and reported each time, with no challenge and the tunnel left open",
    async (code, status, refusal) => {
      await startProxy();
      trust();
      const tunnel = await headerless();
      double.resolveForProxy.mockImplementation(() => Promise.reject(refusal()));
      const request = inTunnel().replace("Connection: close\r\n", "");

      for (let i = 0; i < 2; i++) {
        const answer = await answerInTunnel(tunnel.socket as TLSSocket, request);
        expect(answer.startsWith(`HTTP/1.1 ${String(status)} `)).toBe(true);
        expect(answer).toContain(`"error":"${code}"`);
        expect(headOf(answer).filter((line) => /-authenticate: /i.test(line))).toEqual([]);
      }

      const reported = {
        operation: `GET ${upstream.origin}`,
        ...CONSUMER_REPORTED,
        handle: "secret://api-key",
      };
      expect(errors).toEqual([
        [code, status],
        [code, status],
      ]);
      expect(named).toEqual([reported, reported]);
      expect(charge.mock.calls).toEqual([[BUDGET_KEY], [BUDGET_KEY]]);
      expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    },
  );

  it("a handle outside the uid's patterns inside its tunnel is 403 ACCESS_DENIED in the uid's words, after one scope refusal row and one charge, reported with its handle; nothing resolved", async () => {
    await startProxy();
    trust();
    const tunnel = await headerless();
    expect(tunnel.established).toBe(ESTABLISHED);

    const answer = await exchangeInTunnel(
      tunnel.socket as TLSSocket,
      `GET /v1/messages HTTP/1.1\r\nHost: ${authority()}\r\nx-api-key: harpoc:other-key\r\nConnection: close\r\n\r\n`,
    );

    expect(answer.startsWith("HTTP/1.1 403 ")).toBe(true);
    expect(JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4))).toEqual(NOT_SERVED);
    expect(double.auditScopeRefusal.mock.calls).toEqual([
      [TRUSTED, `GET ${upstream.origin}/v1/messages`, "secret"],
    ]);
    expect(charge.mock.calls).toEqual([[BUDGET_KEY]]);
    expect(named).toEqual([
      {
        operation: `GET ${upstream.origin}`,
        ...CONSUMER_REPORTED,
        handle: "secret://other-key",
      },
    ]);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    expect(upstream.seen).toHaveLength(0);
  });

  describe("a pass-through inside it (the fixture CA trusted by default)", () => {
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
      expect(double.resolveForProxy).toHaveBeenCalledTimes(0);
    });
  });
});

describe("the client's bytes and its end while the lookup is held", () => {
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
    expect(tunnel.established).toBe(ESTABLISHED);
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
    expect(tunnel.established).toBe(ESTABLISHED);
    expect(atRelease).toBeGreaterThan(atCall);
    const answer = await exchangeInTunnel(tunnel.socket as TLSSocket, inTunnel());

    expect(answer.startsWith("HTTP/1.1 200 ")).toBe(true);
    expect(upstream.seen).toHaveLength(1);
  });

  it("with the real lookup, each of its two tables held 50 ms: a client whose TLS hello arrives during the read gets the uid's tunnel and the handshake completes", async () => {
    let grew = false;
    const held = heldLookup(async (socket) => {
      const before = socket.bytesRead;
      await new Promise((resolve) => setTimeout(resolve, 50));
      grew ||= socket.bytesRead > before;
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
    expect(tunnel.established).toBe(ESTABLISHED);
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
        connectText(authority(), []) + early,
        held.reading,
        "end",
        late,
      );

      const head = headOf(answer);
      expect(head[0]).toBe("HTTP/1.1 407 Proxy Authentication Required");
      expect(head.filter((line) => line.startsWith("proxy-authenticate: "))).toEqual(CHALLENGES);
      expect(answer.includes("200 Connection Established")).toBe(false);
      expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
      const next = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
      expect(next.established).toBe(ESTABLISHED);
      next.socket?.destroy();
    },
  );

  it("with the real lookup held: a client that sends its hello bytes during the read and then resets is answered nothing — no gate, no row, nothing reported, no unhandled error; the next CONNECT is served", async () => {
    const held = heldLookup((socket, signal) => emitted(socket, "close", signal), 1_000);
    await startProxy({ peerUid: held.peerUid });
    trust();

    const answer = await rawProxyExchangeEnding(
      port,
      connectText(authority(), []),
      held.reading,
      "reset",
      HELLO_BYTES,
    );

    expect(answer).toBe("");
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(errors).toEqual([]);
    const next = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
    expect(next.established).toBe(ESTABLISHED);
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
      client.socket.write(connectText(authority(), []));
      await asking;
      await overflowThenEnd(client.socket, proxySide as Socket, ending);
      issued();
      await lookedUp;
      await new Promise((resolve) => setImmediate(resolve));

      expect((await client.answer).length).toBe(0);
      expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
      expect(errors).toEqual([]);
      const next = await headerless([`Proxy-Authorization: Bearer ${TOKENS.use}`]);
      expect(next.established).toBe(ESTABLISHED);
      next.socket?.destroy();
    },
  );

  it("a client whose bytes behind the CONNECT reach the hold's mark, those read with the CONNECT itself counted, is closed unanswered — no gate, no tunnel, nothing reported", async () => {
    const written = Buffer.concat([
      Buffer.from(connectText(authority(), [])),
      Buffer.alloc(PROXY_CONNECT_HOLD_BYTES, 0x61),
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
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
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
    const exchanged = rawProxyExchange(port, connectText(authority(), []));
    await lookedUp;

    await proxy.close();

    expect(await exchanged).toBe("");
    answerLookup(UID);
    await new Promise((resolve) => setImmediate(resolve));
    expect(double.assertProxyConsumer).toHaveBeenCalledTimes(0);
  });
});
