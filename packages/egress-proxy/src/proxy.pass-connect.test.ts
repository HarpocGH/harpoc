import { promises as dnsPromises } from "node:dns";
import { createConnection, isIP } from "node:net";
import type { Server, Socket, TcpNetConnectOpts } from "node:net";
import { networkInterfaces } from "node:os";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
  MAX_PROXY_PASS_TUNNELS,
  PROXY_PASS_TUNNEL_IDLE_MS,
  PROXY_PASS_TUNNEL_RECHECK_MS,
  RateLimiter,
  TokenPrincipalType,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import type { ProxyCaOptions } from "./ca.js";
import type { PassConnectSpec } from "./pass-connect.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions, ProxyServed } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import {
  PROXY_CLIENT_TIMEOUT_MS,
  overflowThenEnd,
  rawProxyConnection,
  rawProxyExchange,
  rawProxyExchangeEnding,
} from "./__fixtures__/proxy-client.js";
import { interfaceTable } from "./__fixtures__/interface-table.js";
import { deadPort } from "./__fixtures__/upstream-server.js";

vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, createConnection: vi.fn(actual.createConnection) };
});

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, networkInterfaces: vi.fn(actual.networkInterfaces) };
});

const real = await vi.importActual<typeof import("node:net")>("node:net");
const realOs = await vi.importActual<typeof import("node:os")>("node:os");

const AGENT = "agent-a";
const OTHER_AGENT = "agent-b";
const CONSUMER = "agent1";
const PATTERNS = ["api-key"];
const UID = 1001;
const NAME = "upstream.example";
const PUBLIC = "203.0.113.7";
/** `PUBLIC` behind the well-known NAT64 prefix. */
const NAT64_PUBLIC = "64:ff9b::cb00:7107";
/** The vault host's own interface addresses where a row lists them (`interfaceTable`). */
const OWN_IPV4 = "198.51.100.10";
const OWN_IPV6 = "2001:db8::10";
/** The resolver's answers; any other name does not resolve. */
const ANSWERS: Readonly<Record<string, string>> = {
  [NAME]: PUBLIC,
  "dead.example": "203.0.113.9",
  "private.example": "10.0.0.1",
  "shared.example": "100.64.0.1",
  "ietf.example": "192.0.0.8",
  "benchmark.example": "198.18.0.1",
  "multicast.example": "224.0.0.1",
  "reserved.example": "240.0.0.1",
  "site-local.example": "fec0::1",
  "multicast6.example": "ff02::1",
  "6to4.example": "2002:cb00:7107::1",
  "compatible.example": "::cb00:7107",
  "translated.example": "::ffff:0:cb00:7107",
  "local-nat64.example": "64:ff9b:1::cb00:7107",
  "nat64-private.example": "64:ff9b::a00:1",
  "nat64-public.example": NAT64_PUBLIC,
  "own.example": OWN_IPV4,
  "own6.example": OWN_IPV6,
};
const CA_HOSTS = ["ca.example"];
const CA = createCa({ permittedHosts: CA_HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: CA_HOSTS };
const ESTABLISHED = "HTTP/1.1 200 Connection Established";
const TOKEN_CALLER = {
  principal_type: "agent",
  principal_id: AGENT,
  interface: "proxy",
  remote_address: "127.0.0.1",
};
const TRUSTED = proxySocketCaller(CONSUMER, PATTERNS);
const TOOL_TOKEN = "tok-tool";
const USER_TOKEN = "tok-user";
const OTHER_TOKEN = "tok-other";
/** The first bytes of a TLS record a client sends before the proxy's answer. */
const HELLO = "\x16\x03\x01\x00\x05hello";

interface Accepted {
  socket: Socket;
  /** Every byte this connection read, in order. */
  read(): Buffer;
  /** How many bytes it read. */
  size: number;
  ended: boolean;
  closed: boolean;
}

/** A TCP upstream on loopback: it echoes what it reads unless `quiet`, answers a half-close with `fin` and its own end, and reads nothing while `hold`. */
interface Upstream {
  port: number;
  accepted: Accepted[];
  quiet: boolean;
  hold: boolean;
  server: Server;
}

let upstream: Upstream;
let dead: number;
let double: EngineDouble;
let budget: RefusalBudget;
let charge: MockInstance<RefusalBudget["charge"]>;
let proxy: EgressProxy;
let port: number;
let errors: [ErrorCode, number][];
let served: ProxyServed[];
let lookup: MockInstance;
/** Awaited by every lookup before it answers. */
let lookupHold: () => Promise<unknown>;
/** Every connection the proxy asked for, and the socket it was handed. */
let dials: { host: string | undefined; port: number }[];
let dialled: Socket[];
/** The dialled socket is left unconnected: the row connects it, or watches it destroyed. */
let holdConnects: boolean;
let proxySide: Socket | undefined;
const proxies: EgressProxy[] = [];
const clients: Socket[] = [];

function startUpstream(): Promise<Upstream> {
  const accepted: Accepted[] = [];
  const state = { accepted, quiet: false, hold: false } as Upstream;
  state.server = real.createServer({ allowHalfOpen: true }, (socket) => {
    const chunks: Buffer[] = [];
    const entry: Accepted = {
      socket,
      read: () => Buffer.concat(chunks),
      size: 0,
      ended: false,
      closed: false,
    };
    accepted.push(entry);
    socket.on("error", () => socket.destroy());
    socket.on("close", () => {
      entry.closed = true;
    });
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      entry.size += chunk.length;
      if (!state.quiet) socket.write(chunk);
    });
    socket.on("end", () => {
      entry.ended = true;
      socket.end("fin");
    });
    if (state.hold) socket.pause();
  });
  return new Promise((resolve) =>
    state.server.listen(0, "127.0.0.1", () => {
      state.port = (state.server.address() as { port: number }).port;
      resolve(state);
    }),
  );
}

function dial(options: TcpNetConnectOpts): Socket {
  dials.push({ host: options.host, port: options.port });
  const socket = holdConnects
    ? new real.Socket({ allowHalfOpen: options.allowHalfOpen ?? false })
    : real.createConnection({
        host: "127.0.0.1",
        port: options.host === PUBLIC || options.host === NAT64_PUBLIC ? upstream.port : dead,
        allowHalfOpen: options.allowHalfOpen ?? false,
      });
  dialled.push(socket);
  return socket;
}

beforeAll(async () => {
  upstream = await startUpstream();
  dead = await deadPort();
});

afterAll(async () => {
  await new Promise<void>((resolve) => upstream.server.close(() => resolve()));
});

beforeEach(() => {
  upstream.accepted.length = 0;
  upstream.quiet = false;
  upstream.hold = false;
  errors = [];
  served = [];
  dials = [];
  dialled = [];
  holdConnects = false;
  proxySide = undefined;
  lookupHold = async () => undefined;
  lookup = vi.spyOn(dnsPromises, "lookup").mockImplementation((async (hostname: string) => {
    await lookupHold();
    const address = ANSWERS[hostname];
    if (address === undefined) {
      throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
    }
    return [{ address, family: isIP(address) }];
  }) as unknown as typeof dnsPromises.lookup);
  vi.mocked(createConnection).mockImplementation(dial as unknown as typeof createConnection);
});

afterEach(async () => {
  vi.useRealTimers();
  for (const client of clients.splice(0)) client.destroy();
  await Promise.all(proxies.splice(0).map((created) => created.close()));
  for (const socket of upstream.accepted) socket.socket.destroy();
  lookup.mockRestore();
  vi.mocked(networkInterfaces).mockImplementation(realOs.networkInterfaces);
});

const spec = (hosts: [string, number][], agent = AGENT): PassConnectSpec => ({
  agent,
  entries: hosts.map(([host, entryPort]) => ({ host, port: entryPort })),
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}, withCa = true): Promise<void> {
  double = engineDouble();
  const verify = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
  double.verifyToken.mockImplementation((token) => {
    if (token === TOOL_TOKEN)
      return { ...verify(TOKENS.use), principal_type: TokenPrincipalType.TOOL };
    if (token === USER_TOKEN)
      return { ...verify(TOKENS.use), principal_type: TokenPrincipalType.USER };
    if (token === OTHER_TOKEN) return { ...verify(TOKENS.use), sub: OTHER_AGENT };
    return verify(token);
  });
  budget = new RefusalBudget();
  charge = vi.spyOn(budget, "charge");
  proxy = createEgressProxy({
    engine: double.engine,
    ...(withCa ? { ca: CA_OPTIONS } : {}),
    refusalBudget: budget,
    passConnect: [spec([[NAME, 443]])],
    onError: (err, status) => errors.push([err.code, status]),
    onServed: (each) => served.push(each),
    ...extra,
  });
  proxies.push(proxy);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** A proxy that serves a header-less CONNECT as `CONSUMER` by its uid, the consumer's spec beside agent-a's; the lookup keeps the proxy's side of the connection. */
async function startTokenless(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  const peerUid: PeerUidLookup = async (socket) => {
    proxySide = socket;
    return UID;
  };
  await startProxy({
    peerUid,
    passConnect: [spec([[NAME, 443]]), spec([[NAME, 443]], CONSUMER)],
    ...extra,
  });
  const platform = Object.getOwnPropertyDescriptor(process, "platform") as PropertyDescriptor;
  Object.defineProperty(process, "platform", { value: "linux", configurable: true });
  try {
    proxy.trustPeerUid(UID, CONSUMER, PATTERNS);
  } finally {
    Object.defineProperty(process, "platform", platform);
  }
}

const fields = (token: string = TOKENS.use): string[] => [`Proxy-Authorization: Bearer ${token}`];

const connectText = (authority: string, lines: string[] = fields()): string =>
  `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${lines.map((line) => `${line}\r\n`).join("")}\r\n`;

interface Blind {
  /** The proxy's answer to the CONNECT: its status line and fields, up to the blank line. */
  head: string;
  socket: Socket;
  /** Every byte the proxy sent after the head, so far, as latin1. */
  read(): string;
  closed: Promise<void>;
}

/** A CONNECT written by hand, `early` in its own write; resolves with the answer's head and the raw socket, which stays open. */
function connectBlind(
  authority: string,
  options: { fields?: string[]; early?: string } = {},
): Promise<Blind> {
  return new Promise((resolve, reject) => {
    const socket = real.connect(port, "127.0.0.1");
    clients.push(socket);
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => socket.destroy());
    socket.on("error", () => undefined);
    const closed = new Promise<void>((done) => socket.once("close", () => done()));
    let buffered = Buffer.alloc(0);
    let head: string | undefined;
    socket.on("data", (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      if (head !== undefined) return;
      const end = buffered.indexOf("\r\n\r\n");
      if (end === -1) return;
      head = buffered.subarray(0, end).toString("latin1");
      buffered = buffered.subarray(end + 4);
      resolve({ head, socket, read: () => buffered.toString("latin1"), closed });
    });
    socket.once("close", () => {
      if (head === undefined) reject(new Error("the proxy closed before answering the CONNECT"));
    });
    socket.write(connectText(authority, options.fields ?? fields()) + (options.early ?? ""));
  });
}

/** A refused CONNECT: its status line, its fields and its JSON body, once the proxy closed; a tunnel opened instead is closed at once, its body empty. */
async function refusedConnect(
  authority: string,
  lines: string[] = fields(),
): Promise<{ lines: string[]; body: { error: string; message: string } }> {
  const blind = await connectBlind(authority, { fields: lines });
  if (blind.head === ESTABLISHED) {
    blind.socket.destroy();
    return { lines: [blind.head], body: { error: "", message: "" } };
  }
  await blind.closed;
  return {
    lines: blind.head.split("\r\n"),
    body: JSON.parse(blind.read()) as { error: string; message: string },
  };
}

/** Settles once `socket` has emitted `event`, at once where it already has. */
function emitted(socket: Socket, event: "end" | "close"): Promise<void> {
  if (event === "end" ? socket.readableEnded : socket.destroyed) return Promise.resolve();
  return new Promise((resolve) => socket.once(event, () => resolve()));
}

/** Every lookup waits until `until` settles; the promise settles when the first has begun. */
function holdLookups(until: () => Promise<unknown>): Promise<void> {
  let reached = (): void => undefined;
  const begun = new Promise<void>((resolve) => {
    reached = resolve;
  });
  lookupHold = async () => {
    reached();
    await until();
  };
  return begun;
}

const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** No product event marks a client's end the proxy did not see: a bounded wait in which it could have. */
const unseen = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 100));

/** Settles once `holds` is true, polling on `setImmediate`: under a faked clock `vi.waitFor` would advance it. */
async function until(holds: () => boolean): Promise<void> {
  const deadline = Date.now() + PROXY_CLIENT_TIMEOUT_MS;
  while (!holds()) {
    if (Date.now() > deadline) throw new Error("the awaited condition never held");
    await flushed();
  }
}

/** The principal's every slot is free: `MAX_PROXY_PASS_TUNNELS` tunnels open and the next is 429. */
async function expectCapFree(lines: string[]): Promise<void> {
  const open = await Promise.all(
    Array.from({ length: MAX_PROXY_PASS_TUNNELS }, () =>
      connectBlind(`${NAME}:443`, { fields: lines }),
    ),
  );
  expect(open.map((blind) => blind.head)).toEqual(
    Array.from({ length: MAX_PROXY_PASS_TUNNELS }, () => ESTABLISHED),
  );
  const over = await connectBlind(`${NAME}:443`, { fields: lines });
  expect(over.head.split("\r\n")[0]).toBe("HTTP/1.1 429 Too Many Requests");
  for (const blind of open) blind.socket.destroy();
}

describe("blind tunnels — a CONNECT outside the CA's names that the caller's spec admits", () => {
  it("answers 200 and carries bytes both ways, the bytes sent with the CONNECT first; one proxy.pass row naming CONNECT <host>:<port>, written before anything is dialled; the dial goes to the address the floor validated", async () => {
    await startProxy();
    const dialsAtRow: number[] = [];
    double.auditProxyPass.mockImplementation(() => {
      dialsAtRow.push(dials.length);
    });

    const blind = await connectBlind(`${NAME}:443`, { early: HELLO });
    blind.socket.write("late");

    expect(blind.head).toBe(ESTABLISHED);
    await vi.waitFor(() =>
      expect(upstream.accepted[0]?.read().toString("latin1")).toBe(`${HELLO}late`),
    );
    await vi.waitFor(() => expect(blind.read()).toBe(`${HELLO}late`));
    expect(dials).toEqual([{ host: PUBLIC, port: 443 }]);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${NAME}:443`, undefined],
    ]);
    expect(dialsAtRow).toEqual([0]);
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(charge).not.toHaveBeenCalled();
    expect(double.resolveForProxy).not.toHaveBeenCalled();
    expect(errors).toEqual([]);
  });

  it("the bytes that arrive with the CONNECT, during the floor's lookup and during the upstream connection are the first the upstream reads, in order, none lost", async () => {
    await startProxy();
    let releaseLookup = (): void => undefined;
    const lookupReleased = new Promise<void>((resolve) => {
      releaseLookup = resolve;
    });
    const lookingUp = holdLookups(() => lookupReleased);
    holdConnects = true;
    const write = (socket: Socket, text: string): Promise<void> =>
      new Promise((resolve) => socket.write(text, () => resolve()));
    // No product event marks bytes read into the hold: a bounded wait for their arrival.
    const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

    const socket = real.connect(port, "127.0.0.1");
    clients.push(socket);
    socket.on("error", () => undefined);
    let received = "";
    socket.on("data", (chunk: Buffer) => {
      received += chunk.toString("latin1");
    });
    await write(socket, `${connectText(`${NAME}:443`)}A`);
    await lookingUp;
    await write(socket, "B");
    await settle();
    releaseLookup();
    await vi.waitFor(() => expect(dialled).toHaveLength(1));
    await write(socket, "C");
    await settle();
    (dialled[0] as Socket).connect(upstream.port, "127.0.0.1");
    await vi.waitFor(() => expect(received.startsWith(`${ESTABLISHED}\r\n\r\n`)).toBe(true));
    await write(socket, "D");

    await vi.waitFor(() => expect(upstream.accepted[0]?.read().toString("latin1")).toBe("ABCD"));
    await vi.waitFor(() => expect(received).toBe(`${ESTABLISHED}\r\n\r\nABCD`));
  });

  it("with a spec and no CA a spec'd CONNECT is served the same way", async () => {
    await startProxy({}, false);

    const blind = await connectBlind(`${NAME}:443`, { early: HELLO });

    expect(blind.head).toBe(ESTABLISHED);
    await vi.waitFor(() => expect(blind.read()).toBe(HELLO));
    expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
  });

  it("a target in an unusual spelling (upper case, a port written 0443) is matched as URL spells it, and its row names the CONNECT's authority as parsed", async () => {
    await startProxy();

    const blind = await connectBlind("UPSTREAM.Example:0443");

    expect(blind.head).toBe(ESTABLISHED);
    expect(dials).toEqual([{ host: PUBLIC, port: 443 }]);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${NAME}:443`, undefined],
    ]);
  });

  it("a tokenless consumer, admitted by its uid, is served under its own spec: gated once at the CONNECT, its row the consumer's", async () => {
    await startTokenless();

    const blind = await connectBlind(`${NAME}:443`, { fields: [], early: HELLO });

    expect(blind.head).toBe(ESTABLISHED);
    await vi.waitFor(() => expect(upstream.accepted[0]?.read().toString("latin1")).toBe(HELLO));
    expect(double.assertProxyConsumer.mock.calls).toEqual([[TRUSTED]]);
    expect(double.verifyToken).not.toHaveBeenCalled();
    expect(double.auditProxyPass.mock.calls).toEqual([[TRUSTED, `CONNECT ${NAME}:443`, undefined]]);
  });

  it("onServed once at the 200: CONNECT, the authority as parsed, 200, the principal, no handle; a CONNECT refused before it is not served", async () => {
    await startProxy({
      passConnect: [
        spec([
          [NAME, 443],
          ["dead.example", 443],
        ]),
      ],
    });

    const refused = await refusedConnect("dead.example:443");
    const blind = await connectBlind("UPSTREAM.Example:0443");

    expect(refused.lines[0]).toBe("HTTP/1.1 502 Bad Gateway");
    expect(blind.head).toBe(ESTABLISHED);
    expect(served).toStrictEqual([
      {
        method: "CONNECT",
        target: `${NAME}:443`,
        status: 200,
        principal: AGENT,
        tokenless: false,
      },
    ]);
  });

  it("a tokenless consumer's blind tunnel is served as tokenless, its principal the consumer", async () => {
    await startTokenless();

    const blind = await connectBlind(`${NAME}:443`, { fields: [] });

    expect(blind.head).toBe(ESTABLISHED);
    expect(served).toStrictEqual([
      {
        method: "CONNECT",
        target: `${NAME}:443`,
        status: 200,
        principal: CONSUMER,
        tokenless: true,
      },
    ]);
  });

  it("an onServed hook that throws changes no answer: the tunnel carries bytes both ways, nothing reported", async () => {
    await startProxy({
      onServed: () => {
        throw new Error("hook failed");
      },
    });

    const blind = await connectBlind(`${NAME}:443`, { early: HELLO });

    expect(blind.head).toBe(ESTABLISHED);
    await vi.waitFor(() => expect(blind.read()).toBe(HELLO));
    expect(errors).toEqual([]);
  });
});

describe("blind tunnels — the steps after the spec's match: the bucket, the cap, the floor, the row, one connection", () => {
  it("the principal's pass bucket: past it a CONNECT is 429 with retry-after, reported, before the floor — no lookup, no dial, no row, no charge", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    await startProxy({ rateLimiter: new RateLimiter(1000, 60, 2) });

    const first = await connectBlind(`${NAME}:443`);
    const second = await connectBlind(`${NAME}:443`);
    const limited = await refusedConnect(`${NAME}:443`);

    expect([first.head, second.head]).toEqual([ESTABLISHED, ESTABLISHED]);
    expect(limited.lines[0]).toBe("HTTP/1.1 429 Too Many Requests");
    expect(limited.lines).toContain("retry-after: 30");
    expect(limited.body).toEqual({
      error: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Rate limit exceeded for traffic without a secret",
    });
    expect(errors).toEqual([[ErrorCode.RATE_LIMIT_EXCEEDED, 429]]);
    expect(lookup).toHaveBeenCalledTimes(2);
    expect(dials).toHaveLength(2);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(2);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(charge).not.toHaveBeenCalled();
  });

  it("the 65th open blind tunnel of a principal is 429 with retry-after: 1, reported, before the floor — no lookup, no dial, no row, no charge; another principal is served meanwhile, and the close of one of the 64 frees its slot", async () => {
    await startProxy({ passConnect: [spec([[NAME, 443]]), spec([[NAME, 443]], OTHER_AGENT)] });

    const open = await Promise.all(
      Array.from({ length: MAX_PROXY_PASS_TUNNELS }, () => connectBlind(`${NAME}:443`)),
    );
    const over = await refusedConnect(`${NAME}:443`);
    const other = await connectBlind(`${NAME}:443`, { fields: fields(OTHER_TOKEN) });

    expect(open.every((blind) => blind.head === ESTABLISHED)).toBe(true);
    expect(over.lines[0]).toBe("HTTP/1.1 429 Too Many Requests");
    expect(over.lines).toContain("retry-after: 1");
    expect(over.body).toEqual({
      error: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: `Blind tunnel limit exceeded: ${MAX_PROXY_PASS_TUNNELS} open tunnels per principal`,
    });
    expect(errors).toEqual([[ErrorCode.RATE_LIMIT_EXCEEDED, 429]]);
    expect(other.head).toBe(ESTABLISHED);
    expect(lookup).toHaveBeenCalledTimes(MAX_PROXY_PASS_TUNNELS + 1);
    expect(dials).toHaveLength(MAX_PROXY_PASS_TUNNELS + 1);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(MAX_PROXY_PASS_TUNNELS + 1);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(charge).not.toHaveBeenCalled();

    (open[0] as Blind).socket.destroy();
    await vi.waitFor(() =>
      expect(upstream.accepted.filter((accepted) => accepted.closed)).toHaveLength(1),
    );
    const freed = await connectBlind(`${NAME}:443`);
    expect(freed.head).toBe(ESTABLISHED);
  });

  it("a proxy.pass row that cannot be written answers 503 VAULT_LOCKED in its place, reported, and nothing is dialled", async () => {
    await startProxy();
    double.auditProxyPass.mockImplementation(() => {
      throw VaultError.vaultLocked();
    });

    const refused = await refusedConnect(`${NAME}:443`);

    expect(refused.lines[0]).toBe("HTTP/1.1 503 Service Unavailable");
    expect(refused.body).toEqual({ error: ErrorCode.VAULT_LOCKED, message: "Vault is locked" });
    expect(errors).toEqual([[ErrorCode.VAULT_LOCKED, 503]]);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
    expect(dials).toEqual([]);
  });

  it("an upstream that refuses the connection is 502 PROXY_UPSTREAM_FAILED naming the target, after its row, reported", async () => {
    await startProxy({ passConnect: [spec([["dead.example", 443]])] });

    const refused = await refusedConnect("dead.example:443");

    expect(refused.lines[0]).toBe("HTTP/1.1 502 Bad Gateway");
    expect(refused.body).toEqual({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      message: "Egress proxy upstream request failed (refused): https://dead.example",
    });
    expect(dials).toEqual([{ host: "203.0.113.9", port: 443 }]);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, "CONNECT dead.example:443", undefined],
    ]);
    expect(errors).toEqual([[ErrorCode.PROXY_UPSTREAM_FAILED, 502]]);
  });

  it("an upstream connection still pending once timeoutMs has passed is 502 PROXY_UPSTREAM_FAILED (timeout), and not before; the pending socket is destroyed", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await startProxy({ timeoutMs: 5_000 });
    holdConnects = true;
    let answered = false;
    const pending = refusedConnect(`${NAME}:443`).finally(() => {
      answered = true;
    });
    await until(() => dialled.length === 1);

    vi.advanceTimersByTime(4_999);
    await flushed();
    expect(answered).toBe(false);
    expect(dialled[0]?.destroyed).toBe(false);
    vi.advanceTimersByTime(1);
    const refused = await pending;

    expect(refused.lines[0]).toBe("HTTP/1.1 502 Bad Gateway");
    expect(refused.body).toEqual({
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      message: `Egress proxy upstream request failed (timeout): https://${NAME}`,
    });
    expect(dialled[0]?.destroyed).toBe(true);
  });
});

describe("blind tunnels — a CONNECT the spec does not serve is today's 403", () => {
  it.each([
    ["a host the spec does not name", "other.example:443"],
    ["a port the spec does not name", `${NAME}:8443`],
  ])(
    "%s: 403 PROXY_CONNECT_DENIED after one access.denied row and a charge, then remembered — no lookup, no dial, no proxy.pass row",
    async (_title, authority) => {
      await startProxy();

      const first = await refusedConnect(authority);
      const again = await refusedConnect(authority);

      expect(first.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(first.body).toMatchObject({ error: ErrorCode.PROXY_CONNECT_DENIED });
      expect(again.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TOKEN_CALLER, `CONNECT ${authority}`, ErrorCode.PROXY_CONNECT_DENIED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(lookup).not.toHaveBeenCalled();
      expect(dials).toEqual([]);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["a tool-type token", TOOL_TOKEN, TokenPrincipalType.TOOL],
    ["a user-type token", USER_TOKEN, TokenPrincipalType.USER],
  ])(
    "%s whose subject is the spec's agent name is 403 PROXY_CONNECT_DENIED with its row; nothing dialled",
    async (_title, token, type) => {
      await startProxy();

      const refused = await refusedConnect(`${NAME}:443`, fields(token));

      expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(refused.body).toMatchObject({ error: ErrorCode.PROXY_CONNECT_DENIED });
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [
          { ...TOKEN_CALLER, principal_type: type },
          `CONNECT ${NAME}:443`,
          ErrorCode.PROXY_CONNECT_DENIED,
        ],
      ]);
      expect(dials).toEqual([]);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
    },
  );

  it("another agent's spec serves only that agent: agent-b's CONNECT under agent-a's spec is 403", async () => {
    await startProxy();

    const refused = await refusedConnect(`${NAME}:443`, fields(OTHER_TOKEN));

    expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(refused.body).toMatchObject({ error: ErrorCode.PROXY_CONNECT_DENIED });
    expect(dials).toEqual([]);
  });
});

describe("blind tunnels — the floor: no loopback name, every address public, the address dialled the one validated", () => {
  it.each([
    ["localhost", "localhost:443", "*"],
    ["localhost", "localhost:443", "localhost"],
    ["a name under localhost", "a.localhost:443", "*"],
    ["a name under localhost", "a.localhost:443", "a.localhost"],
    ["a name that resolves to 10.0.0.1", "private.example:443", "*"],
    ["a name that resolves to 10.0.0.1", "private.example:443", "private.example"],
    ["127.0.0.1", "127.0.0.1:443", "127.0.0.1"],
    ["0x7f.1, which URL spells 127.0.0.1", "0x7f.1:443", "127.0.0.1"],
    ["[::1]", "[::1]:443", "[::1]"],
    ["[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:443", "[::ffff:7f00:1]"],
    ["169.254.169.254, link-local", "169.254.169.254:443", "169.254.169.254"],
    ["0.0.0.0, unspecified", "0.0.0.0:443", "0.0.0.0"],
    ["[::], unspecified", "[::]:443", "[::]"],
    ["[fe80::1], link-local", "[fe80::1]:443", "[fe80::1]"],
  ])(
    "%s (CONNECT %s) under the entry %j is 403 SSRF_BLOCKED after one access.denied row and a charge; nothing dialled, no proxy.pass row",
    async (_title, authority, entry) => {
      await startProxy({ passConnect: [spec([[entry, 443]])] });

      const refused = await refusedConnect(authority);

      expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(refused.body).toMatchObject({ error: ErrorCode.SSRF_BLOCKED });
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TOKEN_CALLER, `CONNECT ${authority}`, ErrorCode.SSRF_BLOCKED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(dials).toEqual([]);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["localhost:443", "SSRF blocked: localhost is a loopback name"],
    [
      "127.0.0.1:443",
      "SSRF blocked: 127.0.0.1 resolves to a loopback, private, link-local or unspecified address",
    ],
  ])("the tunnel's own rule names what it refused: %s", async (authority, message) => {
    await startProxy({ passConnect: [spec([[authority.slice(0, -4), 443]])] });

    const refused = await refusedConnect(authority);

    expect(refused.body).toEqual({ error: ErrorCode.SSRF_BLOCKED, message });
  });

  it.each([
    ["127.0.0.1:443"],
    ["0x7f.1:443"],
    ["[::1]:443"],
    ["[::ffff:127.0.0.1]:443"],
    [`${PUBLIC}:443`],
  ])(
    "a wildcard admits no address: %s under * is 403 PROXY_CONNECT_DENIED with today's row; nothing dialled",
    async (authority) => {
      await startProxy({ passConnect: [spec([["*", 443]])] });

      const refused = await refusedConnect(authority);

      expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(refused.body).toMatchObject({ error: ErrorCode.PROXY_CONNECT_DENIED });
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TOKEN_CALLER, `CONNECT ${authority}`, ErrorCode.PROXY_CONNECT_DENIED],
      ]);
      expect(dials).toEqual([]);
    },
  );

  it("a public address is dialled as its own entry admits it, with no lookup", async () => {
    await startProxy({ passConnect: [spec([[PUBLIC, 443]])] });

    const blind = await connectBlind(`${PUBLIC}:443`);

    expect(blind.head).toBe(ESTABLISHED);
    expect(dials).toEqual([{ host: PUBLIC, port: 443 }]);
    expect(lookup).not.toHaveBeenCalled();
  });

  it("a name that does not resolve is answered 502 DNS_RESOLUTION_FAILED after one failed proxy.pass row — no access.denied row, no charge, nothing dialled", async () => {
    await startProxy({ passConnect: [spec([["nowhere.example", 443]])] });

    const refused = await refusedConnect("nowhere.example:443");

    expect(refused.lines[0]).toBe("HTTP/1.1 502 Bad Gateway");
    expect(refused.body).toMatchObject({ error: ErrorCode.DNS_RESOLUTION_FAILED });
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, "CONNECT nowhere.example:443", ErrorCode.DNS_RESOLUTION_FAILED],
    ]);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(charge).not.toHaveBeenCalled();
    expect(dials).toEqual([]);
  });
});

describe("blind tunnels — the tunnel's own rule beyond core's floor: the vault host's own addresses and the non-global ranges", () => {
  const OWN_RULE = "resolves to one of the vault host's own addresses or a non-global one";

  async function expectOwnRuleRefusal(authority: string, host: string): Promise<void> {
    const refused = await refusedConnect(authority);

    expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(refused.body).toEqual({
      error: ErrorCode.SSRF_BLOCKED,
      message: `SSRF blocked: ${host} ${OWN_RULE}`,
    });
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${authority}`, ErrorCode.SSRF_BLOCKED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(dials).toEqual([]);
    expect(double.auditProxyPass).not.toHaveBeenCalled();
  }

  it.each([
    ["100.64.0.0/10", "shared.example"],
    ["192.0.0.0/24", "ietf.example"],
    ["198.18.0.0/15", "benchmark.example"],
    ["224.0.0.0/4", "multicast.example"],
    ["240.0.0.0/4", "reserved.example"],
    ["fec0::/10", "site-local.example"],
    ["ff00::/8", "multicast6.example"],
    ["2002::/16", "6to4.example"],
    ["::/96", "compatible.example"],
    ["::ffff:0:0:0/96", "translated.example"],
    ["64:ff9b:1::/48", "local-nat64.example"],
    ["64:ff9b::/96 with 10.0.0.1 embedded", "nat64-private.example"],
  ])(
    "a name that resolves into %s (%s) under * is 403 SSRF_BLOCKED after one access.denied row and a charge; nothing dialled, no proxy.pass row",
    async (_range, name) => {
      await startProxy({ passConnect: [spec([["*", 443]])] });

      await expectOwnRuleRefusal(`${name}:443`, name);
    },
  );

  it.each([
    ["100.64.0.1", "100.64.0.1:443", "100.64.0.1"],
    ["[fec0::1]", "[fec0::1]:443", "[fec0::1]"],
    ["[::ffff:100.64.0.1], an IPv4-mapped spelling", "[::ffff:100.64.0.1]:443", "[::ffff:6440:1]"],
  ])(
    "the literal %s under its exact entry is 403 SSRF_BLOCKED after one access.denied row and a charge; nothing dialled",
    async (_title, authority, entry) => {
      await startProxy({ passConnect: [spec([[entry, 443]])] });

      await expectOwnRuleRefusal(authority, entry);
    },
  );

  it.each([
    ["an IPv4", "own.example"],
    ["an IPv6", "own6.example"],
  ])(
    "a name that resolves to %s address of the vault host's own interfaces is 403 SSRF_BLOCKED after one access.denied row and a charge; nothing dialled",
    async (_family, name) => {
      vi.mocked(networkInterfaces).mockReturnValue(interfaceTable(OWN_IPV4, OWN_IPV6));
      await startProxy({ passConnect: [spec([["*", 443]])] });

      await expectOwnRuleRefusal(`${name}:443`, name);
    },
  );

  it("a name that resolves into 64:ff9b::/96 with a public address embedded is dialled, at the address validated", async () => {
    await startProxy({ passConnect: [spec([["*", 443]])] });

    const blind = await connectBlind("nat64-public.example:443");

    expect(blind.head).toBe(ESTABLISHED);
    expect(dials).toEqual([{ host: NAT64_PUBLIC, port: 443 }]);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
  });
});

describe("blind tunnels — their life", () => {
  it("a tunnel silent in both directions for PROXY_PASS_TUNNEL_IDLE_MS is destroyed, both ends, and not before; a byte carried starts the silence again", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    await startProxy();
    const blind = await connectBlind(`${NAME}:443`);
    await until(() => upstream.accepted.length === 1);
    const upstreamSide = dialled[0] as Socket;

    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_IDLE_MS / 2);
    blind.socket.write("ping");
    await until(() => blind.read() === "ping");
    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_IDLE_MS / 2);
    expect(upstreamSide.destroyed).toBe(false);
    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_IDLE_MS / 2 - 1);
    expect(upstreamSide.destroyed).toBe(false);
    vi.advanceTimersByTime(1);

    expect(upstreamSide.destroyed).toBe(true);
    await blind.closed;
    await vi.waitFor(() => expect(upstream.accepted[0]?.closed).toBe(true));
  });

  it.each([
    [
      "a token revoked meanwhile",
      "token",
      (engine: EngineDouble) =>
        engine.verifyToken.mockImplementation(() => {
          throw VaultError.tokenRevoked();
        }),
    ],
    [
      "a sealed engine",
      "token",
      (engine: EngineDouble) =>
        engine.verifyToken.mockImplementation(() => {
          throw VaultError.vaultLocked();
        }),
    ],
    [
      "a deactivated agent's tokenless tunnel",
      "tokenless",
      (engine: EngineDouble) =>
        engine.assertProxyConsumer.mockImplementation(() => {
          throw VaultError.agentInactive(CONSUMER);
        }),
    ],
  ])(
    "%s: a byte 29 s after the open passes unchecked; one 31 s after it is checked first, ends the tunnel, both ends, and reaches no upstream",
    async (_title, kind, end) => {
      vi.useFakeTimers({ toFake: ["performance"] });
      if (kind === "token") await startProxy();
      else await startTokenless();
      const blind = await connectBlind(`${NAME}:443`, {
        fields: kind === "token" ? fields() : [],
      });
      expect(blind.head).toBe(ESTABLISHED);
      const check = kind === "token" ? double.verifyToken : double.assertProxyConsumer;
      const checked = check.mock.calls.length;
      end(double);

      vi.advanceTimersByTime(PROXY_PASS_TUNNEL_RECHECK_MS - 1_000);
      blind.socket.write("at-29s");
      await until(() => blind.read() === "at-29s");
      expect(check).toHaveBeenCalledTimes(checked);
      vi.advanceTimersByTime(2_000);
      blind.socket.write("at-31s");

      await blind.closed;
      expect(check).toHaveBeenCalledTimes(checked + 1);
      expect(check).toHaveBeenLastCalledWith(kind === "token" ? TOKENS.use : TRUSTED);
      expect((dialled[0] as Socket).destroyed).toBe(true);
      await until(() => upstream.accepted[0]?.closed === true);
      expect(upstream.accepted[0]?.read().toString("latin1")).toBe("at-29s");
      expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    },
  );

  it("a check that passes moves the next one 30 s on", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();
    const blind = await connectBlind(`${NAME}:443`);
    const carried = async (text: string): Promise<void> => {
      blind.socket.write(text);
      await until(() => upstream.accepted[0]?.read().toString("latin1").endsWith(text) === true);
    };

    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_RECHECK_MS + 1_000);
    await carried("a");
    expect(double.verifyToken).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_RECHECK_MS - 1_000);
    await carried("b");
    expect(double.verifyToken).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(2_000);
    await carried("c");

    expect(double.verifyToken).toHaveBeenCalledTimes(3);
  });

  it("an upstream connection that completes 31 s after the admission, on a token revoked meanwhile: no 200 and nothing served, and the bytes held since the CONNECT reach no upstream", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();
    holdConnects = true;
    const exchanged = rawProxyExchange(port, `${connectText(`${NAME}:443`)}${HELLO}`);
    await until(() => dialled.length === 1);
    double.verifyToken.mockImplementation(() => {
      throw VaultError.tokenRevoked();
    });

    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_RECHECK_MS + 1_000);
    (dialled[0] as Socket).connect(upstream.port, "127.0.0.1");

    expect(await exchanged).toBe("");
    await until(() => dialled[0]?.destroyed === true);
    await flushed();
    expect(upstream.accepted.every((accepted) => accepted.size === 0)).toBe(true);
    expect(double.verifyToken).toHaveBeenCalledTimes(2);
    expect(served).toEqual([]);
  });

  it("close() destroys an open blind tunnel, both ends, and resolves", async () => {
    await startProxy();
    const blind = await connectBlind(`${NAME}:443`);
    await vi.waitFor(() => expect(upstream.accepted).toHaveLength(1));

    await proxy.close();

    await blind.closed;
    expect((dialled[0] as Socket).destroyed).toBe(true);
    await vi.waitFor(() => expect(upstream.accepted[0]?.closed).toBe(true));
  });

  it.each([
    ["refuses it (a name that resolves to 10.0.0.1)", "private.example"],
    ["finds no address for it", "nowhere.example"],
  ])(
    "close() while the floor's lookup is held: a floor that then %s records nothing — no access.denied row, no charge, no proxy.pass row — and nothing is dialled",
    async (_title, name) => {
      await startProxy({ passConnect: [spec([[name, 443]])] });
      let release = (): void => undefined;
      const released = new Promise<void>((resolve) => {
        release = resolve;
      });
      const lookingUp = holdLookups(() => released);
      const exchanged = rawProxyExchange(port, connectText(`${name}:443`));
      await lookingUp;

      const closing = proxy.close();
      release();
      await closing;
      await flushed();

      expect(await exchanged).toBe("");
      expect(double.auditProxyRefusal).not.toHaveBeenCalled();
      expect(charge).not.toHaveBeenCalled();
      expect(double.auditProxyPass).not.toHaveBeenCalled();
      expect(dials).toEqual([]);
    },
  );

  it("a half-close travels: the client's end reaches the upstream as its end, and what the upstream sends after it still reaches the client before the tunnel ends", async () => {
    await startProxy();
    const blind = await connectBlind(`${NAME}:443`);

    blind.socket.end("ping");
    await blind.closed;

    expect(blind.read()).toBe("pingfin");
    expect(upstream.accepted[0]?.read().toString("latin1")).toBe("ping");
    expect(upstream.accepted[0]?.ended).toBe(true);
  });

  it("backpressure: while the upstream reads nothing the proxy stops reading the client — its upstream socket holds less than 1 MiB of 64 MiB sent — and once it reads, every byte arrives in order", async () => {
    upstream.quiet = true;
    upstream.hold = true;
    await startProxy();
    const blind = await connectBlind(`${NAME}:443`);
    const sent = Buffer.alloc(64 * 1024 * 1024);
    for (let i = 0; i < sent.length; i++) sent[i] = i % 251;
    await vi.waitFor(() => expect(upstream.accepted).toHaveLength(1));
    const upstreamSide = dialled[0] as Socket;

    blind.socket.write(sent);
    await vi.waitFor(() => expect(upstreamSide.writableLength).toBeGreaterThan(0));
    // No product event marks that the proxy stopped reading: a bounded wait for it.
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(upstreamSide.writableLength).toBeLessThan(1024 * 1024);
    (upstream.accepted[0] as Accepted).socket.resume();

    await vi.waitFor(() => expect(upstream.accepted[0]?.size).toBe(sent.length), {
      timeout: 20_000,
    });
    expect(upstream.accepted[0]?.read().equals(sent)).toBe(true);
  });
});

describe("blind tunnels — a client that leaves while its floor or its upstream connection is pending (review focus 2)", () => {
  it.each([
    // On Linux, libuv before 1.52 (node 22's) reads a reset that arrives right behind the client's bytes as an end.
    ["resets", "reset", ["close", "end"]],
    ["half-closes", "end", ["end"]],
  ] as const)(
    "a client that %s while the floor's lookup is pending gets no 200 and leaves no proxy.pass row: nothing dialled, nothing reported, no unhandled error; its slot is free",
    async (_title, ending, seen) => {
      await startTokenless();
      const lookingUp = holdLookups(() =>
        Promise.race(seen.map((event) => emitted(proxySide as Socket, event))),
      );

      const answer = await rawProxyExchangeEnding(
        port,
        connectText(`${NAME}:443`, []),
        lookingUp,
        ending,
        HELLO,
      );
      await vi.waitFor(() => expect(proxySide?.destroyed).toBe(true));
      await flushed();

      expect(answer).toBe("");
      expect(dials).toEqual([]);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
      expect(errors).toEqual([]);
      lookupHold = async () => undefined;
      await expectCapFree([]);
    },
  );

  it.each([
    ["resets", "reset"],
    ["half-closes", "end"],
  ] as const)(
    "a client that %s while the upstream connection is pending gets no 200: the pending upstream socket is destroyed, the row written before it left is the only one, nothing reported, no unhandled error; its slot is free",
    async (_title, ending) => {
      await startProxy();
      holdConnects = true;
      let connecting = (): void => undefined;
      const dialledOnce = new Promise<void>((resolve) => {
        connecting = resolve;
      });
      vi.mocked(createConnection).mockImplementationOnce(((options: TcpNetConnectOpts) => {
        const socket = dial(options);
        connecting();
        return socket;
      }) as unknown as typeof createConnection);

      const answer = await rawProxyExchangeEnding(
        port,
        connectText(`${NAME}:443`),
        dialledOnce,
        ending,
        HELLO,
      );
      await vi.waitFor(() => expect(dialled[0]?.destroyed).toBe(true));

      expect(answer).toBe("");
      expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
      expect(errors).toEqual([]);
      holdConnects = false;
      await expectCapFree(fields());
      expect(double.auditProxyPass).toHaveBeenCalledTimes(MAX_PROXY_PASS_TUNNELS + 1);
    },
  );

  it.each([
    ["half-closes", "end"],
    ["resets", "reset"],
  ] as const)(
    "a client that sends past the hold's mark while the floor's lookup is pending and then %s is closed unanswered at the mark: no proxy.pass row, nothing dialled, nothing reported; its slot is free and the next CONNECT is served",
    async (_title, ending) => {
      await startTokenless();
      let issued = (): void => undefined;
      const ended = new Promise<void>((resolve) => {
        issued = resolve;
      });
      const lookingUp = holdLookups(() =>
        Promise.race([emitted(proxySide as Socket, "close"), ended.then(unseen)]),
      );

      const client = rawProxyConnection(port);
      client.socket.write(connectText(`${NAME}:443`, []));
      await lookingUp;
      await overflowThenEnd(client.socket, proxySide as Socket, ending);
      issued();

      expect((await client.answer).length).toBe(0);
      await until(() => proxySide?.destroyed === true);
      await flushed();
      expect(dials).toEqual([]);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
      expect(errors).toEqual([]);
      lookupHold = async () => undefined;
      await expectCapFree([]);
    },
  );

  it.each([
    ["half-closes", "end"],
    ["resets", "reset"],
  ] as const)(
    "a client that sends past the hold's mark while the upstream connection is pending and then %s is closed unanswered at the mark: the pending socket destroyed, nothing written upstream, the row written before it the only one, nothing reported; its slot is free",
    async (_title, ending) => {
      await startTokenless();
      holdConnects = true;

      const client = rawProxyConnection(port);
      client.socket.write(connectText(`${NAME}:443`, []));
      await until(() => dialled.length === 1);
      await overflowThenEnd(client.socket, proxySide as Socket, ending);
      await Promise.race([emitted(proxySide as Socket, "close"), unseen()]);
      const pending = dialled[0] as Socket;
      if (!pending.destroyed) pending.connect(upstream.port, "127.0.0.1");

      expect((await client.answer).length).toBe(0);
      await flushed();
      expect(pending.destroyed).toBe(true);
      expect(upstream.accepted.every((accepted) => accepted.size === 0)).toBe(true);
      expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
      expect(errors).toEqual([]);
      holdConnects = false;
      await expectCapFree([]);
      expect(double.auditProxyPass).toHaveBeenCalledTimes(MAX_PROXY_PASS_TUNNELS + 1);
    },
  );
});
