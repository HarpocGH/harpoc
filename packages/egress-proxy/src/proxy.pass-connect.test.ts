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
  PROXY_CONNECT_HOLD_BYTES,
  PROXY_PASS_DIAL_STAGGER_MS,
  PROXY_PASS_TUNNEL_IDLE_MS,
  PROXY_PASS_TUNNEL_RECHECK_MS,
  RATE_LIMIT_USE_SECRET,
  RateLimiter,
  TokenPrincipalType,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { ProxyCaOptions } from "./ca.js";
import type { PassConnectSpec } from "./pass-connect.js";
import { createPassTunnels } from "./pass-tunnel.js";
import type { PeerUidLookup } from "./peer-uid.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported, ProxyServed } from "./proxy.js";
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

/** The order row records the place's reservation through the proxy's own blind tunnels. */
vi.mock("./pass-tunnel.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./pass-tunnel.js")>();
  return { ...actual, createPassTunnels: vi.fn(actual.createPassTunnels) };
});

const real = await vi.importActual<typeof import("node:net")>("node:net");
const realOs = await vi.importActual<typeof import("node:os")>("node:os");
const realPassTunnels =
  await vi.importActual<typeof import("./pass-tunnel.js")>("./pass-tunnel.js");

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
/** Three addresses of which only `PUBLIC`, the last, connects. */
const SEVERAL = "several.example";
/** The resolver's answers, in its order; any other name does not resolve. */
const ANSWERS: Readonly<Record<string, string | readonly string[]>> = {
  [NAME]: PUBLIC,
  [SEVERAL]: ["203.0.113.9", "203.0.113.10", PUBLIC],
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
/** What a report names of the token caller, `CONNECT <authority>` its operation. */
const reportedFor = (authority: string): ProxyReported => ({
  operation: `CONNECT ${authority}`,
  principal: AGENT,
  tokenless: false,
});
const TOOL_TOKEN = "tok-tool";
const USER_TOKEN = "tok-user";
const OTHER_TOKEN = "tok-other";
/** The first bytes of a TLS record a client sends before the proxy's answer. */
const HELLO = "\x16\x03\x01\x00\x05hello";
/** A denied CONNECT's text after `CONNECT to <host>:<port> `, by its reason. */
const CA_TEXT =
  "is outside the proxy CA's name constraints (harpoc proxy ca init --name-constraints <host>…)";
const SPEC_TEXT =
  "is neither a name of a loaded proxy CA nor among the caller's --proxy-pass-connect hosts (a wildcard admits names alone; an address and a port other than 443 need their own entry)";
const NO_CA_TEXT =
  "is not served: no proxy CA is loaded and no --proxy-pass-connect spec names the caller";
const BROKERED_TEXT =
  "is not carried as a blind tunnel: a secret the caller may use through the proxy is allowed for that host and no proxy CA name covers it (harpoc proxy ca init --name-constraints <host>…)";
const PASS_LIMITED = "Rate limit exceeded for traffic without a secret";
/** `createEgressProxy`'s refusals of a spec's deny. */
const DENY_UNREAD = `Egress proxy: the blind-tunnel spec of agent "${AGENT}" holds a deny entry its reader would not have given (a name or *.<suffix> as the URL parser spells it, a port from 1 to 65535)`;
const DENIED_WHOLE = `Egress proxy: the blind-tunnel spec of agent "${AGENT}" holds a hosts entry its deny leaves nothing of`;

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
/** Each report's object, in the order of `errors`. */
let named: (ProxyReported | undefined)[];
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
  named = [];
  served = [];
  dials = [];
  dialled = [];
  holdConnects = false;
  proxySide = undefined;
  lookupHold = async () => undefined;
  lookup = vi.spyOn(dnsPromises, "lookup").mockImplementation((async (hostname: string) => {
    await lookupHold();
    const answer = ANSWERS[hostname];
    if (answer === undefined) {
      throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
    }
    const addresses = typeof answer === "string" ? [answer] : answer;
    return addresses.map((address) => ({ address, family: isIP(address) }));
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
    onError: (err, status, reported) => {
      errors.push([err.code, status]);
      named.push(reported);
    },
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
    body: JSON.parse(Buffer.from(blind.read(), "latin1").toString("utf8")) as {
      error: string;
      message: string;
    },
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

/** The handles' limiter, recording each key it is asked to draw, and `bucket` into `steps` where given. */
function recordingLimiter(steps?: string[]): {
  limiter: Pick<RateLimiter, "checkSecret">;
  drawn: string[];
} {
  const limiter = new RateLimiter();
  const drawn: string[] = [];
  return {
    drawn,
    limiter: {
      checkSecret(key, use) {
        drawn.push(key);
        steps?.push("bucket");
        limiter.checkSecret(key, use);
      },
    },
  };
}

/** A request without a placeholder to `http://<host>/`: the whole answer, once the proxy closed the connection. */
function plainRequest(host: string, token: string = TOKENS.use): Promise<string> {
  return rawProxyExchange(
    port,
    `GET http://${host}/ HTTP/1.1\r\nHost: ${host}\r\nProxy-Authorization: Bearer ${token}\r\nConnection: close\r\n\r\n`,
  );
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

describe("blind tunnels — the steps after the spec's match: the cap, the bucket, the engine, the floor, the row, one connection", () => {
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
    expect(named).toEqual([{ ...reportedFor(`${NAME}:443`), limit: "pass" }]);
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
    expect(named).toEqual([{ ...reportedFor(`${NAME}:443`), limit: "tunnels" }]);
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
    expect(named).toEqual([reportedFor(`${NAME}:443`)]);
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
    expect(named).toEqual([reportedFor("dead.example:443")]);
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

  it("a name whose first addresses refuse is carried to the next that connects: the addresses validated dialled in the resolver's order, from one lookup, the refused sockets destroyed; one proxy.pass row, nothing reported", async () => {
    await startProxy({ passConnect: [spec([[SEVERAL, 443]])] });

    const blind = await connectBlind(`${SEVERAL}:443`, { early: HELLO });

    expect(blind.head).toBe(ESTABLISHED);
    await vi.waitFor(() => expect(blind.read()).toBe(HELLO));
    expect(dials).toEqual([
      { host: "203.0.113.9", port: 443 },
      { host: "203.0.113.10", port: 443 },
      { host: PUBLIC, port: 443 },
    ]);
    expect(dialled.map((socket) => socket.destroyed)).toEqual([true, true, false]);
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${SEVERAL}:443`, undefined],
    ]);
    expect(errors).toEqual([]);
  });

  it("the order: the place under the cap, then the pass bucket, then the engine, then the floor", async () => {
    const steps: string[] = [];
    vi.mocked(createPassTunnels).mockImplementationOnce(() => {
      const tunnels = realPassTunnels.createPassTunnels();
      return {
        ...tunnels,
        reserve: (principal, cap) => {
          steps.push("place");
          return tunnels.reserve(principal, cap);
        },
      };
    });
    await startProxy({ rateLimiter: recordingLimiter(steps).limiter });
    double.proxyBrokersAuthority.mockImplementation(() => {
      steps.push("engine");
      return false;
    });
    lookupHold = async () => {
      steps.push("floor");
    };

    const blind = await connectBlind(`${NAME}:443`);

    expect(blind.head).toBe(ESTABLISHED);
    expect(steps).toEqual(["place", "bucket", "engine", "floor"]);
  });

  it("a spec with tunnels: 2 carries two and refuses the third 429 naming its cap, retry-after: 1, reported limit tunnels — the bucket not drawn and the engine not asked for it", async () => {
    const { limiter, drawn } = recordingLimiter();
    await startProxy({
      passConnect: [{ ...spec([[NAME, 443]]), tunnels: 2 }],
      rateLimiter: limiter,
    });

    const open = [await connectBlind(`${NAME}:443`), await connectBlind(`${NAME}:443`)];
    const over = await refusedConnect(`${NAME}:443`);

    expect(open.map((blind) => blind.head)).toEqual([ESTABLISHED, ESTABLISHED]);
    expect(over.lines[0]).toBe("HTTP/1.1 429 Too Many Requests");
    expect(over.lines).toContain("retry-after: 1");
    expect(over.body).toEqual({
      error: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Blind tunnel limit exceeded: 2 open tunnels per principal",
    });
    expect(errors).toEqual([[ErrorCode.RATE_LIMIT_EXCEEDED, 429]]);
    expect(named).toEqual([{ ...reportedFor(`${NAME}:443`), limit: "tunnels" }]);
    expect(drawn).toEqual([`pass agent:${AGENT}`, `pass agent:${AGENT}`]);
    expect(double.proxyBrokersAuthority).toHaveBeenCalledTimes(2);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(2);
  });

  it("a spec with rate: 2 refuses its third CONNECT in a minute by its pass bucket, 429 with retry-after, reported limit pass; that CONNECT's place is free again: once a token refilled, the next is carried under tunnels: 3", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    await startProxy({ passConnect: [{ ...spec([[NAME, 443]]), tunnels: 3, rate: 2 }] });

    const open = [await connectBlind(`${NAME}:443`), await connectBlind(`${NAME}:443`)];
    const limited = await refusedConnect(`${NAME}:443`);
    vi.setSystemTime(Date.now() + 30_000);
    const next = await connectBlind(`${NAME}:443`);

    expect(open.map((blind) => blind.head)).toEqual([ESTABLISHED, ESTABLISHED]);
    expect(limited.lines[0]).toBe("HTTP/1.1 429 Too Many Requests");
    expect(limited.lines).toContain("retry-after: 30");
    expect(limited.body).toEqual({ error: ErrorCode.RATE_LIMIT_EXCEEDED, message: PASS_LIMITED });
    expect(named).toEqual([{ ...reportedFor(`${NAME}:443`), limit: "pass" }]);
    expect(next.head).toBe(ESTABLISHED);
    expect(double.proxyBrokersAuthority).toHaveBeenCalledTimes(3);
  });

  it("an agent whose spec gives rate draws that bucket with a request without a placeholder too: under rate: 2 a request and a CONNECT spend it, and the next request and CONNECT are 429 pass", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    await startProxy({ passConnect: [{ ...spec([[NAME, 443]]), rate: 2 }] });

    const unresolved = await plainRequest("nowhere.example");
    const blind = await connectBlind(`${NAME}:443`);
    const limitedRequest = await plainRequest("nowhere.example");
    const limitedConnect = await refusedConnect(`${NAME}:443`);

    expect(unresolved.startsWith("HTTP/1.1 502 Bad Gateway\r\n")).toBe(true);
    expect(blind.head).toBe(ESTABLISHED);
    expect(limitedRequest.startsWith("HTTP/1.1 429 Too Many Requests\r\n")).toBe(true);
    expect(limitedRequest.endsWith(`${PASS_LIMITED}"}`)).toBe(true);
    expect(limitedConnect.lines[0]).toBe("HTTP/1.1 429 Too Many Requests");
    expect(errors).toEqual([
      [ErrorCode.DNS_RESOLUTION_FAILED, 502],
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429],
      [ErrorCode.RATE_LIMIT_EXCEEDED, 429],
    ]);
    expect(named.map((reported) => reported?.limit)).toEqual([undefined, "pass", "pass"]);
  });

  it("an agent without a spec, and a spec without rate, keep the handles' limiter: each is refused at the 121st, by request and by CONNECT", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    await startProxy({
      passConnect: [
        { ...spec([[NAME, 443]]), tunnels: 256 },
        { ...spec([[NAME, 443]], "agent-c"), rate: 2 },
      ],
    });

    const requests: string[] = [];
    for (let n = 0; n <= RATE_LIMIT_USE_SECRET; n++) {
      requests.push((await plainRequest("nowhere.example", OTHER_TOKEN)).slice(0, 12));
    }
    const open = await Promise.all(
      Array.from({ length: RATE_LIMIT_USE_SECRET }, () => connectBlind(`${NAME}:443`)),
    );
    const over = await refusedConnect(`${NAME}:443`);

    expect(requests).toEqual([
      ...Array.from({ length: RATE_LIMIT_USE_SECRET }, () => "HTTP/1.1 502"),
      "HTTP/1.1 429",
    ]);
    expect(open.every((blind) => blind.head === ESTABLISHED)).toBe(true);
    expect(over.lines[0]).toBe("HTTP/1.1 429 Too Many Requests");
    expect(over.body).toEqual({ error: ErrorCode.RATE_LIMIT_EXCEEDED, message: PASS_LIMITED });
    for (const blind of open) blind.socket.destroy();
  });

  it.each([
    ["tunnels: 0", { tunnels: 0 }, "tunnels 0"],
    ["tunnels: 1.5", { tunnels: 1.5 }, "tunnels 1.5"],
    ["rate: 0", { rate: 0 }, "rate 0"],
  ])(
    "createEgressProxy refuses a spec whose %s is no whole number of at least 1: INVALID_INPUT",
    async (_title, numbers, given) => {
      const error = await expectVaultError(
        () =>
          createEgressProxy({
            engine: engineDouble().engine,
            passConnect: [{ ...spec([[NAME, 443]]), ...numbers }],
          }),
        ErrorCode.INVALID_INPUT,
      );

      expect(error.message).toBe(
        `Egress proxy: the blind-tunnel spec of agent "${AGENT}" has ${given}, not a whole number of at least 1`,
      );
    },
  );

  it("createEgressProxy refuses two specs that name one agent, the second with hosts and limits of its own: INVALID_INPUT", async () => {
    const error = await expectVaultError(
      () =>
        createEgressProxy({
          engine: engineDouble().engine,
          passConnect: [
            spec([[NAME, 443]]),
            spec([[PUBLIC, 443]], OTHER_AGENT),
            { ...spec([["other.example", 443]]), tunnels: 2, rate: 3 },
          ],
        }),
      ErrorCode.INVALID_INPUT,
    );

    expect(error.message).toBe(
      `Egress proxy: agent "${AGENT}" is named by two blind-tunnel specs (one spec per agent)`,
    );
  });

  it.each([
    ["the wildcard alone", { host: "*" }],
    ["a name in upper case", { host: "Downloads.claude.ai" }],
    ["a trailing dot", { host: "a.example." }],
    ["an address", { host: "203.0.113.5" }],
    ["port 0", { host: "a.example", port: 0 }],
    ["port 70000", { host: "a.example", port: 70000 }],
    ["port 1.5", { host: "a.example", port: 1.5 }],
  ])(
    "createEgressProxy refuses a deny entry its reader would not have given, %s (%j), beside one it would: INVALID_INPUT",
    async (_title, entry) => {
      const error = await expectVaultError(
        () =>
          createEgressProxy({
            engine: engineDouble().engine,
            passConnect: [{ ...spec([[NAME, 443]]), deny: [{ host: "downloads.example" }, entry] }],
          }),
        ErrorCode.INVALID_INPUT,
      );

      expect(error.message).toBe(DENY_UNREAD);
    },
  );

  it("createEgressProxy refuses a spec whose one hosts entry, *.example.com, its deny leaves nothing of: INVALID_INPUT", async () => {
    const error = await expectVaultError(
      () =>
        createEgressProxy({
          engine: engineDouble().engine,
          passConnect: [{ ...spec([["*.example.com", 443]]), deny: [{ host: "*.example.com" }] }],
        }),
      ErrorCode.INVALID_INPUT,
    );

    expect(error.message).toBe(DENIED_WHOLE);
  });

  it("createEgressProxy takes the carve-out the key is for: hosts *.example.com, deny downloads.example.com", () => {
    expect(() =>
      proxies.push(
        createEgressProxy({
          engine: engineDouble().engine,
          passConnect: [
            { ...spec([["*.example.com", 443]]), deny: [{ host: "downloads.example.com" }] },
          ],
        }),
      ),
    ).not.toThrow();
  });

  it("createEgressProxy answers a spec that fails its limits and its deny in the limits' words: INVALID_INPUT", async () => {
    const error = await expectVaultError(
      () =>
        createEgressProxy({
          engine: engineDouble().engine,
          passConnect: [{ ...spec([[NAME, 443]]), tunnels: 0, deny: [{ host: "*" }] }],
        }),
      ErrorCode.INVALID_INPUT,
    );

    expect(error.message).toBe(
      `Egress proxy: the blind-tunnel spec of agent "${AGENT}" has tunnels 0, not a whole number of at least 1`,
    );
  });

  it("createEgressProxy answers two specs that name one agent, the first with a deny entry its reader would not have given, in the deny's words: INVALID_INPUT", async () => {
    const error = await expectVaultError(
      () =>
        createEgressProxy({
          engine: engineDouble().engine,
          passConnect: [
            { ...spec([[NAME, 443]]), deny: [{ host: "*" }] },
            spec([["other.example", 443]]),
          ],
        }),
      ErrorCode.INVALID_INPUT,
    );

    expect(error.message).toBe(DENY_UNREAD);
  });
});

describe("blind tunnels — a CONNECT the spec does not serve is 403, in the words of its reason", () => {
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
      expect(named).toEqual([{ ...reportedFor(authority), reason: "spec" }]);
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

  it("another agent's spec serves only that agent: agent-b's CONNECT under agent-a's spec, with a CA, is 403 for the reason ca, in its words; the engine not asked", async () => {
    await startProxy();

    const refused = await refusedConnect(`${NAME}:443`, fields(OTHER_TOKEN));

    expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(refused.body).toEqual({
      error: ErrorCode.PROXY_CONNECT_DENIED,
      message: `CONNECT to ${NAME}:443 ${CA_TEXT}`,
    });
    expect(named).toEqual([
      { ...reportedFor(`${NAME}:443`), principal: OTHER_AGENT, reason: "ca" },
    ]);
    expect(dials).toEqual([]);
    expect(double.proxyBrokersAuthority).not.toHaveBeenCalled();
  });

  it.each([
    ["with a CA", "an address under *", true, `${PUBLIC}:443`, "*", 443],
    ["with a CA", "port 80 under the name's entry", true, `${NAME}:80`, NAME, 443],
    ["without a CA", "an address under *", false, `${PUBLIC}:443`, "*", 443],
    ["without a CA", "port 80 under the name's entry", false, `${NAME}:80`, NAME, 443],
  ])(
    "a spec for the caller that does not admit the target, %s (%s), is 403 for the reason spec, in its words, after one access.denied row and a charge; the engine not asked",
    async (_ca, _target, withCa, authority, host, entryPort) => {
      await startProxy({ passConnect: [spec([[host, entryPort]])] }, withCa);

      const refused = await refusedConnect(authority);

      expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(refused.body).toEqual({
        error: ErrorCode.PROXY_CONNECT_DENIED,
        message: `CONNECT to ${authority} ${SPEC_TEXT}`,
      });
      expect(named).toEqual([{ ...reportedFor(authority), reason: "spec" }]);
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TOKEN_CALLER, `CONNECT ${authority}`, ErrorCode.PROXY_CONNECT_DENIED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(double.proxyBrokersAuthority).not.toHaveBeenCalled();
      expect(dials).toEqual([]);
    },
  );

  it("specs for another agent alone and no CA: the caller's CONNECT is 403 for the reason no_ca, in its words, after one access.denied row and a charge", async () => {
    await startProxy({ passConnect: [spec([[NAME, 443]], OTHER_AGENT)] }, false);

    const refused = await refusedConnect(`${NAME}:443`);

    expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(refused.body).toEqual({
      error: ErrorCode.PROXY_CONNECT_DENIED,
      message: `CONNECT to ${NAME}:443 ${NO_CA_TEXT}`,
    });
    expect(named).toEqual([{ ...reportedFor(`${NAME}:443`), reason: "no_ca" }]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${NAME}:443`, ErrorCode.PROXY_CONNECT_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(double.proxyBrokersAuthority).not.toHaveBeenCalled();
  });
});

describe("blind tunnels — a host a secret of the caller is brokered for is never carried blind (§ 5.6)", () => {
  it.each([
    ["a token's caller", "token"],
    ["a tokenless consumer", "tokenless"],
  ] as const)(
    "%s, the engine answering true: 403 in the reason brokered's words after one access.denied row CONNECT <host>:<port> and one charge, reported; nothing looked up or dialled, no proxy.pass row; a repeat in the window is 403 with no row, no charge and no report, and the engine is asked again",
    async (_title, kind) => {
      if (kind === "token") await startProxy();
      else await startTokenless();
      const caller = kind === "token" ? TOKEN_CALLER : TRUSTED;
      const lines = kind === "token" ? fields() : [];
      double.proxyBrokersAuthority.mockReturnValue(true);

      const first = await refusedConnect(`${NAME}:443`, lines);
      const again = await refusedConnect(`${NAME}:443`, lines);

      expect(first.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(first.body).toEqual({
        error: ErrorCode.PROXY_CONNECT_DENIED,
        message: `CONNECT to ${NAME}:443 ${BROKERED_TEXT}`,
      });
      expect(again.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(again.body).toEqual(first.body);
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [caller, `CONNECT ${NAME}:443`, ErrorCode.PROXY_CONNECT_DENIED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(errors).toEqual([[ErrorCode.PROXY_CONNECT_DENIED, 403]]);
      expect(named).toEqual([
        {
          operation: `CONNECT ${NAME}:443`,
          principal: kind === "token" ? AGENT : CONSUMER,
          tokenless: kind === "tokenless",
          reason: "brokered",
        },
      ]);
      expect(double.proxyBrokersAuthority.mock.calls).toEqual([
        [caller, `https://${NAME}`],
        [caller, `https://${NAME}`],
      ]);
      expect(lookup).not.toHaveBeenCalled();
      expect(dials).toEqual([]);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
      expect(served).toEqual([]);
    },
  );

  it("a remembered authority is asked again: the engine then answering false carries the next CONNECT, its proxy.pass row the only one beside the refusal's", async () => {
    await startProxy();
    double.proxyBrokersAuthority.mockReturnValueOnce(true);

    const refused = await refusedConnect(`${NAME}:443`);
    const blind = await connectBlind(`${NAME}:443`);

    expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(blind.head).toBe(ESTABLISHED);
    expect(double.proxyBrokersAuthority).toHaveBeenCalledTimes(2);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${NAME}:443`, undefined],
    ]);
  });

  it("a brokered refusal draws one token of the pass bucket and frees its place: under tunnels: 1 the next CONNECT, the engine answering false, is carried", async () => {
    const { limiter, drawn } = recordingLimiter();
    await startProxy({
      passConnect: [{ ...spec([[NAME, 443]]), tunnels: 1 }],
      rateLimiter: limiter,
    });
    double.proxyBrokersAuthority.mockReturnValueOnce(true);

    const refused = await refusedConnect(`${NAME}:443`);
    const drawnByRefusal = drawn.length;
    const blind = await connectBlind(`${NAME}:443`);

    expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
    expect(drawnByRefusal).toBe(1);
    expect(blind.head).toBe(ESTABLISHED);
    expect(drawn).toEqual([`pass agent:${AGENT}`, `pass agent:${AGENT}`]);
  });

  it.each([
    [
      "an IPv6 literal keeps its brackets",
      "[2001:DB8::1]:443",
      "[2001:db8::1]",
      443,
      "https://[2001:db8::1]",
    ],
    ["0x7f.1 is the address URL spells", "0x7f.1:443", "127.0.0.1", 443, "https://127.0.0.1"],
    ["a port other than 443 is named", `${NAME}:8443`, NAME, 8443, `https://${NAME}:8443`],
  ])(
    "the engine is asked the origin as the URL parser spells it, never the CONNECT's text: %s",
    async (_title, authority, entry, entryPort, origin) => {
      await startProxy({ passConnect: [spec([[entry, entryPort]])] });
      double.proxyBrokersAuthority.mockReturnValue(true);

      const refused = await refusedConnect(authority);

      expect(refused.lines[0]).toBe("HTTP/1.1 403 Forbidden");
      expect(double.proxyBrokersAuthority.mock.calls).toEqual([[TOKEN_CALLER, origin]]);
      expect(named).toEqual([{ ...reportedFor(authority.toLowerCase()), reason: "brokered" }]);
    },
  );

  it.each([
    [
      "VAULT_LOCKED",
      () => VaultError.vaultLocked(),
      "HTTP/1.1 503 Service Unavailable",
      [ErrorCode.VAULT_LOCKED, 503],
      { error: ErrorCode.VAULT_LOCKED, message: "Vault is locked" },
    ],
    [
      "INTERNAL_ERROR",
      () => VaultError.internalError("the blind tunnel's admission failed unexpectedly"),
      "HTTP/1.1 500 Internal Server Error",
      [ErrorCode.INTERNAL_ERROR, 500],
      {
        error: ErrorCode.INTERNAL_ERROR,
        message: "the blind tunnel's admission failed unexpectedly",
      },
    ],
  ] as const)(
    "the engine throwing %s refuses the CONNECT with it, reported — no row, no charge, nothing looked up or dialled",
    async (_title, thrown, status, reported, body) => {
      await startProxy();
      double.proxyBrokersAuthority.mockImplementation(() => {
        throw thrown();
      });

      const refused = await refusedConnect(`${NAME}:443`);

      expect(refused.lines[0]).toBe(status);
      expect(refused.body).toEqual(body);
      expect(errors).toEqual([reported]);
      expect(named).toEqual([reportedFor(`${NAME}:443`)]);
      expect(double.auditProxyRefusal).not.toHaveBeenCalled();
      expect(double.auditProxyPass).not.toHaveBeenCalled();
      expect(charge).not.toHaveBeenCalled();
      expect(lookup).not.toHaveBeenCalled();
      expect(dials).toEqual([]);
    },
  );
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
      expect(named).toEqual([reportedFor(authority)]);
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
    expect(named).toEqual([reportedFor("nowhere.example:443")]);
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

  it.each([
    ["resets", "reset"],
    ["half-closes", "end"],
  ] as const)(
    "a client that %s while two dial attempts are pending gets no 200: both pending sockets are destroyed, no further address is dialled, a late error on either ends nothing; the row written before it left is the only one, nothing reported, nothing unhandled; its slot is free",
    async (_title, ending) => {
      const unhandled: unknown[] = [];
      const onUnhandled = (reason: unknown): void => {
        unhandled.push(reason);
      };
      process.on("unhandledRejection", onUnhandled);
      try {
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        await startProxy({
          passConnect: [
            spec([
              [SEVERAL, 443],
              [NAME, 443],
            ]),
          ],
        });
        holdConnects = true;
        let leave = (): void => undefined;
        const left = new Promise<void>((resolve) => {
          leave = resolve;
        });

        const answer = rawProxyExchangeEnding(
          port,
          connectText(`${SEVERAL}:443`),
          left,
          ending,
          HELLO,
        );
        await until(() => dialled.length === 1);
        vi.advanceTimersByTime(PROXY_PASS_DIAL_STAGGER_MS);
        expect(dialled).toHaveLength(2);
        leave();

        expect(await answer).toBe("");
        await until(() => dialled.every((socket) => socket.destroyed));
        vi.advanceTimersByTime(PROXY_PASS_DIAL_STAGGER_MS * 2);
        expect(dials.map((each) => each.host)).toEqual(["203.0.113.9", "203.0.113.10"]);
        for (const socket of dialled) {
          expect(() => socket.emit("error", new Error("late"))).not.toThrow();
        }
        await flushed();
        expect(unhandled).toEqual([]);
        expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
        expect(errors).toEqual([]);
        vi.useRealTimers();
        holdConnects = false;
        await expectCapFree(fields());
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }
    },
  );

  it("a client that resets after its place is reserved and before the engine answers gets no 200: its place is freed, no row is written once the reset is seen, nothing reported, no unhandled error, and the next CONNECTs are served", async () => {
    await startTokenless();
    const client = rawProxyConnection(port);
    double.proxyBrokersAuthority.mockImplementationOnce(() => {
      client.socket.resetAndDestroy();
      return false;
    });
    const lookingUp = holdLookups(() =>
      Promise.race([emitted(proxySide as Socket, "close"), emitted(proxySide as Socket, "end")]),
    );

    client.socket.write(connectText(`${NAME}:443`, []));
    await lookingUp;
    expect(double.proxyBrokersAuthority).toHaveBeenCalledTimes(1);

    expect(await client.answer).toBe("");
    await until(() => proxySide?.destroyed === true);
    await flushed();
    expect(dials).toEqual([]);
    expect(double.auditProxyPass).not.toHaveBeenCalled();
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(errors).toEqual([]);
    lookupHold = async () => undefined;
    await expectCapFree([]);
  });
});

describe("the hold's mark: PROXY_CONNECT_HOLD_BYTES on every platform, the bytes read with the CONNECT counted", () => {
  /** A header-less CONNECT and `behind` bytes in one write; its uid is named once the proxy has read every byte or closed the connection. */
  async function sendBehind(behind: number): Promise<{ answer: Promise<string> }> {
    const written = Buffer.concat([
      Buffer.from(connectText(`${NAME}:443`, [])),
      Buffer.alloc(behind, 0x61),
    ]);
    await startTokenless({
      peerUid: async (socket) => {
        proxySide = socket;
        await until(() => socket.destroyed || socket.bytesRead >= written.length);
        return UID;
      },
    });
    const client = rawProxyConnection(port);
    clients.push(client.socket);
    client.socket.write(written);
    return { answer: client.answer };
  }

  it("PROXY_CONNECT_HOLD_BYTES bytes behind a CONNECT close it unanswered at the mark: no tunnel, nothing dialled, no row, nothing reported", async () => {
    const { answer } = await sendBehind(PROXY_CONNECT_HOLD_BYTES);

    expect(await answer).toBe("");
    await until(() => proxySide?.destroyed === true);
    await flushed();
    expect(dials).toEqual([]);
    expect(double.auditProxyPass).not.toHaveBeenCalled();
    expect(errors).toEqual([]);
  });

  it("one byte fewer is held whole: the tunnel opens and the upstream reads every byte sent behind the CONNECT, in order", async () => {
    const behind = PROXY_CONNECT_HOLD_BYTES - 1;
    await sendBehind(behind);

    await vi.waitFor(() => expect(upstream.accepted[0]?.size).toBe(behind), {
      timeout: PROXY_CLIENT_TIMEOUT_MS,
    });
    expect(upstream.accepted[0]?.read().equals(Buffer.alloc(behind, 0x61))).toBe(true);
    expect(proxySide?.destroyed).toBe(false);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(1);
  });
});
