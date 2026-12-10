import { promises as dnsPromises, getDefaultResultOrder, setDefaultResultOrder } from "node:dns";
import { mkdtempSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import type { TcpNetConnectOpts } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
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
import type { EgressProxy, EgressProxyOptions, ProxyReported } from "./proxy.js";
import { RefusalBudget } from "./refusal-budget.js";
import { TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { stubPlatform } from "./__fixtures__/platform.js";
import { rawProxyExchange } from "./__fixtures__/proxy-client.js";
import {
  answerInTunnel,
  exchangeInTunnel,
  fields,
  openTunnel,
} from "./__fixtures__/tunnel-client.js";
import type { TunnelOpen } from "./__fixtures__/tunnel-client.js";
import {
  CAN_SET_DEFAULT_CA,
  FIXTURE_CA_PEM,
  startUpstream,
  trustFixtureCaByDefault,
} from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

/** A blind tunnel's dial goes to the upstream fixture, whatever address the floor validated. */
vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, createConnection: vi.fn(actual.createConnection) };
});

const real = await vi.importActual<typeof import("node:net")>("node:net");

const REAL_PLATFORM = process.platform;
const AGENT = "agent-a";
const OTHER_AGENT = "agent-b";
const CONSUMER = "agent1";
const PATTERNS = ["api-key"];
const UID = 1001;
/** The name the specs deny; the resolver answers it nothing. */
const DENIED = "downloads.example";
/** A name `*` admits, which the resolver answers with `PUBLIC` and the upstream fixture's certificate names: a blind tunnel to it carries TLS to that fixture. */
const NAME = "fixture.example.com";
const PUBLIC = "203.0.113.7";
/** The denied name the CA's names hold, and a loopback name the upstream fixture is reached by. */
const LOOPBACK = "localhost";
/** `bücher.example` as the URL parser spells it. */
const IDN = "xn--bcher-kva.example";
const CA = createCa({ permittedHosts: [LOOPBACK], validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: [LOOPBACK] };
const ESTABLISHED = "HTTP/1.1 200 Connection Established";
const FORBIDDEN = "HTTP/1.1 403 Forbidden";
const TOKEN_CALLER = {
  principal_type: "agent",
  principal_id: AGENT,
  interface: "proxy",
  remote_address: "127.0.0.1",
};
const TOKENLESS_UID = proxySocketCaller(CONSUMER, PATTERNS, "uid");
const TOKENLESS_SOCKET = proxySocketCaller(CONSUMER, PATTERNS, "socket");
const TOOL_TOKEN = "tok-tool";
const OTHER_TOKEN = "tok-other";
const DENY_TEXT =
  "is not carried as a blind tunnel: the caller's --proxy-pass-connect spec denies it";
const SPEC_TEXT =
  "is neither a name of a loaded proxy CA nor among the caller's --proxy-pass-connect hosts (a wildcard admits names alone; an address and a port other than 443 need their own entry)";

/** A denied CONNECT's body. */
const connectDenied = (authority: string): { error: string; message: string } => ({
  error: ErrorCode.PROXY_CONNECT_DENIED,
  message: `CONNECT to ${authority} ${DENY_TEXT}`,
});

/** A denied request's body. */
const passDenied = (authority: string): { error: string; message: string } => ({
  error: ErrorCode.PROXY_PASS_DENIED,
  message: `Request to ${authority} is not carried without a secret: the caller's --proxy-pass-connect spec denies it`,
});

/** What a denied refusal of the token caller reports, under `operation` where it has one. */
const reportedDeny = (operation?: string): ProxyReported => ({
  ...(operation === undefined ? {} : { operation }),
  principal: AGENT,
  tokenless: false,
  reason: "deny",
});

/** A spec of `agent` admitting every name at 443 and denying `deny`. */
const denying = (
  deny: PassConnectSpec["deny"],
  extra: Partial<PassConnectSpec> = {},
  agent = AGENT,
): PassConnectSpec => ({ agent, entries: [{ host: "*", port: 443 }], deny, ...extra });

let upstream: UpstreamFixture;
let double: EngineDouble;
let budget: RefusalBudget;
let charge: MockInstance<RefusalBudget["charge"]>;
/** The refusal budget's clock. */
let clock: number;
let proxy: EgressProxy;
let port: number;
let errors: [ErrorCode, number][];
/** Each report's object, in the order of `errors`. */
let named: (ProxyReported | undefined)[];
/** Every key the handles' limiter was asked to draw. */
let drawn: string[];
let lookup: MockInstance;
const proxies: EgressProxy[] = [];

/** The rows that reach the upstream fixture by `localhost` get 127.0.0.1, where it listens, first: none rests on node falling from `::1` to it. */
let resultOrder: ReturnType<typeof getDefaultResultOrder>;

beforeAll(() => {
  resultOrder = getDefaultResultOrder();
  setDefaultResultOrder("ipv4first");
});

afterAll(() => {
  setDefaultResultOrder(resultOrder);
});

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
  errors = [];
  named = [];
  drawn = [];
  clock = 0;
  lookup = vi.spyOn(dnsPromises, "lookup").mockImplementation((async (hostname: string) => {
    if (hostname !== NAME) throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
    return [{ address: PUBLIC, family: 4 }];
  }) as unknown as typeof dnsPromises.lookup);
  vi.mocked(createConnection).mockImplementation(((options: TcpNetConnectOpts) =>
    real.createConnection({
      host: "127.0.0.1",
      port: upstream.port,
      allowHalfOpen: options.allowHalfOpen ?? false,
    })) as unknown as typeof createConnection);
});

afterEach(async () => {
  await Promise.all(proxies.splice(0).map((created) => created.close()));
  lookup.mockRestore();
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  double = engineDouble();
  const verify = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
  double.verifyToken.mockImplementation((token) => {
    if (token === TOOL_TOKEN) {
      return { ...verify(TOKENS.use), principal_type: TokenPrincipalType.TOOL };
    }
    if (token === OTHER_TOKEN) return { ...verify(TOKENS.use), sub: OTHER_AGENT };
    return verify(token);
  });
  budget = new RefusalBudget(undefined, undefined, () => clock);
  charge = vi.spyOn(budget, "charge");
  const limiter = new RateLimiter();
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    rateLimiter: {
      checkSecret(key, use) {
        drawn.push(key);
        limiter.checkSecret(key, use);
      },
    },
    refusalBudget: budget,
    passConnect: [denying([{ host: DENIED }, { host: LOOPBACK }])],
    onError: (err, status, reported) => {
      errors.push([err.code, status]);
      named.push(reported);
    },
    ...extra,
  });
  proxies.push(proxy);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** A proxy that serves a header-less CONNECT as `CONSUMER` by its uid, the consumer's spec denying `denied` — `DENIED` unless given — beside agent-a's. */
async function startTokenless(denied: PassConnectSpec["deny"] = [{ host: DENIED }]): Promise<void> {
  const peerUid: PeerUidLookup = async () => UID;
  await startProxy({
    peerUid,
    passConnect: [denying([{ host: DENIED }]), denying(denied, {}, CONSUMER)],
  });
  stubPlatform("linux");
  try {
    proxy.trustPeerUid(UID, CONSUMER, PATTERNS);
  } finally {
    stubPlatform(REAL_PLATFORM);
  }
}

/** A CONNECT to `authority` on the TCP listener, TLS over it verified against `ca` where it opens. */
const connectTo = (
  authority: string,
  lines: string[] = fields(),
  ca: string = CA.rootPem,
): Promise<TunnelOpen> => openTunnel({ port, authority, fields: lines, ca });

/** A refused CONNECT's status line and JSON body. */
function refusalOf(open: TunnelOpen): { status: string | undefined; body: unknown } {
  return {
    status: open.established.split("\r\n")[0],
    body: open.body === undefined ? undefined : JSON.parse(open.body),
  };
}

interface Answer {
  status: string;
  body: string;
}

/** A request to `target` written by hand, `lines` its fields beside `Host` and `Connection: close`: the answer's status line and body once the proxy closed. */
async function send(
  target: string,
  lines: string[] = fields(),
  to: number | string = port,
): Promise<Answer> {
  const answer = await rawProxyExchange(
    to,
    `GET ${target} HTTP/1.1\r\nHost: proxy\r\n${lines.map((line) => `${line}\r\n`).join("")}Connection: close\r\n\r\n`,
  );
  return {
    status: answer.slice(0, answer.indexOf("\r\n")),
    body: answer.slice(answer.indexOf("\r\n\r\n") + 4),
  };
}

/** One request line inside a tunnel to the upstream fixture by its loopback name. */
const inTunnel = (path: string, lines: string[] = [], last = false): string =>
  `GET ${path} HTTP/1.1\r\nHost: ${LOOPBACK}:${upstream.port}\r\n` +
  `${lines.map((line) => `${line}\r\n`).join("")}${last ? "Connection: close\r\n" : ""}\r\n`;

describe("the deny — a CONNECT to a denied name (§ 5.3)", () => {
  it("is 403 PROXY_CONNECT_DENIED in the deny's words, reported with reason deny, its principal and CONNECT <host>:<port>, after one access.denied row and one charge, nothing looked up; a repeat in the window is answered alike with no row, no charge and no report", async () => {
    await startProxy();

    const first = await connectTo(`${DENIED}:443`);
    const again = await connectTo(`${DENIED}:443`);

    expect(refusalOf(first)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(refusalOf(again)).toEqual(refusalOf(first));
    expect(errors).toEqual([[ErrorCode.PROXY_CONNECT_DENIED, 403]]);
    expect(named).toEqual([reportedDeny(`CONNECT ${DENIED}:443`)]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${DENIED}:443`, ErrorCode.PROXY_CONNECT_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(lookup).not.toHaveBeenCalled();
    expect(double.auditProxyPass).not.toHaveBeenCalled();
  });

  it("is judged before the cap, the bucket and the engine: the limiter not drawn and no place taken — under tunnels: 1 another target is carried right after, and while that one place is held the denied name still reads deny, not the cap's 429 —, proxyBrokersAuthority never asked for it", async () => {
    await startProxy({ passConnect: [denying([{ host: DENIED }], { tunnels: 1 })] });

    const refused = await connectTo(`${DENIED}:443`);
    const carried = await connectTo(`${NAME}:443`, fields(), FIXTURE_CA_PEM);
    const whileHeld = await connectTo(`${DENIED}:443`);
    carried.socket?.destroy();

    expect(refusalOf(refused)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(carried.established).toBe(ESTABLISHED);
    expect(carried.socket?.authorized).toBe(true);
    expect(refusalOf(whileHeld)).toEqual(refusalOf(refused));
    expect(drawn).toEqual([`pass agent:${AGENT}`]);
    expect(double.proxyBrokersAuthority.mock.calls).toEqual([[TOKEN_CALLER, `https://${NAME}`]]);
  });

  it.each([
    ["a token's caller", "token"],
    ["a tokenless consumer admitted by its uid", "tokenless"],
  ] as const)(
    "%s alike: 403 in the deny's words, its row and charge, its report its own",
    async (_title, kind) => {
      if (kind === "token") await startProxy();
      else await startTokenless();
      const caller = kind === "token" ? TOKEN_CALLER : TOKENLESS_UID;

      const refused = await connectTo(`${DENIED}:443`, kind === "token" ? fields() : []);

      expect(refusalOf(refused)).toEqual({
        status: FORBIDDEN,
        body: connectDenied(`${DENIED}:443`),
      });
      expect(named).toStrictEqual([
        {
          operation: `CONNECT ${DENIED}:443`,
          principal: kind === "token" ? AGENT : CONSUMER,
          tokenless: kind === "tokenless",
          ...(kind === "tokenless" ? { trustedBy: "uid" } : {}),
          reason: "deny",
        },
      ]);
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [caller, `CONNECT ${DENIED}:443`, ErrorCode.PROXY_CONNECT_DENIED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
    },
  );

  it("a CONNECT written in upper case is judged as the URL parser spells it: DOWNLOADS.Example:443 is denied by the entry downloads.example", async () => {
    await startProxy();

    const refused = await connectTo("DOWNLOADS.Example:443");

    expect(refusalOf(refused)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(named).toEqual([reportedDeny(`CONNECT ${DENIED}:443`)]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${DENIED}:443`, ErrorCode.PROXY_CONNECT_DENIED],
    ]);
  });

  it("a host among the CA's names that the spec denies is intercepted all the same: the CONNECT gets the CA's leaf, with no row and no charge", async () => {
    await startProxy();

    const tunnel = await connectTo(`${LOOPBACK}:${upstream.port}`);

    expect(tunnel.established).toBe(ESTABLISHED);
    expect(tunnel.socket?.authorized).toBe(true);
    expect(tunnel.socket?.getPeerCertificate().subjectaltname).toBe(`DNS:${LOOPBACK}`);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(charge).not.toHaveBeenCalled();
    expect(errors).toEqual([]);
    tunnel.socket?.destroy();
  });

  it("a target both denied and outside hosts reads deny, not spec: under hosts a.example and deny b.example a CONNECT to b.example:443", async () => {
    await startProxy({
      passConnect: [
        {
          agent: AGENT,
          entries: [{ host: "a.example", port: 443 }],
          deny: [{ host: "b.example" }],
        },
      ],
    });

    const denied = await connectTo("b.example:443");
    const outside = await connectTo("c.example:443");

    expect(refusalOf(denied)).toEqual({ status: FORBIDDEN, body: connectDenied("b.example:443") });
    expect(refusalOf(outside)).toEqual({
      status: FORBIDDEN,
      body: {
        error: ErrorCode.PROXY_CONNECT_DENIED,
        message: `CONNECT to c.example:443 ${SPEC_TEXT}`,
      },
    });
    expect(named.map((reported) => reported?.reason)).toEqual(["deny", "spec"]);
  });

  it.each([
    [
      "an entry that names 8443, under hosts * at 443 and at 8443, denies the CONNECT to :8443 and not the one to :443, which goes to the resolver: one failed proxy.pass row, no access.denied row of its own",
      denying([{ host: DENIED, port: 8443 }], {
        entries: [
          { host: "*", port: 443 },
          { host: "*", port: 8443 },
        ],
      }),
      true,
    ],
    [
      "an entry without a port, under hosts * at 443 alone, denies the CONNECT to :8443: it reads deny, not spec",
      denying([{ host: DENIED }]),
      false,
    ],
  ])("a CONNECT is judged at the port it names — %s", async (_title, spec, carriedAt443) => {
    await startProxy({ passConnect: [spec] });

    const refused = await connectTo(`${DENIED}:8443`);
    const carried = carriedAt443 ? await connectTo(`${DENIED}:443`) : undefined;

    expect(refusalOf(refused)).toEqual({
      status: FORBIDDEN,
      body: connectDenied(`${DENIED}:8443`),
    });
    expect(named[0]).toEqual(reportedDeny(`CONNECT ${DENIED}:8443`));
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${DENIED}:8443`, ErrorCode.PROXY_CONNECT_DENIED],
    ]);
    if (carried === undefined) {
      expect(lookup).not.toHaveBeenCalled();
      return;
    }
    expect(refusalOf(carried)).toMatchObject({
      status: "HTTP/1.1 502 Bad Gateway",
      body: { error: ErrorCode.DNS_RESOLUTION_FAILED },
    });
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(lookup.mock.calls[0]?.[0]).toBe(DENIED);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, `CONNECT ${DENIED}:443`, ErrorCode.DNS_RESOLUTION_FAILED],
    ]);
  });

  it("a spec for another agent denies nothing for this caller: agent-a's deny of a name refuses agent-a's CONNECT, while agent-b's, under a spec of its own without deny, is carried as a blind tunnel", async () => {
    await startProxy({
      passConnect: [
        denying([{ host: NAME }]),
        { agent: OTHER_AGENT, entries: [{ host: "*", port: 443 }] },
      ],
    });

    const refused = await connectTo(`${NAME}:443`, fields(), FIXTURE_CA_PEM);
    const carried = await connectTo(`${NAME}:443`, fields(OTHER_TOKEN), FIXTURE_CA_PEM);
    carried.socket?.destroy();

    expect(refusalOf(refused)).toEqual({ status: FORBIDDEN, body: connectDenied(`${NAME}:443`) });
    expect(carried.established).toBe(ESTABLISHED);
    expect(carried.socket?.authorized).toBe(true);
    expect(double.auditProxyPass.mock.calls).toEqual([
      [{ ...TOKEN_CALLER, principal_id: OTHER_AGENT }, `CONNECT ${NAME}:443`, undefined],
    ]);
  });

  it("a row that cannot be written answers 503 VAULT_LOCKED in the refusal's place, no charge and nothing remembered: the next CONNECT writes its row", async () => {
    await startProxy();
    double.auditProxyRefusal.mockImplementationOnce(() => {
      throw VaultError.vaultLocked();
    });

    const sealed = await connectTo(`${DENIED}:443`);
    const next = await connectTo(`${DENIED}:443`);

    expect(refusalOf(sealed)).toEqual({
      status: "HTTP/1.1 503 Service Unavailable",
      body: { error: ErrorCode.VAULT_LOCKED, message: "Vault is locked" },
    });
    expect(refusalOf(next)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(errors).toEqual([
      [ErrorCode.VAULT_LOCKED, 503],
      [ErrorCode.PROXY_CONNECT_DENIED, 403],
    ]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(2);
    expect(charge).toHaveBeenCalledTimes(1);
  });

  it("a spec its caller changes after the creation changes nothing the proxy enforces: its deny entry renamed and its deny emptied, the denied name still reads deny; a hosts entry pushed and its own widened to *, their targets still read spec", async () => {
    const denied = { host: DENIED };
    const admitted = { host: "a.example", port: 443 };
    const handed = { agent: AGENT, entries: [admitted], deny: [denied] };
    await startProxy({ passConnect: [handed] });

    denied.host = "elsewhere.example";
    handed.deny.length = 0;
    handed.entries.push({ host: "*", port: 8443 });
    admitted.host = "*";
    const stillDenied = await connectTo(`${DENIED}:443`);
    const pushed = await connectTo("c.example:8443");
    const widened = await connectTo("c.example:443");

    expect(refusalOf(stillDenied)).toEqual({
      status: FORBIDDEN,
      body: connectDenied(`${DENIED}:443`),
    });
    for (const [outside, authority] of [
      [pushed, "c.example:8443"],
      [widened, "c.example:443"],
    ] as const) {
      expect(refusalOf(outside)).toEqual({
        status: FORBIDDEN,
        body: {
          error: ErrorCode.PROXY_CONNECT_DENIED,
          message: `CONNECT to ${authority} ${SPEC_TEXT}`,
        },
      });
    }
    expect(named.map((reported) => reported?.reason)).toEqual(["deny", "spec", "spec"]);
    expect(lookup).not.toHaveBeenCalled();
  });

  it("a spec created with tunnels: 1 whose caller then sets its object's tunnels to 2 keeps the cap it was created with: with one blind tunnel open the second is 429 naming 1", async () => {
    const handed = denying([{ host: DENIED }], { tunnels: 1 });
    await startProxy({ passConnect: [handed] });

    handed.tunnels = 2;
    const open = await connectTo(`${NAME}:443`, fields(), FIXTURE_CA_PEM);
    const second = await connectTo(`${NAME}:443`, fields(), FIXTURE_CA_PEM);
    open.socket?.destroy();
    second.socket?.destroy();

    expect(open.established).toBe(ESTABLISHED);
    expect(refusalOf(second)).toEqual({
      status: "HTTP/1.1 429 Too Many Requests",
      body: {
        error: ErrorCode.RATE_LIMIT_EXCEEDED,
        message: "Blind tunnel limit exceeded: 1 open tunnels per principal",
      },
    });
  });
});

describe("the deny — a request without a placeholder to a denied name (§ 5.3)", () => {
  it.each([
    ["the path form", `/${DENIED}/x`],
    ["the absolute http:// form", `http://${DENIED}/x`],
    ["the absolute https:// form", `https://${DENIED}/x`],
  ])(
    "%s: 403 PROXY_PASS_DENIED in its words, reported with reason deny, after one access.denied row <METHOD> https://<host> and one charge — no proxy.pass row, the pass bucket not drawn, the resolver not asked",
    async (_title, target) => {
      await startProxy();

      const refused = await send(target);

      expect(refused.status).toBe(FORBIDDEN);
      expect(JSON.parse(refused.body)).toEqual(passDenied(`${DENIED}:443`));
      expect(errors).toEqual([[ErrorCode.PROXY_PASS_DENIED, 403]]);
      expect(named).toEqual([reportedDeny(`GET https://${DENIED}`)]);
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TOKEN_CALLER, `GET https://${DENIED}`, ErrorCode.PROXY_PASS_DENIED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(double.auditProxyPass).not.toHaveBeenCalled();
      expect(drawn).toEqual([]);
      expect(lookup).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["the name in upper case", "https://DOWNLOADS.Example/x", DENIED, DENIED],
    ["an IDN in its Unicode spelling, percent-encoded", "https://b%C3%BCcher.example/x", IDN, IDN],
  ])(
    "%s is refused against its entry, judged as the URL parser spells it",
    async (_title, target, entry, host) => {
      await startProxy({ passConnect: [denying([{ host: entry }])] });

      const refused = await send(target);

      expect(refused.status).toBe(FORBIDDEN);
      expect(JSON.parse(refused.body)).toEqual(passDenied(`${host}:443`));
      expect(named).toEqual([reportedDeny(`GET https://${host}`)]);
      expect(lookup).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["one trailing dot", "https", `${DENIED}.`],
    ["two trailing dots", "https", `${DENIED}..`],
    ["one trailing dot in the absolute http:// form", "http", `${DENIED}.`],
    ["two trailing dots in the absolute http:// form", "http", `${DENIED}..`],
  ])(
    "the host spelled with %s is refused as the name without them, its row and its report under GET https://<the name without them>; a second in the window, spelled without the dot, is silent",
    async (_title, scheme, spelled) => {
      await startProxy();

      const dotted = await send(`${scheme}://${spelled}/x`);
      const plain = await send(`${scheme}://${DENIED}/x`);

      expect(dotted.status).toBe(FORBIDDEN);
      expect(JSON.parse(dotted.body)).toEqual(passDenied(`${DENIED}:443`));
      expect(plain.status).toBe(FORBIDDEN);
      expect(JSON.parse(plain.body)).toEqual(passDenied(`${DENIED}:443`));
      expect(named).toEqual([reportedDeny(`GET https://${DENIED}`)]);
      expect(double.auditProxyRefusal.mock.calls).toEqual([
        [TOKEN_CALLER, `GET https://${DENIED}`, ErrorCode.PROXY_PASS_DENIED],
      ]);
      expect(charge).toHaveBeenCalledTimes(1);
      expect(lookup).not.toHaveBeenCalled();
    },
  );

  it("the host spelled with a trailing dot and a port keeps the port: its row and its report under GET https://<the name>:<port>, its text <the name>:<port>; a second in the window, spelled without the dot, is silent", async () => {
    await startProxy();

    const dotted = await send(`https://${DENIED}.:8443/x`);
    const plain = await send(`https://${DENIED}:8443/x`);

    expect(dotted.status).toBe(FORBIDDEN);
    expect(JSON.parse(dotted.body)).toEqual(passDenied(`${DENIED}:8443`));
    expect(plain.status).toBe(FORBIDDEN);
    expect(JSON.parse(plain.body)).toEqual(passDenied(`${DENIED}:8443`));
    expect(named).toEqual([reportedDeny(`GET https://${DENIED}:8443`)]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `GET https://${DENIED}:8443`, ErrorCode.PROXY_PASS_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(lookup).not.toHaveBeenCalled();
  });

  it("a host spelled with a trailing dot that the spec does not deny keeps the client's spelling in its proxy.pass row: only the deny's row is written under the host as judged", async () => {
    await startProxy();

    const carried = await send("https://carried.example./x");

    expect(carried.status).toBe("HTTP/1.1 502 Bad Gateway");
    expect(JSON.parse(carried.body)).toMatchObject({ error: ErrorCode.DNS_RESOLUTION_FAILED });
    expect(double.auditProxyPass.mock.calls).toEqual([
      [TOKEN_CALLER, "GET https://carried.example.", ErrorCode.DNS_RESOLUTION_FAILED],
    ]);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
  });

  it("a CONNECT refused first makes the request's refusal silent in that window: no row, no charge, no report", async () => {
    await startProxy();

    const connect = await connectTo(`${DENIED}:443`);
    const request = await send(`https://${DENIED}/x`);

    expect(refusalOf(connect)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(request.status).toBe(FORBIDDEN);
    expect(JSON.parse(request.body)).toEqual(passDenied(`${DENIED}:443`));
    expect(errors).toEqual([[ErrorCode.PROXY_CONNECT_DENIED, 403]]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(charge).toHaveBeenCalledTimes(1);
  });

  it("a request refused first makes the CONNECT's refusal silent in that window: no row, no charge, no report", async () => {
    await startProxy();

    const request = await send(`https://${DENIED}/x`);
    const connect = await connectTo(`${DENIED}:443`);

    expect(request.status).toBe(FORBIDDEN);
    expect(JSON.parse(request.body)).toEqual(passDenied(`${DENIED}:443`));
    expect(refusalOf(connect)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(errors).toEqual([[ErrorCode.PROXY_PASS_DENIED, 403]]);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(1);
    expect(charge).toHaveBeenCalledTimes(1);
  });

  it("a request with one placeholder to the denied name is brokered: it reaches resolveForProxy, and no deny row is written", async () => {
    await startProxy();

    const brokered = await send(`https://${DENIED}/x`, [
      ...fields(),
      "Authorization: Bearer harpoc:gh-pat",
    ]);

    expect(brokered.status).not.toBe(FORBIDDEN);
    expect(double.resolveForProxy.mock.calls).toEqual([
      ["secret://gh-pat", TOKEN_CALLER, { method: "GET", origin: `https://${DENIED}`, path: "/x" }],
    ]);
    expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    expect(named.map((reported) => reported?.reason)).toEqual([undefined]);
  });
});

describe("the deny — a request's port in each spelling (review focus 2)", () => {
  it.each([
    ["the path form's :443 written", `/${DENIED}:443/x`],
    ["the path form's :0443", `/${DENIED}:0443/x`],
    ["the absolute https:// form's :0443", `https://${DENIED}:0443/x`],
    ["the absolute http:// form's :80, which the vault dials at 443", `http://${DENIED}:80/x`],
  ])("%s is denied by an entry that names 443", async (_title, target) => {
    await startProxy({ passConnect: [denying([{ host: DENIED, port: 443 }])] });

    const refused = await send(target);

    expect(refused.status).toBe(FORBIDDEN);
    expect(JSON.parse(refused.body)).toEqual(passDenied(`${DENIED}:443`));
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `GET https://${DENIED}`, ErrorCode.PROXY_PASS_DENIED],
    ]);
  });

  it("the path form's :80, which the vault dials at 80, is denied by an entry without a port", async () => {
    await startProxy({ passConnect: [denying([{ host: DENIED }])] });

    const refused = await send(`/${DENIED}:80/x`);

    expect(refused.status).toBe(FORBIDDEN);
    expect(JSON.parse(refused.body)).toEqual(passDenied(`${DENIED}:80`));
    expect(named).toEqual([reportedDeny(`GET https://${DENIED}:80`)]);
  });

  it.each([
    ["the path form's :80", `/${DENIED}:80/x`, 80],
    ["the absolute https:// form's :8443", `https://${DENIED}:8443/x`, 8443],
  ] as const)(
    "%s is carried under an entry that names 443: the resolver asked, one failed proxy.pass row, no access.denied row",
    async (_title, target, targetPort) => {
      await startProxy({ passConnect: [denying([{ host: DENIED, port: 443 }])] });

      const carried = await send(target);

      expect(carried.status).toBe("HTTP/1.1 502 Bad Gateway");
      expect(JSON.parse(carried.body)).toMatchObject({ error: ErrorCode.DNS_RESOLUTION_FAILED });
      expect(lookup).toHaveBeenCalledTimes(1);
      expect(lookup.mock.calls[0]?.[0]).toBe(DENIED);
      expect(double.auditProxyPass.mock.calls).toEqual([
        [TOKEN_CALLER, `GET https://${DENIED}:${targetPort}`, ErrorCode.DNS_RESOLUTION_FAILED],
      ]);
      expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    },
  );
});

describe("the deny — names at the grammar's edges (review focus 1)", () => {
  it.each([
    ["a single-label name", "intranet", "intranet", true],
    ["a name with _", "under_score.example", "under_score.example", true],
    ["claude.ai itself", "claude.ai", "claude.ai", true],
    ["notclaude.ai beside claude.ai", "claude.ai", "notclaude.ai", false],
    ["a name under *.claude.ai", "*.claude.ai", "a.claude.ai", true],
    ["evilclaude.ai beside *.claude.ai", "*.claude.ai", "evilclaude.ai", false],
    ["claude.ai itself beside *.claude.ai", "*.claude.ai", "claude.ai", false],
  ] as const)("%s — deny %s, a request to %s, denied: %s", async (_title, entry, host, denied) => {
    await startProxy({ passConnect: [denying([{ host: entry }])] });

    const answer = await send(`https://${host}/x`);

    if (denied) {
      expect(answer.status).toBe(FORBIDDEN);
      expect(JSON.parse(answer.body)).toEqual(passDenied(`${host}:443`));
      expect(lookup).not.toHaveBeenCalled();
    } else {
      expect(answer.status).toBe("HTTP/1.1 502 Bad Gateway");
      expect(JSON.parse(answer.body)).toMatchObject({ error: ErrorCode.DNS_RESOLUTION_FAILED });
      expect(lookup).toHaveBeenCalledTimes(1);
      expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    }
  });
});

describe("the deny — sixty denied names in one minute (review focus 3)", () => {
  it("leave sixty refusal rows and the trip row; the sixty-first is 429 with no row, and none after it until the minute ends", async () => {
    await startProxy({ passConnect: [denying([{ host: "*.denied.example" }])] });
    const names = Array.from({ length: 60 }, (_, n) => `n${String(n + 1)}.denied.example`);

    const statuses: string[] = [];
    for (const name of names) statuses.push((await send(`https://${name}/`)).status);
    const sixtyFirst = await send("https://n61.denied.example/");
    clock = 59_999;
    const late = await send("https://n62.denied.example/");
    const rowsInTheMinute = double.auditProxyRefusal.mock.calls.length;
    clock = 60_000;
    const next = await send("https://n63.denied.example/");

    expect(statuses).toEqual(names.map(() => FORBIDDEN));
    expect(double.auditProxyRefusal.mock.calls.slice(0, 61)).toEqual([
      ...names.map((name) => [TOKEN_CALLER, `GET https://${name}`, ErrorCode.PROXY_PASS_DENIED]),
      [TOKEN_CALLER, "proxy refusal budget", ErrorCode.RATE_LIMIT_EXCEEDED],
    ]);
    expect(sixtyFirst.status).toBe("HTTP/1.1 429 Too Many Requests");
    expect(late.status).toBe("HTTP/1.1 429 Too Many Requests");
    expect(rowsInTheMinute).toBe(61);
    expect(next.status).toBe(FORBIDDEN);
    expect(double.auditProxyRefusal.mock.calls.slice(61)).toEqual([
      [TOKEN_CALLER, "GET https://n63.denied.example", ErrorCode.PROXY_PASS_DENIED],
    ]);
  });
});

describe("the deny — inside an intercepted tunnel to the denied name", () => {
  it("the request without a placeholder is 403 PROXY_PASS_DENIED after its row and charge, and the brokered one after it is served on the same tunnel", async () => {
    await startProxy();
    const tunnel = await connectTo(`${LOOPBACK}:${upstream.port}`);
    const socket = tunnel.socket as TLSSocket;

    const refused = await answerInTunnel(socket, inTunnel("/a"));
    const brokered = await exchangeInTunnel(
      socket,
      inTunnel("/b", ["Authorization: Bearer harpoc:gh-pat"], true),
    );

    expect(tunnel.established).toBe(ESTABLISHED);
    expect(refused.startsWith(`${FORBIDDEN}\r\n`)).toBe(true);
    expect(JSON.parse(refused.slice(refused.indexOf("\r\n\r\n") + 4))).toEqual(
      passDenied(`${LOOPBACK}:${upstream.port}`),
    );
    expect(brokered.startsWith("HTTP/1.1 200 OK\r\n")).toBe(true);
    expect(brokered.endsWith("2\r\nok\r\n0\r\n\r\n")).toBe(true);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/b"]);
    expect(named).toEqual([reportedDeny(`GET https://${LOOPBACK}:${upstream.port}`)]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKEN_CALLER, `GET https://${LOOPBACK}:${upstream.port}`, ErrorCode.PROXY_PASS_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(double.resolveForProxy).toHaveBeenCalledTimes(1);
  });

  it("two requests written at once, the first without a placeholder and the second brokered, are answered 403 and then with the upstream's answer, in that order on the one tunnel (review focus 5)", async () => {
    await startProxy();
    const tunnel = await connectTo(`${LOOPBACK}:${upstream.port}`);

    const answer = await exchangeInTunnel(
      tunnel.socket as TLSSocket,
      inTunnel("/a") + inTunnel("/b", ["Authorization: Bearer harpoc:gh-pat"], true),
    );

    const second = answer.indexOf("HTTP/1.1 200 OK\r\n");
    expect(answer.startsWith(`${FORBIDDEN}\r\n`)).toBe(true);
    expect(answer.slice(0, second)).toContain(`"error":"${ErrorCode.PROXY_PASS_DENIED}"`);
    expect(second).toBeGreaterThan(0);
    expect(answer.endsWith("2\r\nok\r\n0\r\n\r\n")).toBe(true);
    expect(upstream.seen.map((seen) => seen.url)).toEqual(["/b"]);
  });

  it("a consumer without a token, in the tunnel its header-less CONNECT opened under its uid: the request without a placeholder is 403 PROXY_PASS_DENIED, the upstream not reached, its access.denied row the consumer's and its report tokenless", async () => {
    await startTokenless([{ host: LOOPBACK }]);
    const tunnel = await connectTo(`${LOOPBACK}:${upstream.port}`, []);
    const socket = tunnel.socket as TLSSocket;

    const refused = await answerInTunnel(socket, inTunnel("/a"));
    socket.destroy();

    expect(tunnel.established).toBe(ESTABLISHED);
    expect(refused.startsWith(`${FORBIDDEN}\r\n`)).toBe(true);
    expect(JSON.parse(refused.slice(refused.indexOf("\r\n\r\n") + 4))).toEqual(
      passDenied(`${LOOPBACK}:${upstream.port}`),
    );
    expect(upstream.seen).toEqual([]);
    expect(named).toEqual([
      {
        operation: `GET https://${LOOPBACK}:${upstream.port}`,
        principal: CONSUMER,
        tokenless: true,
        trustedBy: "uid",
        reason: "deny",
      },
    ]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKENLESS_UID, `GET https://${LOOPBACK}:${upstream.port}`, ErrorCode.PROXY_PASS_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
  });
});

// A pass-through carries no lease and so no CA pin: the fixture CA joins the default
// store for these rows, so a request the deny let through would reach the upstream.
describe.skipIf(!CAN_SET_DEFAULT_CA)(
  "the deny — the upstream not reached, and reached where nothing is denied (the fixture CA trusted by default)",
  () => {
    let restore: () => void;

    beforeAll(() => {
      restore = trustFixtureCaByDefault();
    });

    afterAll(() => {
      restore();
    });

    it.each([
      ["the path form", () => `/${LOOPBACK}:${upstream.port}/x`],
      ["the absolute http:// form", () => `http://${LOOPBACK}:${upstream.port}/x`],
      ["the absolute https:// form", () => `https://${LOOPBACK}:${upstream.port}/x`],
    ] as const)(
      "%s to a denied name the upstream answers is 403 PROXY_PASS_DENIED and never reaches it",
      async (_title, target) => {
        await startProxy();

        const refused = await send(target());

        expect(refused.status).toBe(FORBIDDEN);
        expect(JSON.parse(refused.body)).toEqual(passDenied(`${LOOPBACK}:${upstream.port}`));
        expect(upstream.seen).toEqual([]);
        expect(double.auditProxyPass).not.toHaveBeenCalled();
      },
    );

    it("a tool subject of the agent's spelling meets no deny: its request without a placeholder is carried to the upstream", async () => {
      await startProxy();

      const carried = await send(`https://${LOOPBACK}:${upstream.port}/x`, fields(TOOL_TOKEN));

      expect(carried.status).toBe("HTTP/1.1 200 OK");
      expect(upstream.seen.map((seen) => seen.url)).toEqual(["/x"]);
      expect(double.auditProxyPass.mock.calls).toEqual([
        [
          { ...TOKEN_CALLER, principal_type: TokenPrincipalType.TOOL },
          `GET https://${LOOPBACK}:${upstream.port}`,
          undefined,
        ],
      ]);
      expect(double.auditProxyRefusal).not.toHaveBeenCalled();
    });
  },
);

// A trusted socket exists on POSIX only: its directory's mode is the one factor,
// and Windows has none to rely on — proxy.listen.test.ts holds its refusal.
describe.skipIf(process.platform === "win32")("the deny — on a trusted socket (POSIX)", () => {
  let dir: string;
  let path: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-proxy-deny-"));
    path = join(dir, "proxy-trusted.sock");
    await startProxy({ passConnect: [denying([{ host: DENIED }], {}, CONSUMER)] });
    await proxy.listenTrustedSocket(path, CONSUMER, PATTERNS);
  });

  afterEach(async () => {
    await Promise.all(proxies.splice(0).map((created) => created.close()));
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("the consumer's CONNECT to a denied name is refused alike, its row the consumer's and its report tokenless", async () => {
    const refused = await openTunnel({
      socketPath: path,
      authority: `${DENIED}:443`,
      fields: [],
      ca: CA.rootPem,
    });

    expect(refusalOf(refused)).toEqual({ status: FORBIDDEN, body: connectDenied(`${DENIED}:443`) });
    expect(named).toEqual([
      {
        operation: `CONNECT ${DENIED}:443`,
        principal: CONSUMER,
        tokenless: true,
        trustedBy: "socket",
        reason: "deny",
      },
    ]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKENLESS_SOCKET, `CONNECT ${DENIED}:443`, ErrorCode.PROXY_CONNECT_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
  });

  it("the consumer's request without a placeholder to a denied name is refused alike, its row the consumer's and its report tokenless", async () => {
    const refused = await send(`https://${DENIED}/x`, [], path);

    expect(refused.status).toBe(FORBIDDEN);
    expect(JSON.parse(refused.body)).toEqual(passDenied(`${DENIED}:443`));
    expect(named).toEqual([
      {
        operation: `GET https://${DENIED}`,
        principal: CONSUMER,
        tokenless: true,
        trustedBy: "socket",
        reason: "deny",
      },
    ]);
    expect(double.auditProxyRefusal.mock.calls).toEqual([
      [TOKENLESS_SOCKET, `GET https://${DENIED}`, ErrorCode.PROXY_PASS_DENIED],
    ]);
    expect(charge).toHaveBeenCalledTimes(1);
    expect(lookup).not.toHaveBeenCalled();
  });
});
