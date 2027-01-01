import { mkdtempSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import type { Server, Socket, TcpNetConnectOpts } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import {
  ErrorCode,
  PROXY_CREDENTIAL_REPORT_MS,
  PROXY_PASS_TUNNEL_RECHECK_MS,
  VaultError,
} from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import type { ProxyCaOptions } from "./ca.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, EgressProxyOptions, ProxyReported } from "./proxy.js";
import { TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { inTime, rawProxyExchange } from "./__fixtures__/proxy-client.js";
import {
  ESTABLISHED,
  answerInTunnel,
  closeOf,
  connectClients,
  exchangeInTunnel,
  openTunnel,
} from "./__fixtures__/tunnel-client.js";

/** A blind tunnel's dial goes to the suite's TCP upstream, whatever address the floor validated. */
vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, createConnection: vi.fn(actual.createConnection) };
});

const real = await vi.importActual<typeof import("node:net")>("node:net");

const HOSTS = ["127.0.0.1"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CA_OPTIONS: ProxyCaOptions = { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS };
/** An intercepted tunnel's authority: its requests here are refused before any upstream. */
const TUNNELLED = "127.0.0.1:443";
/** A documentation address the blind-tunnel spec admits by its own entry, so the floor resolves no name. */
const PUBLIC = "203.0.113.7";
const MALFORMED = "Basic !!!!";
const FORGED_TOKEN = "tok-forged";

type Report = [ErrorCode, number, ProxyReported | undefined];
const MALFORMED_REPORT: Report = [ErrorCode.INVALID_TOKEN, 401, undefined];
const REVOKED_REPORT: Report = [ErrorCode.TOKEN_REVOKED, 401, undefined];
const EXPIRED_REPORT: Report = [ErrorCode.TOKEN_EXPIRED, 407, undefined];
const MISSING_REPORT: Report = [ErrorCode.INVALID_TOKEN, 407, undefined];
const SEALED_REPORT: Report = [ErrorCode.VAULT_LOCKED, 503, undefined];
/** `report` carrying the count of its code's refusals its minute kept out. */
const counted = (report: Report, unreported: number): Report => [
  report[0],
  report[1],
  { unreported },
];
const MALFORMED_BODY = {
  error: ErrorCode.INVALID_TOKEN,
  message: "Malformed Proxy-Authorization header",
};
const REVOKED_BODY = { error: ErrorCode.TOKEN_REVOKED, message: "Token revoked" };
const EXPIRED_BODY = { error: ErrorCode.TOKEN_EXPIRED, message: "Token expired" };

let double: EngineDouble;
let proxy: EgressProxy;
let port: number;
let reports: Report[];
let upstream: Server;
let upstreamPort: number;
const accepted: Socket[] = [];
const clients: Socket[] = [];
const proxies: EgressProxy[] = [];

beforeAll(async () => {
  upstream = real.createServer((socket) => {
    accepted.push(socket);
    socket.on("error", () => socket.destroy());
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()));
  upstreamPort = (upstream.address() as { port: number }).port;
});

afterAll(async () => {
  await new Promise<void>((resolve) => upstream.close(() => resolve()));
});

beforeEach(() => {
  reports = [];
  vi.mocked(createConnection).mockImplementation(((options: TcpNetConnectOpts) =>
    real.createConnection({
      host: "127.0.0.1",
      port: upstreamPort,
      allowHalfOpen: options.allowHalfOpen ?? false,
    })) as unknown as typeof createConnection);
});

afterEach(async () => {
  vi.useRealTimers();
  for (const client of clients.splice(0)) client.destroy();
  await Promise.all(proxies.splice(0).map((created) => created.close()));
  for (const socket of accepted.splice(0)) socket.destroy();
  vi.mocked(createConnection).mockImplementation(real.createConnection);
});

async function startProxy(extra: Partial<EgressProxyOptions> = {}): Promise<void> {
  double = engineDouble();
  const verify = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
  double.verifyToken.mockImplementation((token) => {
    if (token === FORGED_TOKEN) {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token signature");
    }
    return verify(token);
  });
  proxy = createEgressProxy({
    engine: double.engine,
    ca: CA_OPTIONS,
    onError: (err, status, reported) => reports.push([err.code, status, reported]),
    ...extra,
  });
  proxies.push(proxy);
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
}

/** Every token the engine verifies from now on is revoked. */
function revokeEveryToken(): void {
  double.verifyToken.mockImplementation(() => {
    throw VaultError.tokenRevoked();
  });
}

/** Every token the engine verifies from now on fails its signature: `INVALID_TOKEN`, a malformed header's code. */
function forgeEveryToken(): void {
  double.verifyToken.mockImplementation(() => {
    throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token signature");
  });
}

/** A plain request the admission refuses, with `credential` as its `Proxy-Authorization` or without the header, on the TCP listener or the socket at `to`; resolves with the answer as its client reads it. */
function refused(credential?: string, to: number | string = port): Promise<string> {
  const header = credential === undefined ? "" : `Proxy-Authorization: ${credential}\r\n`;
  return rawProxyExchange(
    to,
    `GET /127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1\r\n${header}Connection: close\r\n\r\n`,
  );
}

/** A CONNECT the admission refuses, with `credential` as its `Proxy-Authorization`. */
function refusedConnect(credential: string): Promise<string> {
  return rawProxyExchange(
    port,
    `CONNECT ${TUNNELLED} HTTP/1.1\r\nHost: ${TUNNELLED}\r\nProxy-Authorization: ${credential}\r\n\r\n`,
  );
}

const statusLine = (answer: string): string => answer.slice(0, answer.indexOf("\r\n"));

const bodyOf = (answer: string): unknown =>
  JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4)) as unknown;

/** A request's answer as its client reads it but for the one `Date` field, which node writes from the wall clock. */
function undated(answer: string): string {
  const lines = answer.split("\r\n");
  expect(lines.filter((line) => line.startsWith("Date: "))).toHaveLength(1);
  return lines.filter((line) => !line.startsWith("Date: ")).join("\r\n");
}

/** An intercepted tunnel opened with `TOKENS.use`. */
async function interceptedTunnel(): Promise<TLSSocket> {
  const opened = await openTunnel({
    port,
    authority: TUNNELLED,
    fields: [`Proxy-Authorization: Bearer ${TOKENS.use}`],
    ca: CA.rootPem,
  });
  expect(opened.established).toBe(ESTABLISHED);
  return opened.socket as TLSSocket;
}

const IN_TUNNEL = `GET /x HTTP/1.1\r\nHost: ${TUNNELLED}\r\n\r\n`;

const { connectBlind } = connectClients({ port: () => port, clients });

describe("a credential refused before its caller is admitted: reported at most once in PROXY_CREDENTIAL_REPORT_MS for its code, its answer unchanged (§ 5.5)", () => {
  it("a malformed Proxy-Authorization at 0 ms and at 59 999 ms is reported once, a third at exactly PROXY_CREDENTIAL_REPORT_MS again, under a faked clock; each answer the first's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    expect(performance.now()).toBe(0);
    const answers = [await refused(MALFORMED)];
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1);
    answers.push(await refused(MALFORMED));
    expect(reports).toEqual([MALFORMED_REPORT]);
    vi.advanceTimersByTime(1);
    answers.push(await refused(MALFORMED));

    expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 1)]);
    const first = answers[0] as string;
    expect(statusLine(first)).toBe("HTTP/1.1 401 Unauthorized");
    expect(bodyOf(first)).toEqual(MALFORMED_BODY);
    expect(answers.map(undated)).toEqual(answers.map(() => undated(first)));
  });

  it("a malformed header, a revoked token and an expired token inside one minute are reported once each — a minute for each code —, a second of each inside it not at all; each answer the first of its kind's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();
    const credentials = [MALFORMED, `Bearer ${TOKENS.revoked}`, `Bearer ${TOKENS.expired}`];

    const first: string[] = [];
    for (const credential of credentials) first.push(await refused(credential));
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS / 2);
    const second: string[] = [];
    for (const credential of credentials) second.push(await refused(credential));

    expect(reports).toEqual([MALFORMED_REPORT, REVOKED_REPORT, EXPIRED_REPORT]);
    expect(first.map(statusLine)).toEqual([
      "HTTP/1.1 401 Unauthorized",
      "HTTP/1.1 401 Unauthorized",
      "HTTP/1.1 407 Proxy Authentication Required",
    ]);
    expect(first.map(bodyOf)).toEqual([MALFORMED_BODY, REVOKED_BODY, EXPIRED_BODY]);
    expect(second.map(undated)).toEqual(first.map(undated));
  });

  it("a token whose signature fails after a malformed header, inside the minute, is not reported: one minute for INVALID_TOKEN; at PROXY_CREDENTIAL_REPORT_MS it is, its answer the silent one's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    await refused(MALFORMED);
    vi.advanceTimersByTime(1_000);
    const silent = await refused(`Bearer ${FORGED_TOKEN}`);
    expect(reports).toEqual([MALFORMED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    const reported = await refused(`Bearer ${FORGED_TOKEN}`);

    expect(reports).toEqual([MALFORMED_REPORT, [ErrorCode.INVALID_TOKEN, 401, { unreported: 1 }]]);
    expect(double.verifyToken.mock.calls).toEqual([[FORGED_TOKEN], [FORGED_TOKEN]]);
    expect(statusLine(silent)).toBe("HTTP/1.1 401 Unauthorized");
    expect(bodyOf(silent)).toEqual({
      error: ErrorCode.INVALID_TOKEN,
      message: "Invalid token signature",
    });
    expect(undated(silent)).toBe(undated(reported));
  });

  it("a CONNECT with a malformed Proxy-Authorization inside the minute a request spent is not reported; one at PROXY_CREDENTIAL_REPORT_MS is, its answer the silent one's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    await refused(MALFORMED);
    vi.advanceTimersByTime(1_000);
    const silent = await refusedConnect(MALFORMED);
    expect(reports).toEqual([MALFORMED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    const reported = await refusedConnect(MALFORMED);

    expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 1)]);
    expect(statusLine(silent)).toBe("HTTP/1.1 401 Unauthorized");
    expect(bodyOf(silent)).toEqual(MALFORMED_BODY);
    expect(silent).toBe(reported);
  });

  it("a token revoked mid-tunnel inside the minute a revoked token spent outside it: the request is 401 with connection: close and its tunnel ends, reported nothing; in another tunnel at PROXY_CREDENTIAL_REPORT_MS the same is reported, its answer the silent one's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();
    const silentTunnel = await interceptedTunnel();
    const laterTunnel = await interceptedTunnel();

    await refused(`Bearer ${TOKENS.revoked}`);
    revokeEveryToken();
    vi.advanceTimersByTime(1_000);
    const silentClosed = closeOf(silentTunnel);
    const silent = await answerInTunnel(silentTunnel, IN_TUNNEL);
    expect(silent.split("\r\n")).toContain("Connection: close");
    await inTime(silentClosed, "the tunnel did not close after its Connection: close");
    expect(reports).toEqual([REVOKED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    const reported = await exchangeInTunnel(laterTunnel, IN_TUNNEL);

    expect(reports).toEqual([REVOKED_REPORT, counted(REVOKED_REPORT, 1)]);
    expect(statusLine(silent)).toBe("HTTP/1.1 401 Unauthorized");
    expect(bodyOf(silent)).toEqual(REVOKED_BODY);
    expect(undated(silent)).toBe(undated(reported));
    expect(silentTunnel.destroyed).toBe(true);
  });

  it("a blind tunnel whose re-check fails on its revoked token reports nothing and leaves the minute unspent: a request with a revoked token right after it is reported", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy({
      passConnect: [{ agent: "agent-a", entries: [{ host: PUBLIC, port: 443 }] }],
    });
    const blind = await connectBlind(`${PUBLIC}:443`);
    expect(blind.head).toBe(ESTABLISHED);
    revokeEveryToken();

    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_RECHECK_MS + 1_000);
    blind.socket.write("after-the-re-check");
    await blind.closed;
    expect(double.verifyToken).toHaveBeenCalledTimes(2);
    expect(reports).toEqual([]);
    const answer = await refused(`Bearer ${TOKENS.revoked}`);

    expect(statusLine(answer)).toBe("HTTP/1.1 401 Unauthorized");
    expect(bodyOf(answer)).toEqual(REVOKED_BODY);
    expect(reports).toEqual([REVOKED_REPORT]);
  });

  it("two requests without any credential are each reported — the missing credential's 407 is no refused credential —, and a malformed header after them is reported", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    const answers = [await refused(), await refused()];
    await refused(MALFORMED);

    expect(reports).toEqual([MISSING_REPORT, MISSING_REPORT, MALFORMED_REPORT]);
    const first = answers[0] as string;
    expect(statusLine(first)).toBe("HTTP/1.1 407 Proxy Authentication Required");
    expect(bodyOf(first)).toEqual({
      error: ErrorCode.INVALID_TOKEN,
      message: "Missing Proxy-Authorization header",
    });
    expect(undated(answers[1] as string)).toBe(undated(first));
  });

  it("verifyToken throwing VAULT_LOCKED twice is reported twice: a sealed vault's 503 is no refused credential", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    const answers = [
      await refused(`Bearer ${TOKENS.sealed}`),
      await refused(`Bearer ${TOKENS.sealed}`),
    ];

    expect(reports).toEqual([SEALED_REPORT, SEALED_REPORT]);
    const first = answers[0] as string;
    expect(statusLine(first)).toBe("HTTP/1.1 503 Service Unavailable");
    expect(bodyOf(first)).toEqual({ error: ErrorCode.VAULT_LOCKED, message: "Vault is locked" });
    expect(undated(answers[1] as string)).toBe(undated(first));
  });
});

/** Where a refused credential is made, and its answer as two of its kind compare: a request's but for node's `Date`, a CONNECT's whole. */
interface Venue {
  refuse: () => Promise<string>;
  compared: (answer: string) => string;
}

const whole = (answer: string): string => answer;

/** A refusal inside the next of `tunnels`, each opened before `forgeEveryToken`: its token refused `INVALID_TOKEN`. */
const inTunnel = (tunnels: TLSSocket[]): Venue => ({
  refuse: () => exchangeInTunnel(tunnels.shift() as TLSSocket, IN_TUNNEL),
  compared: undated,
});

/** One refused credential at each of `venues` in turn inside one minute, then one at `next` once the minute ended: `next`'s two answers, as its venue compares them. */
async function acrossTheMinute(venues: Record<string, Venue>, next: string): Promise<string[]> {
  const venue = venues[next] as Venue;
  const answers: string[] = [];
  for (const [name, each] of Object.entries(venues)) {
    const answer = await each.refuse();
    if (name === next) answers.push(answer);
  }
  vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS);
  answers.push(await venue.refuse());
  return answers.map(venue.compared);
}

describe("a refused credential's count: each of its code its minute marked silent, carried as unreported by that code's next report (§ 5.4)", () => {
  it("three malformed headers in one minute are reported once, without a field; the first after the minute reports unreported: 2; each answer the first's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    const answers = [await refused(MALFORMED)];
    vi.advanceTimersByTime(1_000);
    answers.push(await refused(MALFORMED), await refused(MALFORMED));
    expect(reports).toEqual([MALFORMED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    answers.push(await refused(MALFORMED));

    expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 2)]);
    const first = answers[0] as string;
    expect(statusLine(first)).toBe("HTTP/1.1 401 Unauthorized");
    expect(bodyOf(first)).toEqual(MALFORMED_BODY);
    expect(answers.map(undated)).toEqual(answers.map(() => undated(first)));
  });

  it("the count starts again at each report: a refusal after a minute that kept none out reports no field; each answer the first's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    const answers = [await refused(MALFORMED)];
    vi.advanceTimersByTime(1_000);
    answers.push(await refused(MALFORMED));
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    answers.push(await refused(MALFORMED));
    expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 1)]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS);
    answers.push(await refused(MALFORMED));

    expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 1), MALFORMED_REPORT]);
    const first = answers[0] as string;
    expect(answers.map(undated)).toEqual(answers.map(() => undated(first)));
  });

  it("a revoked token's count stands apart from a malformed header's: after the minute each code reports its own; each answer the first of its kind's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    const malformed = [await refused(MALFORMED)];
    const revoked = [await refused(`Bearer ${TOKENS.revoked}`)];
    vi.advanceTimersByTime(1_000);
    malformed.push(await refused(MALFORMED), await refused(MALFORMED));
    revoked.push(await refused(`Bearer ${TOKENS.revoked}`));
    expect(reports).toEqual([MALFORMED_REPORT, REVOKED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    revoked.push(await refused(`Bearer ${TOKENS.revoked}`));
    malformed.push(await refused(MALFORMED));

    expect(reports).toEqual([
      MALFORMED_REPORT,
      REVOKED_REPORT,
      counted(REVOKED_REPORT, 1),
      counted(MALFORMED_REPORT, 2),
    ]);
    const [firstMalformed, firstRevoked] = [malformed[0] as string, revoked[0] as string];
    expect(bodyOf(firstMalformed)).toEqual(MALFORMED_BODY);
    expect(bodyOf(firstRevoked)).toEqual(REVOKED_BODY);
    expect(malformed.map(undated)).toEqual(malformed.map(() => undated(firstMalformed)));
    expect(revoked.map(undated)).toEqual(revoked.map(() => undated(firstRevoked)));
  });

  it("a missing credential's 407 after the minute, its code INVALID_TOKEN too, carries no count and leaves it: the malformed header after it reports unreported: 1", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    await refused(MALFORMED);
    vi.advanceTimersByTime(1_000);
    await refused(MALFORMED);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    const missing = await refused();
    await refused(MALFORMED);

    expect(reports).toEqual([MALFORMED_REPORT, MISSING_REPORT, counted(MALFORMED_REPORT, 1)]);
    expect(statusLine(missing)).toBe("HTTP/1.1 407 Proxy Authentication Required");
  });

  it("a blind tunnel whose re-check fails on its revoked token, inside the minute a revoked token spent, adds to no count: the revoked token after the minute reports no field, its answer the first's byte for byte", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy({
      passConnect: [{ agent: "agent-a", entries: [{ host: PUBLIC, port: 443 }] }],
    });
    const blind = await connectBlind(`${PUBLIC}:443`);
    expect(blind.head).toBe(ESTABLISHED);
    const answers = [await refused(`Bearer ${TOKENS.revoked}`)];
    revokeEveryToken();

    vi.advanceTimersByTime(PROXY_PASS_TUNNEL_RECHECK_MS + 1_000);
    blind.socket.write("after-the-re-check");
    await blind.closed;
    expect(reports).toEqual([REVOKED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - PROXY_PASS_TUNNEL_RECHECK_MS - 1_000);
    answers.push(await refused(`Bearer ${TOKENS.revoked}`));

    expect(double.verifyToken).toHaveBeenCalledTimes(4);
    expect(reports).toEqual([REVOKED_REPORT, REVOKED_REPORT]);
    expect(undated(answers[1] as string)).toBe(undated(answers[0] as string));
  });

  it.each(["a request", "a CONNECT", "a tunnel"])(
    "a malformed header on a request and on a CONNECT on the TCP listener and a token refused INVALID_TOKEN inside a tunnel, in one minute, are one count: the next after the minute, on %s, reports unreported: 2, its answer its venue's first byte for byte",
    async (next) => {
      vi.useFakeTimers({ toFake: ["performance"] });
      await startProxy();
      const tunnels = [await interceptedTunnel(), await interceptedTunnel()];
      clients.push(...tunnels);
      forgeEveryToken();

      const [first, again] = await acrossTheMinute(
        {
          "a request": { refuse: () => refused(MALFORMED), compared: undated },
          "a CONNECT": { refuse: () => refusedConnect(MALFORMED), compared: whole },
          "a tunnel": inTunnel(tunnels),
        },
        next,
      );

      expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 2)]);
      expect(again).toBe(first);
    },
  );

  // A proxy.sock exists on POSIX only: proxy.listen.test.ts holds its refusal on Windows.
  describe.skipIf(process.platform === "win32")("on a consumer's socket (POSIX)", () => {
    it.each(["the TCP listener", "a consumer's socket", "a tunnel"])(
      "a malformed header on the TCP listener and on a consumer's socket and a token refused INVALID_TOKEN inside a tunnel, in one minute, are one count: the next after the minute, on %s, reports unreported: 2, its answer its venue's first byte for byte",
      async (next) => {
        const dir = mkdtempSync(join(tmpdir(), "harpoc-count-sock-"));
        try {
          vi.useFakeTimers({ toFake: ["performance"] });
          await startProxy();
          const path = join(dir, "proxy.sock");
          await proxy.listenSocket(path);
          const tunnels = [await interceptedTunnel(), await interceptedTunnel()];
          clients.push(...tunnels);
          forgeEveryToken();

          const [first, again] = await acrossTheMinute(
            {
              "the TCP listener": { refuse: () => refused(MALFORMED), compared: undated },
              "a consumer's socket": { refuse: () => refused(MALFORMED, path), compared: undated },
              "a tunnel": inTunnel(tunnels),
            },
            next,
          );

          expect(reports).toEqual([MALFORMED_REPORT, counted(MALFORMED_REPORT, 2)]);
          expect(again).toBe(first);
        } finally {
          await proxy.close();
          rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        }
      },
    );
  });
});

describe("a token the engine refuses behind its admission: reported as the door's refusals of its code are, in their minute and their count, with what its request gave", () => {
  const ORIGIN = "https://127.0.0.1:9";
  const GIVEN: ProxyReported = {
    operation: `GET ${ORIGIN}`,
    principal: "agent-a",
    tokenless: false,
    handle: "secret://gh-pat",
  };
  const PLACEHOLDER = "Authorization: Bearer harpoc:gh-pat";

  /** A request admitted with `TOKENS.use`, `line` its request line and `extra` its field beside the token. */
  const admitted = (line: string, extra = "x-none: a"): Promise<string> =>
    rawProxyExchange(
      port,
      `${line} HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: Bearer ${TOKENS.use}\r\n${extra}\r\nConnection: close\r\n\r\n`,
    );
  const brokered = (): Promise<string> => admitted("GET /127.0.0.1:9/x", PLACEHOLDER);

  /** The engine refuses every call it judges from now on with `refusal`'s error. */
  function endEveryToken(refusal: () => VaultError): void {
    double.resolveForProxy.mockImplementation(() => Promise.reject(refusal()));
    double.checkForProxy.mockImplementation(() => Promise.reject(refusal()));
  }

  it.each([
    [ErrorCode.TOKEN_REVOKED, 401, () => VaultError.tokenRevoked()],
    [ErrorCode.TOKEN_EXPIRED, 407, () => VaultError.tokenExpired()],
  ] as const)(
    "a brokered request refused %s (%i) out of resolveForProxy at 0 ms and at 59 999 ms is reported once, a third at exactly PROXY_CREDENTIAL_REPORT_MS again with the count beside its fields, under a faked clock; each answer the first's byte for byte",
    async (code, status, refusal) => {
      vi.useFakeTimers({ toFake: ["performance"] });
      await startProxy();
      endEveryToken(refusal);

      const answers = [await brokered()];
      vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1);
      answers.push(await brokered());
      expect(reports).toEqual([[code, status, GIVEN]]);
      vi.advanceTimersByTime(1);
      answers.push(await brokered());

      expect(reports).toEqual([
        [code, status, GIVEN],
        [code, status, { ...GIVEN, unreported: 1 }],
      ]);
      expect(answers.map(undated)).toEqual(answers.map(() => undated(answers[0] as string)));
    },
  );

  it.each<[string, ProxyReported]>([
    ["the door", {}],
    ["a brokered request", GIVEN],
    ["a check", { operation: "proxy check", principal: "agent-a", tokenless: false }],
    ["a tunnel", GIVEN],
  ])(
    "a revoked token at the door and one the engine refuses in a brokered request, in a check and inside a tunnel, in one minute, are one count: the next after the minute, on %s, reports unreported: 3, its answer its venue's first byte for byte",
    async (next, given) => {
      vi.useFakeTimers({ toFake: ["performance"] });
      await startProxy();
      const tunnels: TLSSocket[] = [];
      for (let i = 0; i < 2; i++) {
        const opened = await openTunnel({
          port,
          authority: "127.0.0.1:9",
          fields: [`Proxy-Authorization: Bearer ${TOKENS.use}`],
          ca: CA.rootPem,
        });
        expect(opened.established).toBe(ESTABLISHED);
        tunnels.push(opened.socket as TLSSocket);
      }
      clients.push(...tunnels);
      endEveryToken(() => VaultError.tokenRevoked());
      const check = `GET /.harpoc/check?secret=${encodeURIComponent("secret://gh-pat")}&url=${encodeURIComponent(`${ORIGIN}/x`)}`;

      const [first, again] = await acrossTheMinute(
        {
          "the door": { refuse: () => refused(`Bearer ${TOKENS.revoked}`), compared: undated },
          "a brokered request": { refuse: brokered, compared: undated },
          "a check": { refuse: () => admitted(check), compared: undated },
          "a tunnel": {
            refuse: () =>
              exchangeInTunnel(
                tunnels.shift() as TLSSocket,
                `GET /x HTTP/1.1\r\nHost: 127.0.0.1:9\r\n${PLACEHOLDER}\r\n\r\n`,
              ),
            compared: undated,
          },
        },
        next,
      );

      expect(reports).toEqual([
        REVOKED_REPORT,
        [ErrorCode.TOKEN_REVOKED, 401, { ...given, unreported: 3 }],
      ]);
      expect(again).toBe(first);
    },
  );
});
