import { createConnection } from "node:net";
import type { Server, Socket, TcpNetConnectOpts } from "node:net";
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
import { PROXY_CLIENT_TIMEOUT_MS, rawProxyExchange } from "./__fixtures__/proxy-client.js";
import { exchangeInTunnel, openTunnel } from "./__fixtures__/tunnel-client.js";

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
const ESTABLISHED = "HTTP/1.1 200 Connection Established";
const MALFORMED = "Basic !!!!";
const FORGED_TOKEN = "tok-forged";

type Report = [ErrorCode, number, ProxyReported | undefined];
const MALFORMED_REPORT: Report = [ErrorCode.INVALID_TOKEN, 401, undefined];
const REVOKED_REPORT: Report = [ErrorCode.TOKEN_REVOKED, 401, undefined];
const EXPIRED_REPORT: Report = [ErrorCode.TOKEN_EXPIRED, 407, undefined];
const MISSING_REPORT: Report = [ErrorCode.INVALID_TOKEN, 407, undefined];
const SEALED_REPORT: Report = [ErrorCode.VAULT_LOCKED, 503, undefined];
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

/** A plain request the admission refuses, with `credential` as its `Proxy-Authorization` or without the header; resolves with the answer as its client reads it. */
function refused(credential?: string): Promise<string> {
  const header = credential === undefined ? "" : `Proxy-Authorization: ${credential}\r\n`;
  return rawProxyExchange(
    port,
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

/** A blind tunnel to `PUBLIC` opened with `TOKENS.use`: the answer's head and the client's socket, which stays open. */
function blindTunnel(): Promise<{ head: string; socket: Socket; closed: Promise<void> }> {
  return new Promise((resolve, reject) => {
    const socket = real.connect(port, "127.0.0.1");
    clients.push(socket);
    socket.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => socket.destroy());
    socket.on("error", () => undefined);
    const closed = new Promise<void>((done) => socket.once("close", () => done()));
    let buffered = "";
    let answered = false;
    socket.on("data", (chunk: Buffer) => {
      buffered += chunk.toString("latin1");
      const end = buffered.indexOf("\r\n\r\n");
      if (answered || end === -1) return;
      answered = true;
      resolve({ head: buffered.slice(0, end), socket, closed });
    });
    socket.once("close", () => {
      if (!answered) reject(new Error("the proxy closed before answering the CONNECT"));
    });
    socket.write(
      `CONNECT ${PUBLIC}:443 HTTP/1.1\r\nHost: ${PUBLIC}:443\r\nProxy-Authorization: Bearer ${TOKENS.use}\r\n\r\n`,
    );
  });
}

describe("a credential refused before its caller is admitted: reported at most once in PROXY_CREDENTIAL_REPORT_MS for its code, its answer unchanged (§ 5.5)", () => {
  it("a malformed Proxy-Authorization at 0 ms and at 59 999 ms is reported once, a third at exactly PROXY_CREDENTIAL_REPORT_MS again, under a faked clock; each answer the first's byte for byte (review focus 4)", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy();

    expect(performance.now()).toBe(0);
    const answers = [await refused(MALFORMED)];
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1);
    answers.push(await refused(MALFORMED));
    expect(reports).toEqual([MALFORMED_REPORT]);
    vi.advanceTimersByTime(1);
    answers.push(await refused(MALFORMED));

    expect(reports).toEqual([MALFORMED_REPORT, MALFORMED_REPORT]);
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

    expect(reports).toEqual([MALFORMED_REPORT, [ErrorCode.INVALID_TOKEN, 401, undefined]]);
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

    expect(reports).toEqual([MALFORMED_REPORT, MALFORMED_REPORT]);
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
    const silent = await exchangeInTunnel(silentTunnel, IN_TUNNEL);
    expect(reports).toEqual([REVOKED_REPORT]);
    vi.advanceTimersByTime(PROXY_CREDENTIAL_REPORT_MS - 1_000);
    const reported = await exchangeInTunnel(laterTunnel, IN_TUNNEL);

    expect(reports).toEqual([REVOKED_REPORT, REVOKED_REPORT]);
    expect(statusLine(silent)).toBe("HTTP/1.1 401 Unauthorized");
    expect(silent.split("\r\n")).toContain("Connection: close");
    expect(bodyOf(silent)).toEqual(REVOKED_BODY);
    expect(undated(silent)).toBe(undated(reported));
    expect(silentTunnel.destroyed).toBe(true);
  });

  it("a blind tunnel whose re-check fails on its revoked token reports nothing and leaves the minute unspent: a request with a revoked token right after it is reported", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    await startProxy({
      passConnect: [{ agent: "agent-a", entries: [{ host: PUBLIC, port: 443 }] }],
    });
    const blind = await blindTunnel();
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
