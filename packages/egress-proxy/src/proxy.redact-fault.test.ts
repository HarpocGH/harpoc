import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import type { EgressProxy, EgressProxyOptions } from "./proxy.js";
import { createEgressProxy } from "./proxy.js";
import { createRedactingTransform } from "./redact.js";
import { SECRET_VALUE, TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { proxyStream } from "./__fixtures__/proxy-client.js";
import type { ProxyStreamReply } from "./__fixtures__/proxy-client.js";
import { holdResponse, startUpstream } from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";

/** The proxy's redactor: the real one unless a row hands its own for one request. */
vi.mock("./redact.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./redact.js")>();
  return { ...actual, createRedactingTransform: vi.fn(actual.createRedactingTransform) };
});

const realRedact = await vi.importActual<typeof import("./redact.js")>("./redact.js");

const FIRST_CHUNK = "data: one\n\n";
const SECOND_CHUNK = "data: two\n\n";
/** Bytes after the last line feed: the redactor holds them until its flush. */
const HELD_TAIL = "data: tail";
const TEXT_PLAIN = { "content-type": "text/plain" };
const MARKER = "[REDACTED]";
const FAULT_WORDS = "planted redactor fault";
const FAULT_MESSAGE = `${FAULT_WORDS} over ${SECRET_VALUE}`;
const REDACTION_FAILED = "the response's redaction failed unexpectedly";

const BROKERED = {
  "proxy-authorization": `Bearer ${TOKENS.use}`,
  authorization: "Bearer harpoc:gh-pat",
};

type OnError = NonNullable<EgressProxyOptions["onError"]>;
type OnServed = NonNullable<EgressProxyOptions["onServed"]>;

let upstream: UpstreamFixture;
let double: EngineDouble;
let proxy: EgressProxy;
let port: number;
let onError: Mock<OnError>;
let onServed: Mock<OnServed>;
let scanSeam: MockInstance | undefined;

beforeAll(async () => {
  upstream = await startUpstream();
});

afterAll(async () => {
  await upstream.close();
});

beforeEach(async () => {
  upstream.seen.length = 0;
  double = engineDouble();
  onError = vi.fn<OnError>();
  onServed = vi.fn<OnServed>();
  proxy = createEgressProxy({ engine: double.engine, onError, onServed });
  port = (await proxy.listenTcp(0, "127.0.0.1")).port;
});

afterEach(async () => {
  await proxy.close();
  scanSeam?.mockRestore();
  scanSeam = undefined;
  vi.mocked(createRedactingTransform).mockReset();
});

type Fault = "callback" | "throw" | "flush" | "flush-throw";

/**
 * A throw inside the real redactor's own scan: `Buffer.prototype.indexOf`
 * throws `error` where it is asked for the value in exactly `target`'s bytes
 * and answers every other call as node does.
 */
function scanThrowsIn(target: string, error: Error): void {
  const indexOf = Buffer.prototype.indexOf;
  const value = Buffer.from(SECRET_VALUE);
  const bytes = Buffer.from(target);
  scanSeam = vi.spyOn(Buffer.prototype, "indexOf").mockImplementation(function (
    this: Buffer,
    ...args: unknown[]
  ): number {
    const [sought] = args;
    if (Buffer.isBuffer(sought) && sought.equals(value) && this.equals(bytes)) throw error;
    return Reflect.apply(indexOf, this, args) as number;
  });
}

/**
 * The next request's redactor fails on `error`. By its callback: the real one
 * with its second chunk's `_transform` or its `_flush`, which runs once the
 * upstream has ended, replaced. By a throw: the real one unchanged, its own
 * scan throwing over the second chunk or over the held tail its flush releases.
 */
function redactorFailing(fault: Fault, error: Error): void {
  if (fault === "throw" || fault === "flush-throw") {
    scanThrowsIn(fault === "throw" ? SECOND_CHUNK : HELD_TAIL, error);
    return;
  }
  vi.mocked(createRedactingTransform).mockImplementationOnce((values) => {
    const transform = realRedact.createRedactingTransform(values);
    if (fault === "flush") {
      transform._flush = (callback) => callback(error);
      return transform;
    }
    const real = transform._transform.bind(transform);
    let chunks = 0;
    transform._transform = (chunk, encoding, callback) => {
      chunks += 1;
      if (chunks < 2) return real(chunk, encoding, callback);
      callback(error);
    };
    return transform;
  });
}

/** A brokered GET of the upstream's held response; `onFirstChunk` runs once, when the client holds the first body bytes. */
function streamThroughProxy(onFirstChunk: () => void): Promise<ProxyStreamReply> {
  let first = true;
  return proxyStream(
    { port, path: `/127.0.0.1:${upstream.port}/stream`, headers: BROKERED },
    () => {
      if (!first) return;
      first = false;
      onFirstChunk();
    },
  );
}

/** The text fields of an object the proxy handed a hook. */
function textsOf(object: object | undefined): string[] {
  return Object.values(object ?? {}).filter((field): field is string => typeof field === "string");
}

describe("a brokered response whose redactor fails after its head", () => {
  it.each([
    ["its second chunk, by its callback", "callback", FIRST_CHUNK],
    ["its second chunk's own scan, by a throw", "throw", FIRST_CHUNK],
    ["its flush once the upstream ended, by its callback", "flush", `${FIRST_CHUNK}${HELD_TAIL}`],
    [
      "its flush's own scan of the held tail once the upstream ended, by a throw",
      "flush-throw",
      `${FIRST_CHUNK}${HELD_TAIL}`,
    ],
  ] as const)(
    "a fault in %s: the client holds the first chunk and the response ends unfinished as at a cut, the lease completes failed INTERNAL_ERROR with the status it began with, onError hears of it once, INTERNAL_ERROR with 500, naming the request and its handle",
    async (_where, fault, first) => {
      redactorFailing(fault, new Error(FAULT_WORDS));
      const upstreamSide = holdResponse(upstream, TEXT_PLAIN, () => first);

      const reply = await streamThroughProxy(() => {
        if (fault === "flush" || fault === "flush-throw") upstreamSide.end();
        else upstreamSide.write(SECOND_CHUNK);
      });
      await proxy.close();

      expect(reply.status).toBe(200);
      expect(reply.body).toBe(FIRST_CHUNK);
      expect(reply.complete).toBe(false);
      expect(double.leases[0]?.complete.mock.calls).toEqual([
        [{ status: 200, error: ErrorCode.INTERNAL_ERROR, sanitized: false }],
      ]);
      expect(onError).toHaveBeenCalledTimes(1);
      expect(
        onError.mock.calls.map(([err, status, reported]) => [
          err.code,
          err.message,
          status,
          reported,
        ]),
      ).toEqual([
        [
          ErrorCode.INTERNAL_ERROR,
          REDACTION_FAILED,
          500,
          {
            operation: `GET ${upstream.origin}`,
            principal: "agent-a",
            tokenless: false,
            handle: "secret://gh-pat",
          },
        ],
      ]);
    },
  );

  it("the value in the first chunk, a fault in the second: the client holds that chunk redacted and no byte after the fault, and the lease's failed outcome is sanitized", async () => {
    redactorFailing("callback", new Error(FAULT_WORDS));
    const upstreamSide = holdResponse(
      upstream,
      TEXT_PLAIN,
      (req) => `${req.headers.authorization ?? ""}\n`,
    );

    const reply = await streamThroughProxy(() => upstreamSide.write(SECOND_CHUNK));
    await proxy.close();

    expectAbsent(reply.body, SECRET_VALUE, "the client's bytes");
    expect(upstream.seen[0]?.headers.authorization).toBe(`Bearer ${SECRET_VALUE}`);
    expect(reply.body).toBe(`Bearer ${MARKER}\n`);
    expect(reply.complete).toBe(false);
    expect(double.leases[0]?.complete.mock.calls).toEqual([
      [{ status: 200, error: ErrorCode.INTERNAL_ERROR, sanitized: true }],
    ]);
    expect(onError.mock.calls.map(([err, status]) => [err.code, status])).toEqual([
      [ErrorCode.INTERNAL_ERROR, 500],
    ]);
  });

  it("a fault whose message holds the value, in the chunk that holds it: neither the value nor the fault's words reach the client's bytes, onError's message, details or fields, the lease's completion (its secret.use row's outcome), onServed, or a console or stdio line; no other audit member is called", async () => {
    redactorFailing("callback", new Error(FAULT_MESSAGE));
    const upstreamSide = holdResponse(upstream, TEXT_PLAIN, () => FIRST_CHUNK);
    const lines: string[] = [];
    const record = (...args: unknown[]): void => {
      for (const arg of args) {
        if (typeof arg === "string") lines.push(arg);
        else if (arg instanceof Error) lines.push(arg.message);
        else if (arg instanceof Uint8Array) lines.push(Buffer.from(arg).toString("utf8"));
      }
    };
    const logs: MockInstance[] = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((method) =>
        vi.spyOn(console, method).mockImplementation(record),
      ),
      ...[process.stdout, process.stderr].map((stream) =>
        vi.spyOn(stream, "write").mockImplementation((chunk: unknown) => {
          record(chunk);
          return true;
        }),
      ),
    ];

    let reply: ProxyStreamReply;
    try {
      reply = await streamThroughProxy(() => upstreamSide.write(`${SECRET_VALUE}\n`));
      await proxy.close();
    } finally {
      for (const log of logs) log.mockRestore();
    }

    for (const needle of [SECRET_VALUE, FAULT_WORDS]) {
      expectAbsent(reply.body, needle, "the client's bytes");
      for (const [err, , reported] of onError.mock.calls) {
        expectAbsent(err.message, needle, "an onError message");
        for (const text of textsOf(err.details)) expectAbsent(text, needle, "onError's details");
        for (const text of textsOf(reported)) expectAbsent(text, needle, "an onError field");
      }
      for (const [outcome] of double.leases[0]?.complete.mock.calls ?? []) {
        if ("error" in outcome) expectAbsent(outcome.error, needle, "the lease's completion");
      }
      for (const [served] of onServed.mock.calls) {
        for (const text of textsOf(served)) expectAbsent(text, needle, "an onServed field");
      }
      for (const line of lines) expectAbsent(line, needle, "a console or stdio line");
    }
    expect(onError).toHaveBeenCalledTimes(1);
    expect(double.leases[0]?.complete).toHaveBeenCalledTimes(1);
    expect(double.auditProxyRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditScopeRefusal).toHaveBeenCalledTimes(0);
    expect(double.auditProxyPass).toHaveBeenCalledTimes(0);
    expect(reply.body).toBe(FIRST_CHUNK);
  });
});
