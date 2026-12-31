import { createServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { gzipSync } from "node:zlib";
import { ErrorCode, MAX_HTTP_RESPONSE_BYTES, readBodyCapped } from "@harpoc/shared";
import type { HttpResult } from "@harpoc/shared";
import { Response, fetch } from "undici";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { allZero, expectAbsent } from "@harpoc/test-utils";
import type { AuditLogger } from "../audit/audit-logger.js";
import { httpInjector } from "./__fixtures__/key-exchange.js";
import { watchReads } from "./__fixtures__/stream-reads.js";
import type { HttpInjectorRequest } from "./http-injector.js";

vi.mock("@harpoc/shared", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/shared")>();
  return { ...actual, readBodyCapped: vi.fn(actual.readBodyCapped) };
});

vi.mock("undici", async (importOriginal) => {
  const actual = await importOriginal<typeof import("undici")>();
  return { ...actual, fetch: vi.fn(actual.fetch) };
});

const MARKER = "partial-marker-5c1e9b";
const VALUE = "body-read-credential-3a7d";
const CODE_PIECE = "RESPONSE";
const SECRET_ID = "secret-body-read";
const DEADLINE_MS = 271_000;
const TEXT_HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n";
const SHORT_HEADERS = { "content-type": "text/plain", "content-length": "4096" };
const GZIP_BODY = corruptGzip();

const rows: unknown[] = [];
const logger = {
  log: (row: unknown) => {
    rows.push(row);
    return 1;
  },
} as unknown as AuditLogger;
const injector = httpInjector(logger);
const held = new Map<string, Socket>();
const sockets = new Set<Socket>();
let server: Server;
let base: string;

/** A gzip body of the marker and 256 KiB more whose checksum is wrong: the inflater hands out its first chunks before it fails. */
function corruptGzip(): Buffer {
  const body = gzipSync(Buffer.concat([Buffer.from(MARKER), Buffer.alloc(256 * 1024, 0x61)]));
  body[body.length - 8] = (body[body.length - 8] as number) ^ 0xff;
  return body;
}

function answer(socket: Socket, path: string, authorization: string): void {
  const short = `${TEXT_HEAD}Content-Length: 4096\r\n\r\n${MARKER}`;
  switch (path) {
    case "/stall":
    case "/reset":
      socket.write(short);
      held.set(path, socket);
      return;
    case "/short":
      socket.end(short);
      return;
    case "/short-echo":
      socket.end(`${TEXT_HEAD}Content-Length: 4096\r\nX-Echo: ${authorization}\r\n\r\n${MARKER}`);
      return;
    case "/gzip":
      socket.write(
        `${TEXT_HEAD}Content-Encoding: gzip\r\nContent-Length: ${String(GZIP_BODY.length)}\r\n\r\n`,
      );
      socket.end(GZIP_BODY);
      return;
    case "/framing":
      socket.write(
        `${TEXT_HEAD}Transfer-Encoding: chunked\r\n\r\n${MARKER.length.toString(16)}\r\n${MARKER}\r\nzz\r\n`,
      );
      return;
    case "/declared":
      socket.write(
        `${TEXT_HEAD}Content-Length: ${String(MAX_HTTP_RESPONSE_BYTES + 1)}\r\n\r\n${MARKER}`,
      );
      return;
    case "/streamed": {
      const size = MAX_HTTP_RESPONSE_BYTES + 1;
      socket.write(`${TEXT_HEAD}Transfer-Encoding: chunked\r\n\r\n${size.toString(16)}\r\n`);
      socket.write(MARKER);
      socket.end(
        Buffer.concat([Buffer.alloc(size - MARKER.length, 0x61), Buffer.from("\r\n0\r\n\r\n")]),
      );
      return;
    }
    case "/hop":
      socket.end(`HTTP/1.1 302 Found\r\nLocation: /whole\r\nContent-Length: 4096\r\n\r\n${MARKER}`);
      return;
    case "/whole":
      socket.end(`${TEXT_HEAD}Content-Length: 5\r\nConnection: close\r\n\r\nwhole`);
      return;
    default:
      socket.end("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
  }
}

beforeAll(async () => {
  server = createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    socket.on("close", () => sockets.delete(socket));
    let head = "";
    const onData = (chunk: Buffer): void => {
      head += chunk.toString("latin1");
      const end = head.indexOf("\r\n\r\n");
      if (end === -1) return;
      socket.off("data", onData);
      const [requestLine = "", ...fields] = head.slice(0, end).split("\r\n");
      const authorization =
        fields
          .find((field) => field.toLowerCase().startsWith("authorization:"))
          ?.slice(14)
          .trim() ?? "";
      answer(socket, requestLine.split(" ")[1] ?? "/", authorization);
    };
    socket.on("data", onData);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
});

afterAll(async () => {
  for (const socket of sockets) socket.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  rows.length = 0;
  vi.mocked(readBodyCapped).mockClear();
});

afterEach(() => {
  for (const socket of held.values()) socket.destroy();
  held.clear();
});

function use(
  path: string,
  overrides: Partial<HttpInjectorRequest> = {},
  value = VALUE,
): Promise<HttpResult> {
  return injector.executeWithSecret(
    {
      method: "GET",
      url: `${base}${path}`,
      timeoutMs: DEADLINE_MS,
      urlAllowlist: [`${base}/*`],
      ...overrides,
    },
    new TextEncoder().encode(value),
    { type: "bearer" },
    "same-origin",
    SECRET_ID,
  );
}

/** The one failed `secret.use` row of a use of `path` whose body was not read whole. */
function failedRow(path: string, status: number, error: string, extra: object = {}): unknown {
  return {
    eventType: "secret.use",
    secretId: SECRET_ID,
    detail: {
      context: "http",
      method: "GET",
      url: `${base}${path}`,
      status,
      error,
      injection_type: "bearer",
      response_mode: "filtered",
      ...extra,
    },
    success: false,
  };
}

/** A body that hands out `chunk` and then fails as undici's fetch fails a body: `terminated`, the cause beside. */
function brokenBody(chunk: Uint8Array, cause: Error): ReadableStream<Uint8Array> {
  let handed = false;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (!handed) {
        handed = true;
        controller.enqueue(chunk);
        return;
      }
      controller.error(new TypeError("terminated", { cause }));
    },
  });
}

describe("an answer whose body is not read whole", () => {
  it("the deadline after the head answers TIMEOUT beside the status and headers, no body, one failed row with the status, and the chunk read before it zero", async () => {
    const timers = vi.spyOn(globalThis, "setTimeout");
    const reads = watchReads();
    try {
      const pending = use("/stall");
      await reads.firstChunk;
      const deadline = timers.mock.calls.find(([, ms]) => ms === DEADLINE_MS)?.[0] as () => void;
      deadline();
      const result = await pending;

      expect(result).toStrictEqual({
        type: "http",
        status: 200,
        headers: SHORT_HEADERS,
        error: ErrorCode.TIMEOUT,
      });
      expect(rows).toStrictEqual([failedRow("/stall", 200, ErrorCode.TIMEOUT)]);
      const chunks = await reads.chunks();
      expect(chunks.map((chunk) => chunk.byteLength)).toEqual([MARKER.length]);
      expect(chunks.every(allZero)).toBe(true);
    } finally {
      timers.mockRestore();
      reads.restore();
    }
  });

  it("a reset after the head answers RESPONSE_INCOMPLETE beside the status and headers, no body, one failed row with the status, and the chunk read before it zero", async () => {
    const reads = watchReads();
    try {
      const pending = use("/reset");
      await reads.firstChunk;
      held.get("/reset")?.resetAndDestroy();
      const result = await pending;

      expect(result).toStrictEqual({
        type: "http",
        status: 200,
        headers: SHORT_HEADERS,
        error: ErrorCode.RESPONSE_INCOMPLETE,
      });
      expect(rows).toStrictEqual([failedRow("/reset", 200, ErrorCode.RESPONSE_INCOMPLETE)]);
      const chunks = await reads.chunks();
      expect(chunks.map((chunk) => chunk.byteLength)).toEqual([MARKER.length]);
      expect(chunks.every(allZero)).toBe(true);
    } finally {
      reads.restore();
    }
  });

  it.each([
    ["a body short of its length", "/short", SHORT_HEADERS],
    [
      "a gzip body whose check fails",
      "/gzip",
      {
        "content-type": "text/plain",
        "content-encoding": "gzip",
        "content-length": String(GZIP_BODY.length),
      },
    ],
    [
      "a chunked body whose framing breaks",
      "/framing",
      { "content-type": "text/plain", "transfer-encoding": "chunked" },
    ],
  ])(
    "%s answers RESPONSE_INCOMPLETE beside the status and headers, no body, and one failed row with the status",
    async (_title, path, headers) => {
      const result = await use(path);

      expect(result).toStrictEqual({
        type: "http",
        status: 200,
        headers,
        error: ErrorCode.RESPONSE_INCOMPLETE,
      });
      expect(rows).toStrictEqual([failedRow(path, 200, ErrorCode.RESPONSE_INCOMPLETE)]);
    },
  );

  it.each([
    [
      "a refused connect",
      "RESPONSE_INCOMPLETE",
      "Error",
      "ECONNREFUSED",
      "connect ECONNREFUSED 127.0.0.1:1",
    ],
    [
      "a failed lookup",
      "RESPONSE_INCOMPLETE",
      "Error",
      "ENOTFOUND",
      "getaddrinfo ENOTFOUND api.example.test",
    ],
    [
      "a connection its peer aborted",
      "RESPONSE_INCOMPLETE",
      "Error",
      "ECONNABORTED",
      "read ECONNABORTED",
    ],
    [
      "undici's body timeout",
      "TIMEOUT",
      "BodyTimeoutError",
      "UND_ERR_BODY_TIMEOUT",
      "Body Timeout Error",
    ],
    [
      "a TLS failure",
      "TLS_ERROR",
      "Error",
      "ERR_SSL_DECRYPTION_FAILED_OR_BAD_RECORD_MAC",
      "error:0A000119:SSL routines:tls_get_more_records:decryption failed or bad record mac",
    ],
  ] as const)(
    "a body error whose cause reads as %s answers %s beside the status, one failed row, the chunk read before it zero",
    async (_title, expected, name, code, words) => {
      const chunk = new TextEncoder().encode(MARKER);
      vi.mocked(fetch).mockResolvedValueOnce(
        new Response(brokenBody(chunk, Object.assign(new Error(words), { name, code })), {
          status: 200,
          headers: { "content-type": "text/plain" },
        }),
      );

      const result = await use("/synthetic");

      expect(result).toStrictEqual({
        type: "http",
        status: 200,
        headers: { "content-type": "text/plain" },
        error: expected,
      });
      expect(rows).toStrictEqual([failedRow("/synthetic", 200, expected)]);
      expect(allZero(chunk)).toBe(true);
    },
  );

  it("a declared length past the cap answers RESPONSE_TOO_LARGE beside the status and headers, the body never read, and one failed row with the status", async () => {
    const result = await use("/declared");

    expect(result).toStrictEqual({
      type: "http",
      status: 200,
      headers: {
        "content-type": "text/plain",
        "content-length": String(MAX_HTTP_RESPONSE_BYTES + 1),
      },
      error: ErrorCode.RESPONSE_TOO_LARGE,
    });
    expect(rows).toStrictEqual([failedRow("/declared", 200, ErrorCode.RESPONSE_TOO_LARGE)]);
    expect(readBodyCapped).toHaveBeenCalledTimes(0);
  });

  it("a streamed body past the cap answers RESPONSE_TOO_LARGE beside the status and headers, no body, and one failed row with the status", async () => {
    const result = await use("/streamed");

    expect(result).toStrictEqual({
      type: "http",
      status: 200,
      headers: { "content-type": "text/plain", "transfer-encoding": "chunked" },
      error: ErrorCode.RESPONSE_TOO_LARGE,
    });
    expect(rows).toStrictEqual([failedRow("/streamed", 200, ErrorCode.RESPONSE_TOO_LARGE)]);
  });

  it("a header that echoes the credential over a body short of its length is redacted, and the failed row carries sanitized", async () => {
    const result = await use("/short-echo");

    expectAbsent(result.headers?.["x-echo"], VALUE);
    expect(result.headers?.["x-echo"]).toBe("Bearer [REDACTED]");
    expect(result.error).toBe(ErrorCode.RESPONSE_INCOMPLETE);
    expect(rows).toStrictEqual([
      failedRow("/short-echo", 200, ErrorCode.RESPONSE_INCOMPLETE, { sanitized: true }),
    ]);
  });

  it("the code is the vault's own word, never scanned: a value that is a piece of it leaves it whole and sets no sanitized", async () => {
    const result = await use("/short", {}, CODE_PIECE);

    expect(result.error).toBe(ErrorCode.RESPONSE_INCOMPLETE);
    expect(rows).toStrictEqual([failedRow("/short", 200, ErrorCode.RESPONSE_INCOMPLETE)]);
  });

  it("status_only reads no body: a body short of its length answers the status alone and a success row", async () => {
    const result = await use("/short", { responseMode: "status_only" });

    expect(result).toStrictEqual({ type: "http", status: 200 });
    expect(rows).toHaveLength(1);
    expect((rows[0] as { success?: boolean }).success).toBeUndefined();
  });

  it("a followed hop's body is cancelled unread: a hop short of its length leaves the final answer whole and a success row", async () => {
    const result = await use("/hop");

    expect(result.status).toBe(200);
    expect(result.body).toBe("whole");
    expect("error" in result).toBe(false);
    expect(rows).toHaveLength(1);
    expect((rows[0] as { success?: boolean }).success).toBeUndefined();
  });
});
