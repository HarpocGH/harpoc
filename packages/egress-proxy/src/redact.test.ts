import { once } from "node:events";
import { Readable, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setImmediate } from "node:timers/promises";
import { describe, expect, it } from "vitest";
import { redactSecretEncodings } from "@harpoc/core";
import { REDACTION_MARKER, createRedactingTransform, redactBytes } from "./redact.js";
import type { RedactingTransform } from "./redact.js";
import { expectAbsent, unhandledDuring } from "@harpoc/test-utils";
import { inTime } from "./__fixtures__/proxy-client.js";
import { scanThrowsIn } from "./__fixtures__/scan-fault.js";

const NEEDLE = "ghp_S3cr3tValue-xyz";
const MARK = REDACTION_MARKER;
const SECRET_TOKEN = "s3cr3t-token";
const MULTIBYTE_NEEDLE = "pässwörd-🔑";
const SSE_NEEDLE = "SECRET";
const FAULTY = "data: faulty\n";
const END = Symbol("end");

async function redact(
  chunks: readonly (Buffer | string)[],
  needles: readonly (Uint8Array | string)[],
): Promise<{ output: Buffer; changed: boolean }> {
  const transform = createRedactingTransform(
    needles.map((needle) => (typeof needle === "string" ? Buffer.from(needle) : needle)),
  );
  const pieces: Buffer[] = [];
  transform.on("data", (piece: Buffer) => pieces.push(piece));
  const ended = once(transform, "end");
  for (const chunk of chunks) {
    transform.write(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  transform.end();
  await ended;
  return { output: Buffer.concat(pieces), changed: transform.changed };
}

/** Writes each step, or ends the stream at `END`, and records the piece each step emits (`null`: none) and the whole output as text. */
async function stepwise(
  needles: readonly string[],
  steps: readonly (string | typeof END)[],
): Promise<{ pieces: (string | null)[]; text: string; changed: boolean }> {
  const transform = createRedactingTransform(needles.map((needle) => Buffer.from(needle)));
  const emitted: Buffer[] = [];
  const output: Buffer[] = [];
  transform.on("data", (piece: Buffer) => {
    emitted.push(piece);
    output.push(piece);
  });
  const pieces: (string | null)[] = [];
  for (const step of steps) {
    if (step === END) {
      const ended = once(transform, "end");
      transform.end();
      await ended;
    } else {
      await new Promise<void>((resolve, reject) => {
        transform.write(Buffer.from(step), (err) => (err ? reject(err) : resolve()));
      });
      await setImmediate();
    }
    expect(emitted.length).toBeLessThanOrEqual(1);
    pieces.push(emitted.length === 0 ? null : (emitted.shift() as Buffer).toString());
  }
  transform.destroy();
  return { pieces, text: Buffer.concat(output).toString(), changed: transform.changed };
}

/**
 * The whole-body reference, on the bytes: every occurrence of every needle is a
 * span, overlapping ones included; spans that overlap merge into one marker,
 * spans that only touch stay two (core's `mergeSpans` rule).
 */
function reference(body: Buffer, needles: readonly Buffer[]): Buffer {
  const spans: [number, number][] = [];
  for (const needle of needles) {
    if (needle.length === 0) continue;
    for (let at = body.indexOf(needle); at !== -1; at = body.indexOf(needle, at + 1)) {
      spans.push([at, at + needle.length]);
    }
  }
  spans.sort((x, y) => x[0] - y[0]);
  const merged: [number, number][] = [];
  for (const [start, stop] of spans) {
    const last = merged.at(-1);
    if (last !== undefined && start < last[1]) last[1] = Math.max(last[1], stop);
    else merged.push([start, stop]);
  }
  const pieces: Buffer[] = [];
  let from = 0;
  for (const [start, stop] of merged) {
    pieces.push(body.subarray(from, start), Buffer.from(MARK));
    from = stop;
  }
  pieces.push(body.subarray(from));
  return Buffer.concat(pieces);
}

/** The body in two chunks at every position, and in one-byte chunks. */
function cutsOf(body: Buffer): Buffer[][] {
  const cuts: Buffer[][] = [];
  for (let at = 0; at <= body.length; at++) cuts.push([body.subarray(0, at), body.subarray(at)]);
  cuts.push(Array.from({ length: body.length }, (_, i) => body.subarray(i, i + 1)));
  return cuts;
}

function xorshift(seed: number): () => number {
  let x = seed;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return x >>> 0;
  };
}

describe("createRedactingTransform — exact-value redaction of a response stream", () => {
  it("replaces with the project's marker, the string core's redactSecretEncodings writes", () => {
    const redacted = redactSecretEncodings(SECRET_TOKEN, SECRET_TOKEN);
    expectAbsent(redacted, SECRET_TOKEN);
    expect(redacted).toBe(MARK);
  });

  it("a needle wholly inside one chunk", async () => {
    const result = await redact([`{"token":"${NEEDLE}"}`], [NEEDLE]);
    const redacted = result.output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(`{"token":"${MARK}"}`);
    expect(result.changed).toBe(true);
  });

  it.each(Array.from({ length: NEEDLE.length - 1 }, (_, i) => i + 1))(
    "a needle split across two chunks after byte %i",
    async (offset) => {
      const result = await redact(
        [`before ${NEEDLE.slice(0, offset)}`, `${NEEDLE.slice(offset)} after`],
        [NEEDLE],
      );
      const redacted = result.output.toString();
      expectAbsent(redacted, NEEDLE);
      expect(redacted).toBe(`before ${MARK} after`);
      expect(result.changed).toBe(true);
    },
  );

  it("a needle split across three chunks, each shorter than the needle", async () => {
    const body = `<${NEEDLE}>`;
    const chunks = [body.slice(0, 7), body.slice(7, 14), body.slice(14)];
    const redacted = (await redact(chunks, [NEEDLE])).output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(`<${MARK}>`);
  });

  it("a needle written one byte at a time", async () => {
    const body = `x${NEEDLE}y${NEEDLE}`;
    const redacted = (await redact([...body], [NEEDLE])).output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(`x${MARK}y${MARK}`);
  });

  it("two occurrences in one chunk", async () => {
    const redacted = (await redact([`a ${NEEDLE} b ${NEEDLE} c`], [NEEDLE])).output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(`a ${MARK} b ${MARK} c`);
  });

  it("back-to-back occurrences are two markers", async () => {
    const redacted = (await redact([`${NEEDLE}${NEEDLE}`], [NEEDLE])).output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(`${MARK}${MARK}`);
  });

  it("a needle at the very end is redacted by the flush", async () => {
    const redacted = (await redact(["0123456789", `ok ${NEEDLE}`], [NEEDLE])).output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(`0123456789ok ${MARK}`);
  });

  it("a needle that is the whole body", async () => {
    const redacted = (await redact([NEEDLE], [NEEDLE])).output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(MARK);
  });

  it("a needle's prefix at the end of the body is flushed as sent", async () => {
    const body = `tail ${NEEDLE.slice(0, 12)}`;
    const result = await redact([body.slice(0, 8), body.slice(8)], [NEEDLE]);
    expect(result.output.toString()).toBe(body);
    expect(result.changed).toBe(false);
  });

  it("the basic-auth base64 needle beside the raw value in one body", async () => {
    const encoded = Buffer.from(`x-access-token:${NEEDLE}`).toString("base64");
    const redacted = (
      await redact([`{"echo":"Basic ${encoded}","raw":"`, `${NEEDLE}"}`], [NEEDLE, encoded])
    ).output.toString();
    expectAbsent(redacted, NEEDLE);
    expectAbsent(redacted, encoded);
    expect(redacted).toBe(`{"echo":"Basic ${MARK}","raw":"${MARK}"}`);
  });

  it("no occurrence: the bytes pass unchanged and changed stays false", async () => {
    const body = Buffer.from(`{"login":"octocat","id":1}`);
    const result = await redact([body.subarray(0, 5), body.subarray(5)], [NEEDLE]);
    expect(result.output.equals(body)).toBe(true);
    expect(result.changed).toBe(false);
  });

  it("an empty body", async () => {
    const result = await redact([], [NEEDLE]);
    expect(result.output.length).toBe(0);
    expect(result.changed).toBe(false);
  });

  it("no needles: an identity pass-through", async () => {
    const result = await redact(["abc", NEEDLE], []);
    expect(result.output.toString()).toBe(`abc${NEEDLE}`);
    expect(result.changed).toBe(false);
  });

  it("an empty needle is dropped: a zero-length value redacts nothing", async () => {
    const result = await redact(["abc"], [new Uint8Array(0)]);
    expect(result.output.toString()).toBe("abc");
    expect(result.changed).toBe(false);
  });

  it("the marker itself in the body is left as sent", async () => {
    const result = await redact([`already ${MARK} here`], [NEEDLE]);
    expect(result.output.toString()).toBe(`already ${MARK} here`);
    expect(result.changed).toBe(false);
  });

  it.each([
    ["the longest needle at one position", ["ab", "abc"], "xabcx", `x${MARK}x`],
    ["two needles that overlap are one marker", ["abc", "cde"], "abcde", MARK],
    ["a longer needle that starts earlier", ["bcd", "abcde"], "abcdef", `${MARK}f`],
    ["one needle overlapping itself is one marker", ["aa"], "aaaaa", MARK],
    ["touching spans stay two markers", ["ab"], "abab", `${MARK}${MARK}`],
  ])("overlapping needles: %s", async (_label, needles, body, expected) => {
    const result = await redact([body.slice(0, 2), body.slice(2)], needles);
    expect(result.output.toString()).toBe(expected);
    expect(
      result.output.equals(
        reference(
          Buffer.from(body),
          needles.map((n) => Buffer.from(n)),
        ),
      ),
    ).toBe(true);
  });

  it.each<[string, number, readonly string[]]>([
    [
      "2 000 seeded bodies over two symbols and the line feed, each case's needles holding a prefix pair and a quarter of them a line feed, cut at every position and at one byte, equal the whole-body reference",
      0xab_5eed,
      ["\n"],
    ],
    [
      "2 000 seeded bodies over two symbols, the carriage return and the line feed, each case's needles holding a prefix pair and a quarter of them one of the two, cut at every position and at one byte, equal the whole-body reference",
      0x0d_5eed,
      ["\r", "\n"],
    ],
  ])("differential: %s", async (_label, seed, ends) => {
    const next = xorshift(seed);
    // No draw for a single line end: the first row's cases stay those its seed gives without that draw.
    const lineEnd = (): string => ends[ends.length === 1 ? 0 : next() % ends.length] as string;
    const word = (length: number): string =>
      Array.from({ length }, () => (next() % 2 === 0 ? "a" : "b")).join("");
    const mismatches: string[] = [];
    for (let n = 0; n < 2000; n++) {
      const needles = [word(1 + (next() % 5))];
      for (let k = next() % 3; k > 0; k--) {
        const base = needles[next() % needles.length] as string;
        if (next() % 2 === 0) {
          const from = next() % base.length;
          needles.push(base.slice(from, from + 1 + (next() % (base.length - from))));
        } else {
          const before = next() % (6 - base.length);
          needles.push(word(before) + base + word(next() % (6 - base.length - before)));
        }
      }
      const first = needles[0] as string;
      needles.push(
        first.length > 1
          ? first.slice(0, 1 + (next() % (first.length - 1)))
          : first + word(1 + (next() % 4)),
      );
      const lineEnds = next() % 2 === 0;
      if (lineEnds && next() % 2 === 0) {
        needles.push(`${word(next() % 3)}${lineEnd()}${word(next() % 3)}`);
      }
      let body = "";
      for (let length = next() % 41; length > 0; length--) {
        body += lineEnds && next() % 5 === 0 ? lineEnd() : word(1);
      }
      const bytes = Buffer.from(body);
      const expected = reference(
        bytes,
        needles.map((needle) => Buffer.from(needle)),
      );
      for (const chunks of cutsOf(bytes)) {
        const { output } = await redact(chunks, needles);
        if (!output.equals(expected)) {
          mismatches.push(JSON.stringify({ needles, chunks: chunks.map(String) }));
        }
      }
    }
    expect({ count: mismatches.length, first: mismatches.slice(0, 3) }).toEqual({
      count: 0,
      first: [],
    });
  });

  it.each<[string, string[], string, string]>([
    ["a needle longer than the whole body", ["a\nbab"], "a\nb", "a\nb"],
    ["a body that ends inside an open span", ["aa"], "baaa", `b${MARK}`],
    ["one merged span, cut at each of its bytes", ["abc", "cde"], "xabcdey", `x${MARK}y`],
  ])("at the stream's end: %s", async (_label, needles, body, expected) => {
    const cuts = cutsOf(Buffer.from(body));
    const outputs: string[] = [];
    for (const chunks of cuts) outputs.push((await redact(chunks, needles)).output.toString());
    expect(outputs).toEqual(cuts.map(() => expected));
  });

  it("one span over 1 MiB in one-byte chunks: the carry never holds more than the longest needle less one byte", async () => {
    const needle = Buffer.from("aa");
    const chunk = Buffer.from("a");
    const bound = needle.length - 1;
    const transform = createRedactingTransform([needle]);
    const pieces: Buffer[] = [];
    transform.on("data", (piece: Buffer) => pieces.push(piece));
    const ended = once(transform, "end");
    let most = 0;
    for (let i = 0; i < 1024 * 1024 && most <= bound; i++) {
      transform.write(chunk);
      most = Math.max(most, transform.carried);
    }
    transform.end();
    await ended;
    expect(most).toBeLessThanOrEqual(bound);
    expect(Buffer.concat(pieces).toString()).toBe(MARK);
  });

  it("a multibyte UTF-8 needle split inside a code point", async () => {
    const needle = Buffer.from(MULTIBYTE_NEEDLE);
    const body = Buffer.concat([Buffer.from("«"), needle, Buffer.from("»")]);
    const redacted = (
      await redact([body.subarray(0, 4), body.subarray(4)], [needle])
    ).output.toString();
    expectAbsent(redacted, MULTIBYTE_NEEDLE);
    expect(redacted).toBe(`«${MARK}»`);
  });

  it("a needle among arbitrary binary bytes, split mid-needle", async () => {
    const needle = Buffer.from([0x00, 0xff, 0x10, 0x80, 0x7f]);
    const body = Buffer.from([0xfe, 0x00, 0xff, 0x10, 0x80, 0x7f, 0x01]);
    const result = await redact([body.subarray(0, 3), body.subarray(3)], [needle]);
    expect(
      result.output.equals(
        Buffer.concat([Buffer.from([0xfe]), Buffer.from(MARK), Buffer.from([0x01])]),
      ),
    ).toBe(true);
  });

  it("a 1 MiB body in random chunks equals the whole-body reference", async () => {
    const next = xorshift(0x5eed_b2);
    const encoded = Buffer.from(Buffer.from(`user:${NEEDLE}`).toString("base64"));
    const needles = [Buffer.from(NEEDLE), encoded];
    const body = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < body.length; i++) body[i] = 0x20 + (next() % 95);
    for (let k = 0; k < 40; k++) {
      const needle = needles[k % 2] as Buffer;
      needle.copy(body, next() % (body.length - needle.length));
    }
    const chunks: Buffer[] = [];
    for (let at = 0; at < body.length;) {
      const size = 1 + (next() % 65_536);
      chunks.push(body.subarray(at, at + size));
      at += size;
    }
    const result = await redact(chunks, needles);
    expect(result.output.equals(reference(body, needles))).toBe(true);
    expect(result.changed).toBe(true);
  });

  it("a 1 MiB body with line feeds in random splits equals the whole-body reference", async () => {
    const next = xorshift(0x0a_5eed_b2);
    const encoded = Buffer.from(Buffer.from(`user:${NEEDLE}`).toString("base64"));
    const needles = [Buffer.from(NEEDLE), encoded];
    const body = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < body.length; i++) {
      body[i] = next() % 64 === 0 ? 0x0a : 0x20 + (next() % 95);
    }
    for (let k = 0; k < 400; k++) {
      const needle = needles[k % 2] as Buffer;
      needle.copy(body, next() % (body.length - needle.length));
    }
    const chunks: Buffer[] = [];
    for (let at = 0; at < body.length;) {
      const size = 1 + (next() % 1024);
      chunks.push(body.subarray(at, at + size));
      at += size;
    }
    const result = await redact(chunks, needles);
    expect(result.output.equals(reference(body, needles))).toBe(true);
    expect(result.changed).toBe(true);
  });

  it("streaming: each write emits all but the last maxNeedleLength − 1 bytes at once", async () => {
    const transform = createRedactingTransform([Buffer.from(NEEDLE), Buffer.from("short")]);
    const first = once(transform, "data");
    transform.write(Buffer.alloc(100, 0x61));
    const [piece] = (await first) as [Buffer];
    expect(piece.length).toBe(100 - (NEEDLE.length - 1));
    const ended = once(transform, "end");
    transform.end();
    await ended;
  });

  it.each<[string, string[], (string | typeof END)[], (string | null)[]]>([
    [
      "a needle split over three writes after a line feed",
      [SSE_NEEDLE],
      [`ab\n${SSE_NEEDLE.slice(0, 2)}`, SSE_NEEDLE.slice(2, 4), `${SSE_NEEDLE.slice(4)}\ncd`, END],
      ["ab\n", null, `${MARK}\n`, "cd"],
    ],
    [
      "a longer needle that starts earlier, held after the line feed",
      ["bcd", "abcde"],
      ["x\nabcd", "ef", END],
      ["x\n", MARK, "f"],
    ],
    [
      "a needle that is the beginning of another, ended by a line feed",
      ["tok", "token"],
      ["a\ntok", "en\n"],
      ["a\n", `${MARK}\n`],
    ],
    [
      "server-sent events leave whole, each with its blank line",
      [SSE_NEEDLE],
      ["data: 1\n\n", ": ping\n\n", `data: ${SSE_NEEDLE}\n\n`],
      ["data: 1\n\n", ": ping\n\n", `data: ${MARK}\n\n`],
    ],
    [
      "a match across the fixed carry's edge is replaced whole and none of it held",
      [SSE_NEEDLE],
      [`a\nxxxxx${SSE_NEEDLE}y`, END],
      [`a\nxxxxx${MARK}`, "y"],
    ],
    [
      "a needle that holds a line feed keeps the fixed carry",
      ["X\nY"],
      ["aX\n", "Yb", END],
      ["a", MARK, "b"],
    ],
    [
      "CRLF line ends: a needle before the last line feed is redacted and nothing held",
      [SSE_NEEDLE],
      [`a\r\n${SSE_NEEDLE}\r\n`],
      [`a\r\n${MARK}\r\n`],
    ],
    [
      "a needle that holds a carriage return keeps the fixed carry across it",
      ["X\rY"],
      ["aX\r", "Yb", END],
      ["a", MARK, "b"],
    ],
  ])("release at the line feed: %s", async (_label, needles, steps, expected) => {
    const result = await stepwise(needles, steps);
    for (const needle of needles) expectAbsent(result.text, needle);
    expect(result.pieces).toEqual(expected);
    expect(result.changed).toBe(true);
  });

  it.each<[string, string[], (string | typeof END)[], (string | null)[]]>([
    [
      "a needle split over three writes after a carriage return",
      [SSE_NEEDLE],
      [`ab\r${SSE_NEEDLE.slice(0, 2)}`, SSE_NEEDLE.slice(2, 4), `${SSE_NEEDLE.slice(4)}\rcd`, END],
      ["ab\r", null, `${MARK}\r`, "cd"],
    ],
    [
      "a CRLF cut between its two bytes, each half released with its write",
      [SSE_NEEDLE],
      ["a\r", `\n${SSE_NEEDLE}\r`, "\n"],
      ["a\r", `\n${MARK}\r`, "\n"],
    ],
    [
      "a needle that holds a carriage return and no line feed keeps the fixed carry at line feeds too",
      ["X\rY"],
      ["data: X\rY\n\n", "c", END],
      [`data: ${MARK}`, "\n", "\nc"],
    ],
  ])("release at the last line end: %s", async (_label, needles, steps, expected) => {
    const result = await stepwise(needles, steps);
    for (const needle of needles) expectAbsent(result.text, needle);
    expect(result.pieces).toEqual(expected);
    expect(result.changed).toBe(true);
  });

  it.each<[string, string[], (string | typeof END)[], (string | null)[]]>([
    [
      "a needle that holds a line feed keeps the fixed carry for every needle",
      [SSE_NEEDLE, "X\nY"],
      ["data: 1\n\n"],
      ["data"],
    ],
    [
      "a needle's prefix after the line feed is held, then flushed as sent",
      [SSE_NEEDLE],
      [`x\n${SSE_NEEDLE.slice(0, 5)}`, END],
      ["x\n", SSE_NEEDLE.slice(0, 5)],
    ],
    [
      "a body whose only line feed is its last byte leaves whole",
      [SSE_NEEDLE],
      ["abc\n"],
      ["abc\n"],
    ],
  ])(
    "release at the line feed, nothing to redact: %s",
    async (_label, needles, steps, expected) => {
      const result = await stepwise(needles, steps);
      expect(result.pieces).toEqual(expected);
      expect(result.changed).toBe(false);
    },
  );

  it.each<[string, string[], string[], string[]]>([
    [
      "an event whose lines end in a carriage return alone leaves whole",
      [SSE_NEEDLE],
      ["data: 1\r\r"],
      ["data: 1\r\r"],
    ],
    [
      "a needle that holds a carriage return keeps the fixed carry for every needle, at line feeds too",
      [SSE_NEEDLE, "X\rY"],
      ["data: 1\n\n"],
      ["data"],
    ],
    [
      "a needle that holds a line feed keeps the fixed carry for every needle, at carriage returns too",
      [SSE_NEEDLE, "X\nY"],
      ["data: 1\r\r"],
      ["data"],
    ],
  ])(
    "release at the last line end, nothing to redact: %s",
    async (_label, needles, steps, expected) => {
      const result = await stepwise(needles, steps);
      expect(result.pieces).toEqual(expected);
      expect(result.changed).toBe(false);
    },
  );

  it("the caller may wipe its needles once the transform exists: it redacts with its own copies", async () => {
    const needle = Buffer.from(NEEDLE);
    const transform = createRedactingTransform([needle]);
    needle.fill(0);
    const pieces: Buffer[] = [];
    transform.on("data", (piece: Buffer) => pieces.push(piece));
    const ended = once(transform, "end");
    transform.end(Buffer.concat([Buffer.alloc(32), Buffer.from(NEEDLE)]));
    await ended;
    expect(Buffer.concat(pieces).equals(Buffer.concat([Buffer.alloc(32), Buffer.from(MARK)]))).toBe(
      true,
    );
  });
});

/**
 * Node takes a chunk to a piped transform by more than one way. The row of
 * `proxy.redact-fault.test.ts` takes one, a push into an idle pipe; the rows here take the others.
 */
describe("a throw of a chunk's scan, the transform fed through pipeline as the proxy feeds it", () => {
  const LATER = "data: later\n";

  const eventOf = (size: number): string => `${`data: ${NEEDLE} `.padEnd(size - 1, "x")}\n`;
  const redacted = (body: string): string => body.replaceAll(NEEDLE, MARK);

  /** Pipes `source` through a real transform whose scan throws over `FAULTY`, into a sink that ends no write before `released`. */
  async function pipedOverFault(
    source: Readable,
    released: Promise<void>,
    drive: (transform: RedactingTransform) => Promise<void>,
  ): Promise<{
    error: Error;
    outcome: unknown;
    errored: string[];
    received: string;
    transform: RedactingTransform;
    unhandled: { rejections: unknown[]; exceptions: unknown[] };
  }> {
    const error = new Error("planted scan fault");
    const transform = createRedactingTransform([Buffer.from(NEEDLE)]);
    const pieces: Buffer[] = [];
    const sink = new Writable({
      highWaterMark: 1,
      write(piece: Buffer, _encoding, callback) {
        pieces.push(piece);
        void released.then(() => callback());
      },
    });
    const errored: string[] = [];
    source.once("error", () => errored.push("source"));
    transform.once("error", () => errored.push("transform"));
    sink.once("error", () => errored.push("sink"));
    let outcome: unknown;
    const seam = scanThrowsIn(NEEDLE, FAULTY, error);
    try {
      const unhandled = await unhandledDuring(async () => {
        const settled = inTime(
          pipeline(source, transform, sink),
          "the pipeline did not settle",
        ).then(
          () => "resolved",
          (err: unknown) => err,
        );
        await drive(transform);
        outcome = await settled;
      });
      const received = Buffer.concat(pieces).toString();
      return { error, outcome, errored, received, transform, unhandled };
    } finally {
      seam.mockRestore();
    }
  }

  function expectEndedByFault(
    ended: Awaited<ReturnType<typeof pipedOverFault>>,
    earlier: string,
  ): void {
    expectAbsent(ended.received, NEEDLE);
    expect(ended.unhandled).toEqual({ rejections: [], exceptions: [] });
    expect(ended.outcome).toBe(ended.error);
    expect(ended.errored[0]).toBe("transform");
    expect(ended.transform.destroyed).toBe(true);
    expect(ended.received.length).toBeGreaterThan(0);
    expect(redacted(earlier).startsWith(ended.received)).toBe(true);
  }

  it.each<[string, (full: number) => string[]]>([
    ["several chunks", (full) => Array.from({ length: 8 }, () => eventOf(full / 4))],
    [
      "one chunk, which the carry of the chunk before it made larger than what was written",
      (full) => [eventOf(64).slice(0, -1), eventOf(full - 1)],
    ],
  ])(
    "the faulty chunk held in the transform's own write buffer behind a sink that ends no write, the readable side full of %s: once released the pipeline rejects with that error, the transform's error first and the transform destroyed; the sink holds of the earlier chunks alone, redacted; nothing unhandled",
    async (_what, chunksOf) => {
      let release = (): void => undefined;
      const released = new Promise<void>((resolve) => {
        release = resolve;
      });
      const source = new Readable({ read: () => undefined });
      let earlier = "";

      const ended = await pipedOverFault(source, released, async (transform) => {
        const full = transform.readableHighWaterMark;
        for (const chunk of chunksOf(full)) {
          if (transform.readableLength >= full) break;
          source.push(Buffer.from(chunk));
          earlier += chunk;
          await setImmediate();
        }
        expect(transform.readableLength).toBeGreaterThanOrEqual(full);
        const before = transform.writableLength;
        source.push(Buffer.from(FAULTY));
        source.push(Buffer.from(LATER));
        source.push(null);
        await setImmediate();
        expect(transform.writableLength).toBeGreaterThan(before);
        release();
      });

      expectEndedByFault(ended, earlier);
    },
  );

  // Buffers, as undici's body pushes them: node 26 hands a string to the transform by its older way.
  it("a source that pushes inside its read: the pipeline rejects with that error, the transform's error first and the transform destroyed; the sink holds of the earlier chunks alone, redacted; nothing unhandled", async () => {
    const earlier = Array.from({ length: 3 }, () => eventOf(512));
    const chunks = [...earlier, FAULTY, LATER].map((chunk) => Buffer.from(chunk));
    const source = new Readable({
      read(): void {
        this.push(chunks.shift() ?? null);
      },
    });

    const ended = await pipedOverFault(source, Promise.resolve(), async () => undefined);

    expectEndedByFault(ended, earlier.join(""));
  });
});

describe("a throw of a chunk's scan, the transform written to directly, with no pipe", () => {
  it("`write` does not throw: the transform emits that error and is destroyed, nothing of the faulty chunk is readable, nothing unhandled", async () => {
    const error = new Error("planted scan fault");
    const transform = createRedactingTransform([Buffer.from(NEEDLE)]);
    const pieces: Buffer[] = [];
    const errors: unknown[] = [];
    transform.on("data", (piece: Buffer) => pieces.push(piece));
    transform.on("error", (err) => errors.push(err));
    let thrown: unknown;
    const seam = scanThrowsIn(NEEDLE, FAULTY, error);
    try {
      const unhandled = await unhandledDuring(async () => {
        transform.write(Buffer.from(`data: ${NEEDLE}\n`));
        await setImmediate();
        try {
          transform.write(Buffer.from(FAULTY));
        } catch (err) {
          thrown = err;
        }
        await setImmediate();
      });
      const received = Buffer.concat(pieces).toString();
      expectAbsent(received, NEEDLE);
      expect(thrown).toBeUndefined();
      expect(errors).toHaveLength(1);
      expect(errors[0]).toBe(error);
      expect(transform.destroyed).toBe(true);
      expect({ received, held: transform.readableLength }).toEqual({
        received: `data: ${MARK}\n`,
        held: 0,
      });
      expect(unhandled).toEqual({ rejections: [], exceptions: [] });
    } finally {
      seam.mockRestore();
    }
  });
});

describe("redactBytes — the same match over one complete value (a response header)", () => {
  it.each([
    [
      "a URL whose token is the needle",
      `https://192.0.2.10/cb?token=${NEEDLE}`,
      `https://192.0.2.10/cb?token=${MARK}`,
      true,
    ],
    [
      "a URL whose token is another value",
      "https://192.0.2.10/cb?token=other",
      "https://192.0.2.10/cb?token=other",
      false,
    ],
  ])("%s", (_label, value, expected, changed) => {
    const result = redactBytes(Buffer.from(value), [Buffer.from(NEEDLE)]);
    const redacted = result.output.toString();
    expectAbsent(redacted, NEEDLE);
    expect(redacted).toBe(expected);
    expect(result.changed).toBe(changed);
  });
});
