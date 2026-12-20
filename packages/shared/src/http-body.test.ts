import { describe, expect, it } from "vitest";
import { contentLengthExceeds, readBodyCapped } from "./http-body.js";

function streamOf(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
}

describe("contentLengthExceeds", () => {
  it("is false only for an absent header", () => {
    expect(contentLengthExceeds(new Headers(), 10)).toBe(false);
  });

  it("is true only strictly past the cap for a well-formed value", () => {
    expect(contentLengthExceeds(new Headers({ "content-length": "10" }), 10)).toBe(false);
    expect(contentLengthExceeds(new Headers({ "content-length": "11" }), 10)).toBe(true);
    expect(contentLengthExceeds(new Headers({ "content-length": "0" }), 10)).toBe(false);
  });

  it("treats any value that is not 1*DIGIT as exceeding (fail-closed, RFC 9110 § 8.6)", () => {
    for (const v of ["abc", "-5", "10.5", "1e6", "0x10", "+20", "12, 12", "Infinity"]) {
      expect(contentLengthExceeds(new Headers({ "content-length": v }), 100)).toBe(true);
    }
  });
});

describe("readBodyCapped", () => {
  it("reads a null body as zero bytes", async () => {
    expect(await readBodyCapped(null, 10)).toEqual({ ok: true, bytes: new Uint8Array(0) });
  });

  it("concatenates chunks up to and including the cap", async () => {
    const read = await readBodyCapped(
      streamOf([new Uint8Array([1, 2, 3]), new Uint8Array([4, 5])]),
      5,
    );
    expect(read).toEqual({ ok: true, bytes: new Uint8Array([1, 2, 3, 4, 5]) });
  });

  it("refuses one byte past the cap and cancels the stream", async () => {
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(4));
      },
      cancel() {
        cancelled = true;
      },
    });
    const read = await readBodyCapped(body, 7);
    expect(read).toEqual({ ok: false, reason: "too_large" });
    expect(cancelled).toBe(true);
  });
});

const CUT = new Error("the stream was cut");

function streamCutAfter(first: Uint8Array): ReadableStream<Uint8Array> {
  let pulls = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulls++ === 0) controller.enqueue(first);
      else controller.error(CUT);
    },
  });
}

describe("readBodyCapped — zeroChunks", () => {
  it("under zeroChunks answers the chunks' bytes and zeroes every chunk once copied", async () => {
    const chunks = [new Uint8Array([1, 2, 3]), new Uint8Array([4, 5])];

    const read = await readBodyCapped(streamOf(chunks), 5, { zeroChunks: true });

    expect(read).toEqual({ ok: true, bytes: new Uint8Array([1, 2, 3, 4, 5]) });
    expect(chunks.map((chunk) => chunk.every((byte) => byte === 0))).toEqual([true, true]);
  });

  it("under zeroChunks zeroes every chunk read before the cap's refusal, the one past the cap included, and leaves a chunk never read", async () => {
    const chunks = [1, 2, 3, 4].map((n) => new Uint8Array(3).fill(n));

    const read = await readBodyCapped(streamOf(chunks), 7, { zeroChunks: true });

    expect(read).toEqual({ ok: false, reason: "too_large" });
    expect(chunks.map((chunk) => chunk.every((byte) => byte === 0))).toEqual([
      true,
      true,
      true,
      false,
    ]);
  });

  it("under zeroChunks a stream that errors after its first chunk rejects with its error, that chunk zero", async () => {
    const first = new Uint8Array([7, 8, 9]);

    await expect(readBodyCapped(streamCutAfter(first), 10, { zeroChunks: true })).rejects.toBe(CUT);

    expect(first.every((byte) => byte === 0)).toBe(true);
  });

  it("without zeroChunks every chunk it read stays as it was, after an answer, a refusal and an error", async () => {
    const answered = [new Uint8Array([1, 2]), new Uint8Array([3])];
    const refused = [1, 2, 3].map((n) => new Uint8Array(3).fill(n));
    const cut = new Uint8Array([7, 8, 9]);

    expect(await readBodyCapped(streamOf(answered), 3)).toEqual({
      ok: true,
      bytes: new Uint8Array([1, 2, 3]),
    });
    expect(await readBodyCapped(streamOf(refused), 7)).toEqual({ ok: false, reason: "too_large" });
    await expect(readBodyCapped(streamCutAfter(cut), 10)).rejects.toBe(CUT);

    expect([...answered, ...refused, cut].map((chunk) => Array.from(chunk))).toEqual([
      [1, 2],
      [3],
      [1, 1, 1],
      [2, 2, 2],
      [3, 3, 3],
      [7, 8, 9],
    ]);
  });
});
