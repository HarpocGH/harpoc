import type { MockInstance } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { allZero, copiesOf } from "@harpoc/test-utils";
import { ownBytes, textOf, withOwnBytes } from "./plaintext.js";

const TEXT = "zq-plaintext-schl\u00fcssel-\ud83d\udd11";

let from: MockInstance<typeof Buffer.from>;

beforeEach(() => {
  from = vi.spyOn(Buffer, "from");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("textOf", () => {
  it("decodes the UTF-8 text of the bytes it is handed, of a view only its own bytes, an invalid sequence as U+FFFD", () => {
    const held = new TextEncoder().encode(`[${TEXT}]`);

    expect(textOf(held.subarray(1, held.length - 1))).toBe(TEXT);
    expect(textOf(new Uint8Array([0x7a, 0xff, 0xfe, 0x61]))).toBe("z\ufffd\ufffda");
  });

  it("makes no copy of the bytes it decodes", () => {
    const bytes = new TextEncoder().encode(TEXT);

    expect(textOf(bytes)).toBe(TEXT);
    expect(copiesOf(from, bytes)).toHaveLength(0);
  });
});

describe("ownBytes", () => {
  it.each([
    { text: TEXT, encoding: "utf8" },
    { text: "zq-schl\u00fcssel", encoding: "latin1" },
    { text: "enEtcGxhaW50ZXh0", encoding: "base64" },
    { text: "7a712d706c61696e74657874", encoding: "hex" },
  ] as const)(
    "encodes $encoding as Buffer.from does, into a buffer of its own backing, never node's shared pool",
    ({ text, encoding }) => {
      const bytes = ownBytes(text, encoding);

      expect(bytes.toString("hex")).toBe(Buffer.from(text, encoding).toString("hex"));
      expect(bytes.length).toBeGreaterThan(0);
      expect([bytes.byteOffset, bytes.buffer.byteLength]).toEqual([0, bytes.length]);
    },
  );

  it.each([
    { what: "padding past its data", text: "QUJD====", encoding: "base64", written: 3 },
    { what: "white space", text: `QUJD${" ".repeat(40)}`, encoding: "base64", written: 3 },
    { what: "a character that is no hex digit", text: "abzz", encoding: "hex", written: 1 },
    {
      what: "white space, in a buffer of over 256 bytes, where memory node does not zero comes back dirty",
      text: `QUJD${" ".repeat(400)}`,
      encoding: "base64",
      written: 3,
    },
  ] as const)(
    "answers the bytes written and leaves zero the tail its estimate overshoots: $what",
    ({ text, encoding, written }) => {
      const bytes = ownBytes(text, encoding);

      expect(bytes.toString("hex")).toBe(Buffer.from(text, encoding).toString("hex"));
      expect(bytes.length).toBe(written);
      expect([bytes.byteOffset, bytes.buffer.byteLength]).toEqual([
        0,
        Buffer.byteLength(text, encoding),
      ]);
      expect(allZero(new Uint8Array(bytes.buffer, bytes.length))).toBe(true);
    },
  );
});

describe("withOwnBytes", () => {
  it("hands its use the text's bytes in a buffer of its own backing and answers what the use answers", () => {
    let seen: { hex: string; offset: number; backing: number } | undefined;

    const answer = withOwnBytes(TEXT, "utf8", (bytes) => {
      seen = {
        hex: bytes.toString("hex"),
        offset: bytes.byteOffset,
        backing: bytes.buffer.byteLength,
      };
      return bytes.length;
    });

    expect(answer).toBe(Buffer.byteLength(TEXT, "utf8"));
    expect(seen).toEqual({
      hex: Buffer.from(TEXT, "utf8").toString("hex"),
      offset: 0,
      backing: answer,
    });
  });

  it("zeroes every byte of the buffer it handed out once the use returns", () => {
    const handed: Buffer[] = [];

    withOwnBytes(TEXT, "utf8", (bytes) => {
      handed.push(bytes);
    });

    expect(handed).toHaveLength(1);
    expect(allZero(new Uint8Array((handed[0] as Buffer).buffer))).toBe(true);
  });

  it("zeroes every byte of the buffer it handed out when the use throws, and the throw passes on", () => {
    const handed: Buffer[] = [];
    const failure = new Error("the use failed");

    expect(() =>
      withOwnBytes(TEXT, "utf8", (bytes) => {
        handed.push(bytes);
        throw failure;
      }),
    ).toThrow(failure);

    expect(handed).toHaveLength(1);
    expect(allZero(new Uint8Array((handed[0] as Buffer).buffer))).toBe(true);
  });

  it("compile-time pin: a use that answers a value is taken, and one that answers a promise, whose reads would follow the zero, is refused", () => {
    const kept = (): number => withOwnBytes(TEXT, "utf8", (bytes) => bytes.length);
    const call = (): unknown =>
      withOwnBytes(
        TEXT,
        "utf8",
        // @ts-expect-error a use that answers a promise would read the buffer after its zero
        async (bytes) => bytes.length,
      );
    expect([typeof kept, typeof call]).toEqual(["function", "function"]);
  });
});
