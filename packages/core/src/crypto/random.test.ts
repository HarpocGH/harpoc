import { randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { allZero } from "@harpoc/test-utils";
import { generateRandomBytes, generateUUIDv7, wipeBuffer } from "./random.js";

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, randomBytes: vi.fn(actual.randomBytes) };
});

describe("generateRandomBytes", () => {
  it("returns the requested number of bytes", () => {
    const bytes = generateRandomBytes(32);
    expect(bytes).toBeInstanceOf(Uint8Array);
    expect(bytes.length).toBe(32);
  });

  it("returns different values on each call", () => {
    const a = generateRandomBytes(32);
    const b = generateRandomBytes(32);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
  });

  it("handles zero length", () => {
    const bytes = generateRandomBytes(0);
    expect(bytes.length).toBe(0);
  });

  it("leaves no buffer of node's randomBytes holding the bytes it returns", () => {
    vi.mocked(randomBytes).mockClear();

    const bytes = generateRandomBytes(32);
    const answered = vi.mocked(randomBytes).mock.results.map((result) => result.value as Buffer);

    expect(allZero(bytes)).toBe(false);
    expect(answered.length).toBe(1);
    expect(answered.map(allZero)).toEqual([true]);
  });
});

describe("generateUUIDv7", () => {
  it("produces valid UUID format", () => {
    const uuid = generateUUIDv7();
    expect(uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it("has version 7 in the version nibble", () => {
    const uuid = generateUUIDv7();
    expect(uuid[14]).toBe("7");
  });

  it("has variant bits set (8, 9, a, or b)", () => {
    const uuid = generateUUIDv7();
    const variantChar = uuid[19];
    expect(["8", "9", "a", "b"]).toContain(variantChar);
  });

  it("produces time-ordered UUIDs across different milliseconds", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const base = Date.now();
      const uuids: string[] = [];
      for (let i = 0; i < 5; i++) {
        vi.setSystemTime(base + i);
        uuids.push(generateUUIDv7());
      }
      const sorted = [...uuids].sort();
      expect(uuids).toEqual(sorted);
      expect(new Set(uuids).size).toBe(5);
    } finally {
      vi.useRealTimers();
    }
  });

  it("generates unique UUIDs", () => {
    const set = new Set<string>();
    for (let i = 0; i < 100; i++) {
      set.add(generateUUIDv7());
    }
    expect(set.size).toBe(100);
  });

  it("embeds a timestamp close to Date.now()", () => {
    const before = Date.now();
    const uuid = generateUUIDv7();
    const after = Date.now();

    // Extract timestamp from first 12 hex chars (48 bits)
    const timestampHex = uuid.replace(/-/g, "").slice(0, 12);
    const timestamp = parseInt(timestampHex, 16);

    expect(timestamp).toBeGreaterThanOrEqual(before);
    expect(timestamp).toBeLessThanOrEqual(after);
  });
});

describe("wipeBuffer", () => {
  it("zeroes every byte", () => {
    const buf = new Uint8Array(32);
    buf.fill(0xaa);

    wipeBuffer(buf);

    expect(buf.every((b) => b === 0)).toBe(true);
  });

  it("does not change the buffer length", () => {
    const buf = new Uint8Array(64);
    wipeBuffer(buf);
    expect(buf.length).toBe(64);
  });
});
