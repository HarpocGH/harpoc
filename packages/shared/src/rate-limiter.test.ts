import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ErrorCode, VaultError } from "./errors.js";
import { RateLimiter, retryAfterSeconds } from "./rate-limiter.js";

/** The limiter's private bucket map, read through the cast the eviction-sweep rows use. */
function bucketsOf(limiter: RateLimiter): Map<string, unknown> {
  return (limiter as unknown as { secretBuckets: Map<string, unknown> }).secretBuckets;
}

function refusalOf(check: () => void): VaultError {
  let thrown: unknown;
  try {
    check();
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(VaultError);
  return thrown as VaultError;
}

describe("RateLimiter refusals carry retry_after_ms, the time to the bucket's next token", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("an emptied use bucket's refusal holds 500 ms at once and 200 ms after 300 ms", () => {
    const limiter = new RateLimiter();
    for (let n = 0; n < 120; n++) limiter.checkSecret("key", true);

    const first = refusalOf(() => limiter.checkSecret("key", true));
    expect([first.code, first.message, first.details]).toEqual([
      ErrorCode.RATE_LIMIT_EXCEEDED,
      "Per-secret rate limit exceeded",
      { retry_after_ms: 500 },
    ]);

    vi.advanceTimersByTime(300);
    expect(refusalOf(() => limiter.checkSecret("key", true)).details).toEqual({
      retry_after_ms: 200,
    });
  });

  it("the global bucket's refusal holds 60 ms", () => {
    const limiter = new RateLimiter();
    for (let n = 0; n < 1_000; n++) limiter.checkGlobal();

    const refusal = refusalOf(() => limiter.checkGlobal());
    expect([refusal.code, refusal.message, refusal.details]).toEqual([
      ErrorCode.RATE_LIMIT_EXCEEDED,
      "Global rate limit exceeded",
      { retry_after_ms: 60 },
    ]);
  });

  it("a bucket that refills more than once a millisecond holds 1 ms, never less", () => {
    const limiter = new RateLimiter(200_000);
    for (let n = 0; n < 200_000; n++) limiter.checkGlobal();

    expect(refusalOf(() => limiter.checkGlobal()).details).toEqual({ retry_after_ms: 1 });
  });
});

describe("retryAfterSeconds", () => {
  const limited = (retryAfterMs: unknown): VaultError =>
    new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, "Per-secret rate limit exceeded", {
      retry_after_ms: retryAfterMs,
    });

  it.each([
    [500, 1],
    [1_001, 2],
    [0, 1],
  ])("%i ms is %i s, rounded up and at least 1", (retryAfterMs, seconds) => {
    expect(retryAfterSeconds(limited(retryAfterMs))).toBe(seconds);
  });

  it.each([
    ["a VaultError without the detail", new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, "Too many")],
    ["a plain Error", Object.assign(new Error("Too many"), { details: { retry_after_ms: 500 } })],
    ["a detail that is no number", limited("500")],
    ["a detail that is no finite number", limited(Number.POSITIVE_INFINITY)],
  ])("%s has none", (_label, err) => {
    expect(retryAfterSeconds(err)).toBeUndefined();
  });
});

describe("RateLimiter eviction sweep past the 1 000-bucket bound", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("a use-rate key drawn through checkLimit keeps its own budget", () => {
    const limiter = new RateLimiter(1_000_000, 5, 10);
    for (let i = 0; i < 1001; i++) {
      for (let n = 0; n < 5; n++) limiter.checkSecret(`s-${i}`);
    }

    for (let n = 0; n < 10; n++) {
      expect(() => limiter.checkLimit("v", true)).not.toThrow();
    }
    let thrown: unknown;
    try {
      limiter.checkLimit("v", true);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(VaultError);
    expect(thrown).toMatchObject({
      code: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Per-secret rate limit exceeded",
    });
  });

  it("two use-rate keys drawn in turn do not evict each other at the default limits", () => {
    const limiter = new RateLimiter();
    for (let i = 0; i < 1001; i++) {
      for (let n = 0; n < 61; n++) limiter.checkSecret(`u-${i}`, true);
    }

    const pair = (): void => {
      limiter.checkSecret("sign:c", true);
      limiter.checkSecret("key", true);
    };
    for (let n = 0; n < 120; n++) {
      expect(pair).not.toThrow();
    }
    let thrown: unknown;
    try {
      pair();
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(VaultError);
    expect(thrown).toMatchObject({
      code: ErrorCode.RATE_LIMIT_EXCEEDED,
      message: "Per-secret rate limit exceeded",
    });
  });

  it("keeps a use-rate bucket its own refill has not yet filled", () => {
    const limiter = new RateLimiter(1_000_000, 5, 10);
    for (let i = 0; i < 1001; i++) limiter.checkSecret(`s-${i}`);
    limiter.checkSecret("v", true);

    vi.advanceTimersByTime(1_000);
    limiter.checkSecret("s-0");
    expect(bucketsOf(limiter).has("v")).toBe(true);
  });

  it("evicts a use-rate bucket once its own window has refilled it", () => {
    const limiter = new RateLimiter(1_000_000, 5, 10);
    for (let i = 0; i < 1001; i++) limiter.checkSecret(`s-${i}`);
    limiter.checkSecret("v", true);

    vi.advanceTimersByTime(6_000);
    limiter.checkSecret("s-0");
    expect(bucketsOf(limiter).has("v")).toBe(false);
  });
});
