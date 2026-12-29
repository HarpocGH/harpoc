import { describe, expect, it } from "vitest";
import { renewalWindowMs } from "./renewal-window.js";

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const ISSUED = 1_800_000_000_000;

function windowOf(lifetimeMs: number, renewBeforeDays: number): number {
  return renewalWindowMs({
    not_before: ISSUED,
    not_after: ISSUED + lifetimeMs,
    renew_before_days: renewBeforeDays,
  });
}

describe("renewalWindowMs", () => {
  it("the share is a third at a lifetime of ten days and half a millisecond under it", () => {
    expect(windowOf(10 * DAY_MS, 30)).toBe((10 * DAY_MS) / 3);
    expect(windowOf(10 * DAY_MS - 1, 30)).toBe((10 * DAY_MS - 1) / 2);
  });

  it.each([
    { share: "a third", days: 30, parts: 3 },
    { share: "half", days: 3, parts: 2 },
  ])(
    "$share: a window a millisecond over the share counts as the share, one at it or under it as stored",
    ({ days, parts }) => {
      const stored = days * DAY_MS;
      expect(windowOf(parts * (stored - 1), days)).toBe(stored - 1);
      expect(windowOf(parts * stored, days)).toBe(stored);
      expect(windowOf(parts * (stored + 1), days)).toBe(stored);
    },
  );

  it("a certificate of 160 hours counts 80 hours, whatever longer window is stored", () => {
    expect(windowOf(160 * HOUR_MS, 30)).toBe(80 * HOUR_MS);
    expect(windowOf(160 * HOUR_MS, 365)).toBe(80 * HOUR_MS);
  });

  it("a certificate that lives exactly its stored window of 30 days counts 10 days", () => {
    expect(windowOf(30 * DAY_MS, 30)).toBe(10 * DAY_MS);
  });

  it("a certificate that lives an hour longer than its stored window counts a third of its life", () => {
    expect(windowOf(30 * DAY_MS + HOUR_MS, 30)).toBe(10 * DAY_MS + HOUR_MS / 3);
  });

  it("a 90-day certificate counts 30 days, whether 30 or 45 are stored", () => {
    expect(windowOf(90 * DAY_MS, 30)).toBe(30 * DAY_MS);
    expect(windowOf(90 * DAY_MS, 45)).toBe(30 * DAY_MS);
  });

  it("the answer is never above the stored window", () => {
    const lifetimes = [1, HOUR_MS, 6 * DAY_MS, 30 * DAY_MS, 90 * DAY_MS, 3650 * DAY_MS];
    for (const lifetime of lifetimes) {
      for (const days of [1, 30, 45, 365]) {
        expect(windowOf(lifetime, days)).toBeLessThanOrEqual(days * DAY_MS);
      }
    }
  });

  // Read as 0, a missing time would make a lifetime of six days here, and only here: beside a
  // present-day one it makes a lifetime of decades, whose share is above any stored window.
  it("a certificate without a stored start or end keeps the stored window", () => {
    const row = { not_before: -6 * DAY_MS, not_after: 6 * DAY_MS, renew_before_days: 30 };
    expect(renewalWindowMs({ ...row, not_before: null })).toBe(30 * DAY_MS);
    expect(renewalWindowMs({ ...row, not_after: null })).toBe(30 * DAY_MS);
  });

  it.each([0, -DAY_MS])(
    "a certificate that ends no later than it starts (%d ms) keeps it too",
    (ms) => {
      expect(windowOf(ms, 30)).toBe(30 * DAY_MS);
    },
  );
});
