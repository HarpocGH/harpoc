import { describe, expect, it } from "vitest";
import { MAX_DATE_MILLIS, isDateMillis } from "./date-millis.js";

describe("isDateMillis", () => {
  it("bounds at the latest time a Date holds", () => {
    expect(MAX_DATE_MILLIS).toBe(8_640_000_000_000_000);
    expect(Number.isNaN(new Date(MAX_DATE_MILLIS).getTime())).toBe(false);
    expect(Number.isNaN(new Date(MAX_DATE_MILLIS + 1).getTime())).toBe(true);
  });

  it.each([0, 1, 1_700_000_000_000, -1, 8_640_000_000_000_000, -8_640_000_000_000_000])(
    "takes the whole number %d",
    (value) => {
      expect(isDateMillis(value)).toBe(true);
    },
  );

  it.each<[string, unknown]>([
    ["NaN", NaN],
    ["a fraction", 1.5],
    ["Infinity", Infinity],
    ["-Infinity", -Infinity],
    ["one past the latest time", 8_640_000_000_000_001],
    ["one before the earliest time", -8_640_000_000_000_001],
    ["a digit text", "1700000000000"],
    ["a boolean", true],
    ["a bigint", 1_700_000_000_000n],
    ["a Date", new Date(0)],
    ["null", null],
    ["undefined", undefined],
  ])("refuses %s", (_kind, value) => {
    expect(isDateMillis(value)).toBe(false);
  });
});
