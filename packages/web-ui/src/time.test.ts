import { describe, expect, it } from "vitest";
import { timeText } from "./time";

describe("timeText", () => {
  it.each([
    [0, "1970-01-01T00:00:00.000Z"],
    [1_700_000_000_000, "2023-11-14T22:13:20.000Z"],
    [8_640_000_000_000_000, "+275760-09-13T00:00:00.000Z"],
    [-8_640_000_000_000_000, "-271821-04-20T00:00:00.000Z"],
  ])("writes %d in ISO form", (ms, text) => {
    expect(timeText(ms)).toBe(text);
  });

  it.each([
    [8_640_000_000_000_001, "8640000000000001"],
    [-8_640_000_000_000_001, "-8640000000000001"],
  ])("writes %d, which no Date holds, as its number", (ms, text) => {
    expect(timeText(ms)).toBe(text);
  });
});
