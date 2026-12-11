import { describe, expect, it } from "vitest";
import { parseSpecParts } from "./spec-grammar.js";

describe("parseSpecParts", () => {
  it("compile-time pin: required names two keys or more — one key or none is refused by the type", () => {
    const one = (): Map<string, string> =>
      // @ts-expect-error a required list of one key is refused
      parseSpecParts("--flag", "a=1", ["a"], ["a"]);
    const none = (): Map<string, string> =>
      // @ts-expect-error an empty required list is refused
      parseSpecParts("--flag", "a=1", ["a"], []);
    expect(typeof one).toBe("function");
    expect(typeof none).toBe("function");
  });
});
