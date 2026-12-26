import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { parseSpecParts } from "./spec-grammar.js";

describe("parseSpecParts", () => {
  it("compile-time pin: required names one key or more — an empty list is refused by the type", () => {
    const none = (): Map<string, string> =>
      // @ts-expect-error an empty required list is refused
      parseSpecParts("--flag", "a=1", ["a"], []);
    expect(typeof none).toBe("function");
  });

  it("one required key that is missing is named as the one required", async () => {
    const err = await expectVaultError(
      () => parseSpecParts("--flag", "note=1", ["agent", "note"], ["agent"]),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe("--flag: agent is missing (agent is required)");
  });
});
