import * as argon2 from "argon2";
import { describe, expect, it } from "vitest";
import { isDerivationRefusal } from "@harpoc/test-utils/wide-lane";

describe("the wide lane's set-up", () => {
  it("the argon2 package's hash and verify are the wide lane's refusal by each way the module hands them out, and needsRehash alone is left real", () => {
    const holders = [["the named exports", argon2] as const, ...Object.entries(argon2)].filter(
      ([, value]) => typeof value === "object" && value !== null && "hash" in value,
    );
    const functions = (holder: object, refusal: boolean): string[] =>
      Object.entries(holder)
        .filter(([, value]) => typeof value === "function")
        .filter(([, value]) => isDerivationRefusal(value) === refusal)
        .map(([name]) => name);
    expect(
      holders.map(([way, holder]) => [
        way,
        functions(holder as typeof argon2, true),
        functions(holder as typeof argon2, false),
      ]),
    ).toEqual([
      ["the named exports", ["hash", "verify"], ["needsRehash"]],
      ["default", ["hash", "verify"], ["needsRehash"]],
      ["module.exports", ["hash", "verify"], ["needsRehash"]],
    ]);
  });
});
