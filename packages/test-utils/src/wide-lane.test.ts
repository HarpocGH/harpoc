import { describe, expect, it } from "vitest";
import { isDerivationRefusal, refuseDerivation, wideLaneViolation } from "./wide-lane.js";

describe("wideLaneViolation", () => {
  it("names the count, then the remedy as it was handed in", () => {
    expect(wideLaneViolation("Take this file off WIDE_FILES.", 3)).toBe(
      "real Argon2id derivations refused in the wide lane: 3. Take this file off WIDE_FILES.",
    );
  });
});

describe("refuseDerivation", () => {
  it("counts each call and rejects it", async () => {
    const refused = { count: 0 };
    const refuse = refuseDerivation(refused);
    expect(refused.count).toBe(0);
    await expect(refuse()).rejects.toThrow("refused in the wide lane");
    await expect(refuse()).rejects.toThrow("refused in the wide lane");
    expect(refused.count).toBe(2);
  });
});

describe("isDerivationRefusal", () => {
  it("knows what refuseDerivation returned from a function that rejects alike and from nothing, without a call", () => {
    const refused = { count: 0 };
    const alike = (): Promise<never> => Promise.reject(new Error("refused in the wide lane"));
    expect(isDerivationRefusal(refuseDerivation(refused))).toBe(true);
    expect(isDerivationRefusal(alike)).toBe(false);
    expect(isDerivationRefusal(undefined)).toBe(false);
    expect(refused.count).toBe(0);
  });
});
