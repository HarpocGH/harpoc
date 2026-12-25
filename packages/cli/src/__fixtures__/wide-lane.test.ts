import { describe, expect, it } from "vitest";
import { deriveKey as reexported } from "@harpoc/core";
import { isDerivationRefusal } from "@harpoc/test-utils/wide-lane";
import { deriveKey } from "../../../core/dist/crypto/argon2.js";

describe("the wide lane's set-up", () => {
  it("core's built deriveKey is the wide lane's refusal, by its own module and through @harpoc/core", () => {
    // The engine reaches the seam as the second does: a core that vitest came to load as an external
    // module would keep the first a refusal and run the real derivation.
    expect([deriveKey, reexported].map(isDerivationRefusal)).toEqual([true, true]);
  });
});
