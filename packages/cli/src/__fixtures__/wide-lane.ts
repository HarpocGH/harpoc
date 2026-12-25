import { afterAll, vi } from "vitest";
import { refuseDerivation, wideLaneViolation } from "@harpoc/test-utils/wide-lane";

const refused = vi.hoisted(() => ({ count: 0 }));

vi.mock("../../../core/dist/crypto/argon2.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../../core/dist/crypto/argon2.js")>()),
  deriveKey: refuseDerivation(refused),
}));

const REMEDY =
  "Add this file to ARGON2_FILES of cli/vitest.config.ts, or stub Argon2 in it and add it to SEAMS.cli.replacesWhole of integration/src/monorepo-structure.test.ts.";

afterAll(() => {
  if (refused.count > 0) throw new Error(wideLaneViolation(REMEDY, refused.count));
});
