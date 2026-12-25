import { afterAll, vi } from "vitest";
import { refuseDerivation, wideLaneViolation } from "@harpoc/test-utils/wide-lane";

const refused = vi.hoisted(() => ({ count: 0 }));

type Argon2 = typeof import("argon2");

vi.mock("argon2", async (importOriginal) => {
  const original = await importOriginal<Argon2 & { default: Argon2 }>();
  const refusal = refuseDerivation(refused);
  const refusals = { hash: refusal, verify: refusal };
  const exported = { ...original.default, ...refusals };
  return { ...original, ...refusals, default: exported, "module.exports": exported };
});

const REMEDY =
  "Add this file to ARGON2_FILES of core/vitest.config.ts, or stub core's crypto/argon2.js in it.";

afterAll(() => {
  if (refused.count > 0) throw new Error(wideLaneViolation(REMEDY, refused.count));
});
