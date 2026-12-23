import { createHash } from "node:crypto";

type DeriveKey = (password: string, salt: Uint8Array) => Promise<Uint8Array>;

let derived = 0;

/**
 * The Argon2 stand-in of a suite outside `core` that runs a real engine, core's own `argon2Stub`
 * for core's built module: `deriveKey` becomes one SHA-256 over password ‖ salt, every other
 * export stays real. The suite mocks that module by its relative path. A mock of `"argon2"`
 * itself, which only `core` can resolve, takes no effect and says nothing, and neither does a
 * wrong path: one row of the suite asserts that {@link stubbedDerivations} is above 0.
 *
 *   vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
 *     (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
 *   );
 */
export async function argon2DistStub(
  importOriginal: () => Promise<unknown>,
): Promise<Record<string, unknown> & { deriveKey: DeriveKey }> {
  const original = (await importOriginal()) as Record<string, unknown>;
  return {
    ...original,
    deriveKey: async (password, salt) => {
      derived += 1;
      return new Uint8Array(createHash("sha256").update(password).update(salt).digest());
    },
  };
}

/** The derivations {@link argon2DistStub} has answered in this test file. */
export function stubbedDerivations(): number {
  return derived;
}
