import { createHash } from "node:crypto";
import type * as Argon2 from "../crypto/argon2.js";

/**
 * The engine suites' Argon2 stand-in: `deriveKey` becomes one SHA-256 over
 * password ‖ salt and every other export stays real. Production Argon2id
 * costs 2 GiB and 200–500 ms per derivation; the KDF itself is pinned by
 * `crypto/argon2.test.ts` (known answer) and `crypto/argon2.params.test.ts`.
 *
 *   vi.mock("./crypto/argon2.js", async (importOriginal) =>
 *     (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
 *   );
 */
export async function argon2Stub(importOriginal: () => Promise<unknown>): Promise<typeof Argon2> {
  const original = (await importOriginal()) as typeof Argon2;
  return {
    ...original,
    deriveKey: async (password: string, salt: Uint8Array): Promise<Uint8Array> =>
      new Uint8Array(createHash("sha256").update(password).update(salt).digest()),
  };
}

let nextHold: { enter: () => void; gate: Promise<void> } | null = null;
let begun = 0;

/**
 * The hold on the next key derivation of a suite mocked with {@link argon2HeldStub}:
 * `entered` settles once the derivation has begun, which then waits for `release`.
 * A hold taken after `entered` catches the derivation after it. `started()` counts the
 * derivations begun since the last `reset()`.
 */
export const derivation = {
  hold(): { entered: Promise<void>; release: () => void } {
    let enter: () => void = () => undefined;
    let release: () => void = () => undefined;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const gate = new Promise<void>((resolve) => (release = resolve));
    nextHold = { enter, gate };
    return { entered, release };
  },
  started(): number {
    return begun;
  },
  reset(): void {
    nextHold = null;
    begun = 0;
  },
};

/**
 * {@link argon2Stub} whose `deriveKey` waits in a {@link derivation} hold when one is set.
 *
 *   vi.mock("./crypto/argon2.js", async (importOriginal) =>
 *     (await import("./__fixtures__/argon2-stub.js")).argon2HeldStub(importOriginal),
 *   );
 */
export async function argon2HeldStub(
  importOriginal: () => Promise<unknown>,
): Promise<typeof Argon2> {
  const stub = await argon2Stub(importOriginal);
  return {
    ...stub,
    deriveKey: async (...args: Parameters<typeof stub.deriveKey>): Promise<Uint8Array> => {
      begun += 1;
      const held = nextHold;
      nextHold = null;
      if (held !== null) {
        held.enter();
        await held.gate;
      }
      return stub.deriveKey(...args);
    },
  };
}
