import type * as Plaintext from "../crypto/plaintext.js";

const handed: Buffer[] = [];

/** Every buffer `ownBytes` and `withOwnBytes` handed out since the last reset, the caller's own, in order. */
export function handedOut(): Buffer[] {
  return [...handed];
}

export function resetHandedOut(): void {
  handed.length = 0;
}

/**
 * `plaintext.js` whose `ownBytes` and `withOwnBytes` keep each buffer they hand out, by
 * reference, never a copy, so a suite can observe its zero through {@link handedOut}; the real
 * functions do the work, and every other export stays real.
 *
 *   vi.mock("../crypto/plaintext.js", async (importOriginal) =>
 *     (await import("../__fixtures__/plaintext-recorder.js")).plaintextRecorder(importOriginal),
 *   );
 */
export async function plaintextRecorder(
  importOriginal: () => Promise<unknown>,
): Promise<typeof Plaintext> {
  const original = (await importOriginal()) as typeof Plaintext;
  return {
    ...original,
    ownBytes: (...args: Parameters<typeof original.ownBytes>): Buffer => {
      const bytes = original.ownBytes(...args);
      handed.push(bytes);
      return bytes;
    },
    withOwnBytes: <T>(
      text: string,
      encoding: BufferEncoding,
      use: (bytes: Buffer) => T extends PromiseLike<unknown> ? never : T,
    ): T =>
      original.withOwnBytes<T>(text, encoding, (bytes) => {
        handed.push(bytes);
        return use(bytes);
      }),
  };
}
