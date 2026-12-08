import type * as AesGcm from "../crypto/aes-gcm.js";

const decrypted: { aad: string; plaintext: Uint8Array }[] = [];
const encrypted: { aad: string; plaintext: Uint8Array }[] = [];

/** Every plaintext `decrypt` returned under `aad` since the last reset, the caller's own buffer. */
export function decryptedFor(aad: string): Uint8Array[] {
  return decrypted.filter((entry) => entry.aad === aad).map((entry) => entry.plaintext);
}

/** The AAD of every `decrypt` that returned since the last reset, in the order of the calls. */
export function decryptedAads(): string[] {
  return decrypted.map((entry) => entry.aad);
}

/** Every plaintext `encrypt` was handed under `aad` since the last reset, the caller's own buffer. */
export function encryptedFor(aad: string): Uint8Array[] {
  return encrypted.filter((entry) => entry.aad === aad).map((entry) => entry.plaintext);
}

export function resetDecrypted(): void {
  decrypted.length = 0;
  encrypted.length = 0;
}

/**
 * `aes-gcm.js` whose `decrypt` keeps each plaintext it returns and whose `encrypt` keeps each
 * plaintext it is handed, by reference, never a copy, so a suite can observe its caller's wipe
 * through {@link decryptedFor} and {@link encryptedFor}, and every AAD it decrypted under
 * through {@link decryptedAads}; every other export stays real.
 *
 *   vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
 *     (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
 *   );
 */
export async function aesGcmRecorder(
  importOriginal: () => Promise<unknown>,
): Promise<typeof AesGcm> {
  const original = (await importOriginal()) as typeof AesGcm;
  return {
    ...original,
    decrypt: (...args: Parameters<typeof original.decrypt>): Uint8Array => {
      const plaintext = original.decrypt(...args);
      decrypted.push({ aad: args[4], plaintext });
      return plaintext;
    },
    encrypt: (
      ...args: Parameters<typeof original.encrypt>
    ): ReturnType<typeof original.encrypt> => {
      encrypted.push({ aad: args[2], plaintext: args[1] });
      return original.encrypt(...args);
    },
  };
}
