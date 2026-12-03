import { hkdf } from "node:crypto";
import { AES_KEY_LENGTH, ErrorCode, VaultError, vaultText } from "@harpoc/shared";

/**
 * Derive a subkey using HKDF-SHA256.
 *
 * @param ikm - Input key material
 * @param salt - Salt (typically vaultId)
 * @param info - Context string from HKDF_INFO_* constants
 * @param length - Output length in bytes (default: 32)
 */
export function deriveSubkey(
  ikm: Uint8Array,
  salt: string,
  info: string,
  length: number = AES_KEY_LENGTH,
): Promise<Uint8Array> {
  const failed = (): VaultError =>
    new VaultError(ErrorCode.KEY_DERIVATION_ERROR, vaultText`HKDF derivation failed`);
  return new Promise((resolve, reject) => {
    try {
      hkdf("sha256", ikm, salt, info, length, (err, derivedKey) => {
        if (err) {
          reject(failed());
          return;
        }
        resolve(new Uint8Array(derivedKey));
      });
    } catch {
      reject(failed());
    }
  });
}
