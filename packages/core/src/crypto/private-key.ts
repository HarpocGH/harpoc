import type { KeyObject } from "node:crypto";
import {
  isComputedAtImport,
  MAX_COMPUTED_KEY_BYTES,
  MAX_KEY_BYTES,
  takePemKey,
} from "./pem-key.js";
import type { PrivateKeyForm } from "./pkcs8.js";
import { withOwnBytes } from "./plaintext.js";
import { ecPublicKeyOf } from "./public-key.js";

/**
 * The private key of a PEM text, `undefined` where the caller must refuse it: the text gives no key,
 * or an EC key whose scalar is longer than its curve or whose public point is the one at infinity
 * ({@link ecPublicKeyOf} says why).
 *
 * A key text that a caller gives or the store holds becomes a key here, an SSH key's in its loader,
 * and is asked nothing before that.
 */
export function privateKeyFromPem(pem: string | Buffer): KeyObject | undefined {
  try {
    return typeof pem === "string" ? withOwnBytes(pem, "utf8", keyOf) : keyOf(pem);
  } catch {
    return undefined;
  }
}

function keyOf(pem: Buffer): KeyObject | undefined {
  return takePemKey(pem, capOf, (key) => {
    if (key.asymmetricKeyType === "ec") ecPublicKeyOf(key);
    return key;
  });
}

function capOf(form: PrivateKeyForm): number {
  return isComputedAtImport(form) ? MAX_COMPUTED_KEY_BYTES : MAX_KEY_BYTES;
}
