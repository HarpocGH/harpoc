import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { requestPemBody, requestPublicKeyInfo, VaultError } from "@harpoc/shared";
import { spkiDerOf } from "./public-key.js";

/**
 * The public key of the first PKCS#10 request in a PEM text, `undefined` where the text holds none
 * or a key node cannot read or cannot write. The request's signature is not verified.
 */
export function requestPublicKey(requestPem: string): KeyObject | undefined {
  const base64 = requestPemBody(requestPem);
  if (base64 === undefined) return undefined;
  const keyInfo = requestPublicKeyInfo(Buffer.from(base64, "base64"));
  if (keyInfo === undefined) return undefined;
  try {
    const key = createPublicKey({ key: Buffer.from(keyInfo), format: "der", type: "spki" });
    // Node reads a key whose point is the one at infinity, which can be compared with no other.
    spkiDerOf(key);
    return key;
  } catch {
    return undefined;
  }
}

/** The request's own signature is not judged. */
export function assertRequestOfKey(requestPem: string, privateKey: KeyObject): void {
  const requestKey = requestPublicKey(requestPem);
  if (requestKey === undefined) {
    throw VaultError.certInvalid("certificate request PEM is not parseable");
  }
  // Not KeyObject.equals: between two key types it leaves an OpenSSL error queued, which a later
  // createPrivateKey of a good key can throw.
  if (!spkiDerOf(requestKey).equals(spkiDerOf(privateKey))) {
    throw VaultError.certPrivateKeyMismatch("certificate request");
  }
}
