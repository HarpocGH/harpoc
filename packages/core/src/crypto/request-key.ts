import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { requestPemBody, requestPublicKeyInfo, VaultError } from "@harpoc/shared";

/**
 * The public key of the first PKCS#10 request in a PEM text, `undefined` where the text holds none
 * or a key node cannot read. The request's signature is not verified.
 */
export function requestPublicKey(requestPem: string): KeyObject | undefined {
  const base64 = requestPemBody(requestPem);
  if (base64 === undefined) return undefined;
  const keyInfo = requestPublicKeyInfo(Buffer.from(base64, "base64"));
  if (keyInfo === undefined) return undefined;
  try {
    return createPublicKey({ key: Buffer.from(keyInfo), format: "der", type: "spki" });
  } catch {
    return undefined;
  }
}

const publicKeyDer = (key: KeyObject): Buffer => key.export({ type: "spki", format: "der" });

/** The request's own signature is not judged. */
export function assertRequestOfKey(requestPem: string, privateKey: KeyObject): void {
  const requestKey = requestPublicKey(requestPem);
  if (requestKey === undefined) {
    throw VaultError.certInvalid("certificate request PEM is not parseable");
  }
  // Not KeyObject.equals: between two key types it leaves an OpenSSL error queued, which a later
  // createPrivateKey of a good key can throw.
  if (!publicKeyDer(requestKey).equals(publicKeyDer(createPublicKey(privateKey)))) {
    throw VaultError.certPrivateKeyMismatch("certificate request");
  }
}
