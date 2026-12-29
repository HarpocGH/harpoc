import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { derChildren } from "@harpoc/shared";
import type { DerTlv } from "@harpoc/shared";

/**
 * The modulus and the exponent of an RSA private key, each at its shortest, from its
 * SubjectPublicKeyInfo. Ask such a key for no details and no JWK: on Node 24.22.3 the details of an
 * exponent of thousands of bytes, and the JWK of a modulus over 16384 bits, leave an OpenSSL error
 * behind, for which the next key's import, a sound one's too, is refused.
 */
export function rsaPublicIntegersOf(privateKey: KeyObject): { n: Buffer; e: Buffer } {
  const der = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const [, bits] = derChildren(der, 0) as [DerTlv, DerTlv];
  const [n, e] = derChildren(der, bits.contentStart + 1) as [DerTlv, DerTlv];
  const magnitude = ({ contentStart, end }: DerTlv): Buffer =>
    der.subarray(der[contentStart] === 0 ? contentStart + 1 : contentStart, end);
  return { n: magnitude(n), e: magnitude(e) };
}
