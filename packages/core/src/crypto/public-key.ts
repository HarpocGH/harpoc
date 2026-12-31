import { createPublicKey, ECDH, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { publicKeyDescriptorOf } from "@harpoc/shared";
import type { PublicKeyDescriptor } from "@harpoc/shared";
import { bitsOf, rsaPublicIntegers, spkiNamesCurve, spkiPublicPart, withPkcs8 } from "./pkcs8.js";

/**
 * The SubjectPublicKeyInfo of a public key, or of a private key's public part. Node's error where it
 * cannot write one is thrown as it is.
 */
export function spkiDerOf(key: KeyObject): Buffer {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  return publicKey.export({ type: "spki", format: "der" });
}

/**
 * An EC key's public part, in a key made anew of its SubjectPublicKeyInfo. Ask this of an EC key before
 * its details, a JWK or a signature in the raw form: on Node 24.19.0 the process ends at the first two
 * where OpenSSL cannot copy the key into its older form (`EVP_PKEY_get0_EC_KEY`), and at the third,
 * made or verified, for a point read as the one at infinity and for a key whose parameters, in full,
 * give a modulus that is no prime, and verified, on P-521 made too, for a scalar longer than the curve;
 * on 24.20.0 it can still end at a JWK. It throws for each key of which that can be.
 *
 * On a named curve the copy fails by two things alone, and both are tested here. By a scalar longer
 * than the curve, which the public key node makes of such a private one holds too: node does not write
 * the private one, and the key made anew holds no scalar. And by a point read as the one at infinity:
 * node does not write it, but does write the one it has computed itself, of a scalar of zero or a
 * multiple of the order, so the key made anew is written once more. Where the parameters stand in full
 * nothing says when the copy fails, so a key that has them is refused.
 */
export function ecPublicKeyOf(key: KeyObject): KeyObject {
  if (key.type === "private") withPkcs8(key, () => undefined);
  const spki = spkiDerOf(key);
  if (!spkiNamesCurve(spki)) throw new Error("ec: no named curve");
  const anew = createPublicKey({ key: spki, format: "der", type: "spki" });
  spkiDerOf(anew);
  return anew;
}

export function uncompressed(point: Buffer, curve: string): Buffer {
  return ECDH.convertKey(point, curve, undefined, undefined, "uncompressed") as Buffer;
}

/**
 * Whether two keys, public or private, have one public part. The SubjectPublicKeyInfo of one EC key
 * differs by the form its text gives the point in, so two of them are compared by curve and point; one
 * that {@link ecPublicKeyOf} refuses has no equal.
 *
 * Not KeyObject.equals: between two key types it leaves an OpenSSL error queued, which a later
 * createPrivateKey of a good key can throw.
 */
export function haveSamePublicPart(a: KeyObject, b: KeyObject): boolean {
  if (a.asymmetricKeyType !== "ec" || b.asymmetricKeyType !== "ec") {
    return spkiDerOf(a).equals(spkiDerOf(b));
  }
  let keys: KeyObject[];
  try {
    keys = [ecPublicKeyOf(a), ecPublicKeyOf(b)];
  } catch {
    return false;
  }
  const [curve, other] = keys.map((key) => key.asymmetricKeyDetails?.namedCurve);
  if (curve === undefined || curve !== other) return false;
  const [point, otherPoint] = keys.map((key) =>
    uncompressed(spkiPublicPart(spkiDerOf(key)), curve),
  ) as [Buffer, Buffer];
  return point.equals(otherPoint);
}

/**
 * What names a key, public or private, or a certificate's; `null` where node reads no key from the
 * certificate, and for a key node types as EC that {@link ecPublicKeyOf} refuses. Name no key of a
 * certificate or a text otherwise, a status aside, which asks {@link describeKeyOfUnnamedCurve} next.
 *
 * An RSA key's size is read from its SubjectPublicKeyInfo: with its details node makes a bigint of its
 * exponent, at a cost that grows with the square of its length, and a long one can leave an OpenSSL
 * error behind on Node 24.22.3, for which the import of the next key is refused.
 */
export function describePublicKey(of: X509Certificate | KeyObject): PublicKeyDescriptor | null {
  try {
    const key = of instanceof X509Certificate ? of.publicKey : of;
    const type = key.asymmetricKeyType;
    if (type === "ec") return publicKeyDescriptorOf(ecPublicKeyOf(key));
    if (type === "rsa" || type === "rsa-pss") {
      return { type, bits: bitsOf(rsaPublicIntegers(spkiPublicPart(spkiDerOf(key))).n) };
    }
    return publicKeyDescriptorOf(key);
  } catch {
    return null;
  }
}

/**
 * An EC key whose parameters stand in full, by its type alone and told without node's details of it;
 * `null` for every other. For a status only: a site that needs a key it can compute on takes the `null`
 * of {@link describePublicKey} for a refusal.
 */
export function describeKeyOfUnnamedCurve(
  of: X509Certificate | KeyObject,
): PublicKeyDescriptor | null {
  try {
    const key = of instanceof X509Certificate ? of.publicKey : of;
    if (key.asymmetricKeyType !== "ec" || spkiNamesCurve(spkiDerOf(key))) return null;
    return { type: "ec" };
  } catch {
    return null;
  }
}
