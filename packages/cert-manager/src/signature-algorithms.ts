import { sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { derNull, derOid, derSequence } from "./der.js";
import { rsaPublicIntegersOf } from "./rsa-public-integers.js";

export interface SignatureAlgorithm {
  /** The DER of the whole AlgorithmIdentifier. */
  identifier: Uint8Array;
  /** `null` where the key signs the bytes themselves. */
  hash: "sha256" | "sha384" | "sha512" | null;
}

/*
 * An RSA identifier carries an explicit NULL (RFC 4055 section 5); an ECDSA one
 * (RFC 5758 section 3.2) and an ML-DSA one (RFC 9881 section 2) carry no
 * parameters at all.
 */
const rsaIdentifier = (oid: string): Uint8Array => derSequence([derOid(oid), derNull()]);
const bareIdentifier = (oid: string): Uint8Array => derSequence([derOid(oid)]);

const MAX_RSA_BITS_WITH_SHA256 = 2048;

const RSA_WITH_SHA256: SignatureAlgorithm = {
  identifier: rsaIdentifier("1.2.840.113549.1.1.11"),
  hash: "sha256",
};
const RSA_WITH_SHA384: SignatureAlgorithm = {
  identifier: rsaIdentifier("1.2.840.113549.1.1.12"),
  hash: "sha384",
};

const ECDSA_BY_CURVE: ReadonlyMap<string, SignatureAlgorithm> = new Map([
  ["prime256v1", { identifier: bareIdentifier("1.2.840.10045.4.3.2"), hash: "sha256" }],
  ["secp384r1", { identifier: bareIdentifier("1.2.840.10045.4.3.3"), hash: "sha384" }],
  ["secp521r1", { identifier: bareIdentifier("1.2.840.10045.4.3.4"), hash: "sha512" }],
]);

const ML_DSA_BY_KEY_TYPE: ReadonlyMap<string, SignatureAlgorithm> = new Map([
  ["ml-dsa-44", { identifier: bareIdentifier("2.16.840.1.101.3.4.3.17"), hash: null }],
  ["ml-dsa-65", { identifier: bareIdentifier("2.16.840.1.101.3.4.3.18"), hash: null }],
  ["ml-dsa-87", { identifier: bareIdentifier("2.16.840.1.101.3.4.3.19"), hash: null }],
]);

export function signatureAlgorithmFor(key: KeyObject): SignatureAlgorithm | undefined {
  const type = key.asymmetricKeyType ?? "";
  if (type === "rsa") {
    const isLonger = rsaPublicIntegersOf(key).n.length * 8 > MAX_RSA_BITS_WITH_SHA256;
    return isLonger ? RSA_WITH_SHA384 : RSA_WITH_SHA256;
  }
  if (type === "ec") return ECDSA_BY_CURVE.get(key.asymmetricKeyDetails?.namedCurve ?? "");
  return ML_DSA_BY_KEY_TYPE.get(type);
}

export function signWith(
  key: KeyObject,
  algorithm: SignatureAlgorithm,
  bytes: Uint8Array,
): Uint8Array {
  return new Uint8Array(sign(algorithm.hash, bytes, key));
}
