import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { VaultError, vaultText } from "@harpoc/shared";
import { spkiPublicPart } from "../../crypto/pkcs8.js";
import { spkiDerOf } from "../../crypto/public-key.js";
import { writeString } from "./ssh-wire.js";

/**
 * The hybrid SSH key of draft-ietf-sshm-composite-sigs-04: an ML-DSA-44 and an Ed25519 key, each
 * of which signs. The section numbers in this file are that draft's.
 */
export const COMPOSITE_KEY_TYPE = "ssh-mldsa44-ed25519";

/** `Prefix` and `Label` (§ 4.2.2, § 4.2.2.1). The label is the ML-DSA-44 half's context too. */
const MESSAGE_PREFIX = Buffer.from("CompositeAlgorithmSignatures2025");
const LABEL = Buffer.from("COMPSIG-MLDSA44-Ed25519-SHA512");
/** `len(ctx) || ctx`: SSH's context is the empty string (§ 4.2.1). */
const EMPTY_CONTEXT = Buffer.from([0]);

export const ML_DSA_44_PUBLIC_BYTES = 1312;
export const ED25519_PUBLIC_BYTES = 32;
const ML_DSA_44_SIGNATURE_BYTES = 2420;
const ED25519_SIGNATURE_BYTES = 64;

/** The fixed head of a private key's PKCS#8 DER, its 32-byte seed after it: RFC 9881 § 6 (the seed alone) and RFC 8410 § 7. */
const ML_DSA_44_PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031104228020", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
export const SEED_BYTES = 32;

export interface CompositePrivateKey {
  mlDsa: KeyObject;
  ed25519: KeyObject;
  /** The ML-DSA-44 public key and the Ed25519 one behind it (§ 4.1.1.1), as the two seeds give them. */
  publicPart: Buffer;
}

/** `M'` (§ 4.2.2), which both halves sign. */
export function compositeMessage(data: Buffer): Buffer {
  const hash = createHash("sha512").update(data).digest();
  return Buffer.concat([MESSAGE_PREFIX, LABEL, EMPTY_CONTEXT, hash]);
}

/** The key of `seeds`, the ML-DSA-44 seed with the Ed25519 one behind it (§ 4.1.1.2); each copy of one goes into `copies`. */
export function compositeFromSeeds(seeds: Buffer, copies: Buffer[]): CompositePrivateKey {
  if (seeds.length !== 2 * SEED_BYTES) throw malformedKey();
  const mlDsa = mlDsaKeyOfSeed(seeds.subarray(0, SEED_BYTES), copies);
  const ed25519 = ed25519KeyOfSeed(seeds.subarray(SEED_BYTES), copies);
  return { mlDsa, ed25519, publicPart: Buffer.concat([mlDsa, ed25519].map(publicBytesOf)) };
}

function mlDsaKeyOfSeed(seed: Buffer, copies: Buffer[]): KeyObject {
  try {
    return keyOfSeed(ML_DSA_44_PKCS8_PREFIX, seed, copies);
  } catch (err) {
    if (err instanceof VaultError) throw err;
    throw VaultError.sshAgentFailed(vaultText`this Node.js offers no ML-DSA-44`);
  }
}

export function ed25519KeyOfSeed(seed: Buffer, copies: Buffer[]): KeyObject {
  return keyOfSeed(ED25519_PKCS8_PREFIX, seed, copies);
}

/** The DER that holds the seed goes into `copies` before the seed goes into it. */
function keyOfSeed(prefix: Buffer, seed: Buffer, copies: Buffer[]): KeyObject {
  if (seed.length !== SEED_BYTES) throw malformedKey();
  const der = Buffer.alloc(prefix.length + seed.length);
  copies.push(der);
  prefix.copy(der);
  seed.copy(der, prefix.length);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function malformedKey(): VaultError {
  return VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
}

function publicBytesOf(key: KeyObject): Buffer {
  return spkiPublicPart(spkiDerOf(key));
}

/** The SSH public-key blob (§ 4.1.3). */
export function compositePublicKeyBlob(publicPart: Buffer): Buffer {
  return Buffer.concat([writeString(COMPOSITE_KEY_TYPE), writeString(publicPart)]);
}

/** The ML-DSA-44 signature with the Ed25519 one behind it (§ 4.2.2.1). */
export function signComposite(key: CompositePrivateKey, data: Buffer): Buffer {
  const message = compositeMessage(data);
  return Buffer.concat([
    cryptoSign(null, message, { key: key.mlDsa, context: LABEL }),
    cryptoSign(null, message, key.ed25519),
  ]);
}

/** Whether both halves of `signature` verify over `data` (§ 4.2.2.4.1). */
export function verifyComposite(publicPart: Buffer, signature: Buffer, data: Buffer): boolean {
  if (publicPart.length !== ML_DSA_44_PUBLIC_BYTES + ED25519_PUBLIC_BYTES) return false;
  if (signature.length !== ML_DSA_44_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES) return false;
  const pub = publicPart.subarray(0, ML_DSA_44_PUBLIC_BYTES).toString("base64url");
  const x = publicPart.subarray(ML_DSA_44_PUBLIC_BYTES).toString("base64url");
  const mlDsa = publicKeyOf({ kty: "AKP", alg: "ML-DSA-44", pub });
  const ed25519 = publicKeyOf({ kty: "OKP", crv: "Ed25519", x });

  const message = compositeMessage(data);
  const mlDsaSignature = signature.subarray(0, ML_DSA_44_SIGNATURE_BYTES);
  const ed25519Signature = signature.subarray(ML_DSA_44_SIGNATURE_BYTES);
  return (
    cryptoVerify(null, message, { key: mlDsa, context: LABEL }, mlDsaSignature) &&
    cryptoVerify(null, message, ed25519, ed25519Signature)
  );
}

function publicKeyOf(jwk: Record<string, string>): KeyObject {
  return createPublicKey({ key: jwk, format: "jwk" });
}
