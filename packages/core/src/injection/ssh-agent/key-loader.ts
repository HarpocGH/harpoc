import {
  createECDH,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { MAX_PEM_TEXT_BYTES, VaultError, num, token, vaultText } from "@harpoc/shared";
import { MAX_KEY_BYTES, takePemKey } from "../../crypto/pem-key.js";
import { isOverPemTextCap } from "../../crypto/pem-text.js";
import {
  bitsOf,
  pkcs8EcScalar,
  pkcs8PublicPart,
  rsaPublicIntegers,
  spkiPublicPart,
  withPkcs8,
} from "../../crypto/pkcs8.js";
import type { PrivateKeyForm, RsaPublicPart } from "../../crypto/pkcs8.js";
import { ownBytes, withOwnBytes } from "../../crypto/plaintext.js";
import { spkiDerOf, uncompressed } from "../../crypto/public-key.js";
import { wipeBuffer } from "../../crypto/random.js";
import {
  COMPOSITE_KEY_TYPE,
  compositeFromSeeds,
  compositePublicKeyBlob,
  ed25519KeyOfSeed,
  SEED_BYTES,
  signComposite,
} from "./composite-key.js";
import type { CompositePrivateKey } from "./composite-key.js";
import { hasEncryptedPemMarker } from "./key-detection.js";
import {
  COORDINATE_BYTES,
  SshReader,
  ecdsaPublicKeyBlob,
  ed25519PublicKeyBlob,
  encodeEcdsaSignature,
  encodeSignature,
  rsaPublicKeyBlob,
} from "./ssh-wire.js";

const OPENSSH_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END = "-----END OPENSSH PRIVATE KEY-----";
const OPENSSH_MAGIC = "openssh-key-v1\0";
/** The block of an unencrypted container, to which its private section is padded. */
const OPENSSH_BLOCK_BYTES = 8;

// RSA sign-request flags (OpenSSH PROTOCOL.agent).
const SSH_AGENT_RSA_SHA2_256 = 2;
const SSH_AGENT_RSA_SHA2_512 = 4;

interface EcParams {
  curve: string; // SSH curve id, e.g. "nistp256"
  nodeCurve: string;
  hash: string; // node digest, e.g. "sha256"
  size: number; // coordinate byte length
  // The range of a private scalar in OpenSSH (sshkey_ec_validate_private): of more than half the
  // order's bits, and below the order less one.
  leastScalar: Buffer;
  orderLessOne: Buffer;
}

const EC_BY_JWK_CRV: Record<string, EcParams> = {
  "P-256": {
    curve: "nistp256",
    nodeCurve: "prime256v1",
    hash: "sha256",
    size: COORDINATE_BYTES.nistp256,
    leastScalar: powerOfTwo(128, COORDINATE_BYTES.nistp256),
    orderLessOne: Buffer.from(
      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
      "hex",
    ),
  },
  "P-384": {
    curve: "nistp384",
    nodeCurve: "secp384r1",
    hash: "sha384",
    size: COORDINATE_BYTES.nistp384,
    leastScalar: powerOfTwo(192, COORDINATE_BYTES.nistp384),
    orderLessOne: Buffer.from(
      "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
      "hex",
    ),
  },
  "P-521": {
    curve: "nistp521",
    nodeCurve: "secp521r1",
    hash: "sha512",
    size: COORDINATE_BYTES.nistp521,
    leastScalar: powerOfTwo(260, COORDINATE_BYTES.nistp521),
    orderLessOne: Buffer.from(
      "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408",
      "hex",
    ),
  },
};

const EC_BY_NAMED_CURVE: Record<string, string> = {
  prime256v1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
};

/**
 * The key types that the loader does not take and that OpenSSH 9.5p2 (`ssh -Q key`), node,
 * OpenSSH 10.6p2 (the hybrid key's certificate) or the hybrid key's draft name.
 */
const KNOWN_UNSUPPORTED_KEY_TYPES: ReadonlySet<string> = new Set([
  "ssh-dss",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "ssh-ed25519-cert-v01@openssh.com",
  "sk-ssh-ed25519-cert-v01@openssh.com",
  "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
  "ssh-dss-cert-v01@openssh.com",
  "ssh-rsa-cert-v01@openssh.com",
  "ssh-mldsa44-ed25519-cert",
  "ssh-mldsa87-p384",
  "ed448",
  "x25519",
  "x448",
  "ml-dsa-44",
  "ml-dsa-65",
  "ml-dsa-87",
]);

const KNOWN_UNSUPPORTED_CURVES: ReadonlySet<string> = new Set(["secp256k1"]);

const ED25519_PRIVATE_FIELD_BYTES = 64;

/** OpenSSH's SSH_RSA_MINIMUM_MODULUS_SIZE. */
const RSA_MINIMUM_BITS = 1024;

/** OpenSSL's OPENSSL_RSA_MAX_MODULUS_BITS, OPENSSL_RSA_SMALL_MODULUS_BITS and OPENSSL_RSA_MAX_PUBEXP_BITS. */
const RSA_MAXIMUM_BITS = 16384;
const RSA_ANY_EXPONENT_BITS = 3072;
const RSA_LIMITED_EXPONENT_BITS = 64;

const SERVED_KEY_TYPES: ReadonlySet<string> = new Set(["rsa", "ec", "ed25519"]);

const PROBE_MESSAGE = Buffer.from("harpoc: a stored PEM key and the public part it names");

/** A private key ready to serve: its SSH public-key blob and a signer. */
export interface LoadedKey {
  publicKeyBlob: Buffer;
  /** Sign `data` honoring the agent sign-request flags; returns an SSH signature blob. */
  sign(data: Buffer, flags: number): Buffer;
}

/**
 * Parse an unencrypted SSH private key (traditional PEM or the OpenSSH
 * `openssh-key-v1` container) into a node:crypto KeyObject and derive its SSH
 * public-key blob. All key math and signing are node:crypto; only the OpenSSH
 * container is walked by hand, and only to reach a form the platform ingests:
 * the PKCS#8 DER of an ed25519 key or of each half of a hybrid one, an RSA or EC
 * key's JWK. A PEM text's key is made of the DER of its block, and served where
 * node reads the same key from the text. That text and every DER reach node as
 * bytes of the loader's own, zeroed once the key is built, never as a string,
 * which its import copies into its shared pool. No third-party crypto, and no
 * secret material in any thrown message. In either form a key is refused whose
 * public part is another key's, and one outside OpenSSH's own bounds. A text over
 * the cap is refused before anything reads it, a trim among that.
 */
export function loadPrivateKey(pem: string): LoadedKey {
  if (isOverPemTextCap(pem)) {
    throw VaultError.sshAgentFailed(
      vaultText`private key text is over ${num(MAX_PEM_TEXT_BYTES)} bytes`,
    );
  }
  const trimmed = pem.trim();
  return trimmed.includes("BEGIN OPENSSH PRIVATE KEY") ? loadOpenssh(trimmed) : loadPem(trimmed);
}

function loadedKeyOf(key: KeyObject): LoadedKey {
  return { publicKeyBlob: publicKeyBlobFor(key), sign: signerFor(key) };
}

function loadedCompositeOf(key: CompositePrivateKey): LoadedKey {
  return {
    publicKeyBlob: compositePublicKeyBlob(key.publicPart),
    sign: (data) => encodeSignature(COMPOSITE_KEY_TYPE, signComposite(key, data)),
  };
}

/** The type's name, as its public-key blob begins with it. */
export function keyTypeOf(key: LoadedKey): string {
  return new SshReader(key.publicKeyBlob).readCString();
}

/**
 * authorized_keys-style public line ("<algo> <base64-blob> <comment>") for a
 * loaded key. Written to disk as the ssh IdentityFile: under IdentitiesOnly=yes
 * ssh offers only identities backed by a configured file — an agent-only key is
 * never attempted — and with the private half absent locally ssh obtains the
 * signature from the agent (ssh_config(5), IdentityFile).
 */
export function opensshPublicKeyLine(key: LoadedKey, comment: string): string {
  return `${keyTypeOf(key)} ${key.publicKeyBlob.toString("base64")} ${comment}`;
}

function loadPem(pem: string): LoadedKey {
  if (hasEncryptedPemMarker(pem)) {
    throw VaultError.sshAgentFailed(
      vaultText`stored key is encrypted; re-import it with \`harpoc secret set --from-file\` so the vault can decrypt it at import`,
    );
  }
  try {
    const loaded = withOwnBytes(pem, "utf8", loadFirstKey);
    if (loaded !== undefined) return loaded;
  } catch (err) {
    if (err instanceof VaultError) throw err;
  }
  throw malformedPemKey();
}

function loadFirstKey(pem: Buffer): LoadedKey | undefined {
  return takePemKey(pem, capOf, (key, { der, form }) =>
    loadJudged(key, form.type === "pkcs8" ? pkcs8PublicPart(der) : undefined),
  );
}

function capOf({ of }: PrivateKeyForm): number {
  if (!SERVED_KEY_TYPES.has(of)) throw unsupportedKeyType(of);
  return MAX_KEY_BYTES;
}

/** `behindKey` is the public part that a PKCS#8 carries behind its key. */
function loadJudged(key: KeyObject, behindKey: Buffer | undefined): LoadedKey {
  if (key.asymmetricKeyType === "ec") assertPemScalar(key);
  const loaded = loadedKeyOf(key);
  if (key.asymmetricKeyType === "rsa") assertOpensslVerifies(rsaPublicPart(key));
  const namesItsKey =
    (key.asymmetricKeyType === "ed25519" || publicPartVerifies(key)) &&
    (behindKey === undefined || isPublicPartOf(key, behindKey));
  if (!namesItsKey) {
    throw VaultError.sshAgentFailed(
      vaultText`malformed private key: its public part is another key's`,
    );
  }
  return loaded;
}

function malformedPemKey(): VaultError {
  return VaultError.sshAgentFailed(vaultText`unsupported or malformed private key`);
}

/** Asks a PEM's EC key for its curve's name behind its DER alone; {@link withPkcs8} says why. */
function assertPemScalar(key: KeyObject): void {
  const inRange = withPkcs8(key, (der) => isScalarInRange(ecParamsOf(key), pkcs8EcScalar(der)));
  if (!inRange) throw malformedPemKey();
}

function isScalarInRange(ec: EcParams, scalar: Buffer): boolean {
  return (
    scalar.length === ec.size &&
    scalar.compare(ec.leastScalar) >= 0 &&
    scalar.compare(ec.orderLessOne) < 0
  );
}

/**
 * OpenSSL signs with an RSA key of a long exponent on a large modulus, or of one not below its
 * modulus, and verifies no signature of it (`rsa_ossl_public_decrypt`), so {@link publicPartVerifies}
 * would tell such a key, its own part or not, as another key's; the second kind it signs with at a
 * cost that grows with the exponent.
 */
function assertOpensslVerifies({ n, e }: RsaPublicPart): void {
  if (e.length > n.length || (e.length === n.length && e.compare(n) >= 0)) throw malformedPemKey();
  if (bitsOf(n) > RSA_ANY_EXPONENT_BITS && bitsOf(e) > RSA_LIMITED_EXPONENT_BITS) {
    throw VaultError.sshAgentFailed(
      vaultText`unsupported RSA key: its public exponent is over ${num(RSA_LIMITED_EXPONENT_BITS)} bits on a modulus over ${num(RSA_ANY_EXPONENT_BITS)} bits`,
    );
  }
}

/**
 * Node builds an RSA or EC key as the file names it. Held by a signature, since comparing the parts
 * would copy the private one out of `key`.
 */
function publicPartVerifies(key: KeyObject): boolean {
  const signature = cryptoSign("sha256", PROBE_MESSAGE, key);
  return cryptoVerify("sha256", PROBE_MESSAGE, createPublicKey(key), signature);
}

/** An EC point can stand behind the key in another form than the key's own copy of it. */
function isPublicPartOf(key: KeyObject, part: Buffer): boolean {
  const own = spkiPublicPart(spkiDerOf(key));
  if (own.equals(part)) return true;
  if (key.asymmetricKeyType !== "ec") return false;
  const { nodeCurve } = ecParamsOf(key);
  return uncompressed(own, nodeCurve).equals(uncompressed(part, nodeCurve));
}

function unsupportedKeyType(name: unknown): VaultError {
  return VaultError.sshAgentFailed(
    typeof name === "string" && KNOWN_UNSUPPORTED_KEY_TYPES.has(name)
      ? vaultText`unsupported key type: ${token(name, KNOWN_UNSUPPORTED_KEY_TYPES)}`
      : vaultText`unsupported key type`,
  );
}

function unsupportedCurve(name: unknown): VaultError {
  return VaultError.sshAgentFailed(
    typeof name === "string" && KNOWN_UNSUPPORTED_CURVES.has(name)
      ? vaultText`unsupported ECDSA curve: ${token(name, KNOWN_UNSUPPORTED_CURVES)}`
      : vaultText`unsupported ECDSA curve`,
  );
}

// --- OpenSSH container → PKCS#8 DER or JWK → KeyObject ----------------------

/**
 * The base64 body of an OpenSSH container, its armor and white space stripped. What stands behind
 * the END line is no part of it, as for OpenSSH: decoded, it would stand behind the private section.
 */
function opensshBody(pem: string): string {
  const end = pem.indexOf(OPENSSH_END, pem.indexOf(OPENSSH_BEGIN));
  return (end === -1 ? pem : pem.slice(0, end)).replace(OPENSSH_BEGIN, "").replace(/\s+/g, "");
}

/**
 * Verify the magic of a decoded container and position a reader at the cipher name. The reader's
 * fields are views of `raw`, which its caller decodes through `withOwnBytes` and so zeroes.
 */
function openOpensshContainer(raw: Buffer): SshReader {
  const magic = raw.subarray(0, OPENSSH_MAGIC.length).toString("binary");
  if (magic !== OPENSSH_MAGIC) {
    throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key (bad magic)`);
  }

  return new SshReader(raw.subarray(OPENSSH_MAGIC.length));
}

/** Cipher name of an OpenSSH-container key ("none" = unencrypted). */
export function opensshKeyCipher(pem: string): string {
  return withOwnBytes(opensshBody(pem), "base64", (raw) => openOpensshContainer(raw).readCString());
}

function loadOpenssh(pem: string): LoadedKey {
  const copies: Buffer[] = [];
  try {
    return withOwnBytes(opensshBody(pem), "base64", (raw) => {
      const r = openOpensshContainer(raw);
      const cipher = r.readCString();
      const kdf = r.readCString();
      r.readString(); // kdfoptions
      const nkeys = r.readUint32();

      if (cipher !== "none") {
        throw VaultError.sshAgentFailed(
          vaultText`encrypted private keys are not supported; on a copy of the key file, convert with \`ssh-keygen -p -m PKCS8 -f <copy>\` (RSA, ECDSA, and Ed25519 with OpenSSH 10.3 or later; give the passphrase again as the new one) or, where an Ed25519 key stays in OpenSSH's format and for ssh-mldsa44-ed25519, strip the passphrase with \`ssh-keygen -p -f <copy>\` and an empty new one at its prompt, which leaves the key in clear in the copy, then re-import the copy via \`harpoc secret set --from-file\` and delete it — the vault stores the key under its own encryption`,
        );
      }
      if (nkeys !== 1) {
        throw VaultError.sshAgentFailed(
          vaultText`OpenSSH keys with multiple identities are not supported`,
        );
      }

      const publicBlob = r.readString();
      const section = r.readString();
      if (
        !/^none\0?$/.test(kdf) ||
        section.length % OPENSSH_BLOCK_BYTES !== 0 ||
        r.remaining !== 0
      ) {
        throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
      }
      const priv = new SshReader(section);

      const check1 = priv.readUint32();
      const check2 = priv.readUint32();
      if (check1 !== check2) {
        throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key (check mismatch)`);
      }

      const keyType = priv.readCString();
      return keyType === COMPOSITE_KEY_TYPE
        ? loadedCompositeOf(compositeFromOpenssh(priv, copies, publicBlob))
        : loadedKeyOf(privateKeyFromOpenssh(keyType, priv, copies, publicBlob));
    });
  } catch (err) {
    if (err instanceof VaultError) throw err;
    throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
  } finally {
    for (const copy of copies) wipeBuffer(copy);
  }
}

/**
 * The hybrid key `r` reads, refused where the container's public section (`publicBlob`) or the
 * private section's public field is not the public part its two seeds give. OpenSSH holds the two
 * against each other alone and derives neither from the seeds (`ssh-mldsa-eddsa.c` and
 * `sshkey_parse_private2` at 10.6p2).
 */
function compositeFromOpenssh(
  r: SshReader,
  copies: Buffer[],
  publicBlob: Buffer,
): CompositePrivateKey {
  const publicField = r.readString();
  const seeds = r.readString();
  readContainerEnd(r);
  const key = compositeFromSeeds(seeds, copies);
  if (
    !key.publicPart.equals(publicField) ||
    !compositePublicKeyBlob(key.publicPart).equals(publicBlob)
  ) {
    throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
  }
  return key;
}

/**
 * The private key `r` reads; each private part it copies out of the container goes into `copies`.
 * The container's public section (`publicBlob`) and the private section's public copy are held
 * against the public part the private one gives. An ed25519 key's DER carries its seed alone, so
 * the key it builds answers that part. An RSA or EC key's JWK carries the container's copy beside
 * the private part, and a node whose import does not hold the pair builds a key that answers the
 * copy, so {@link privateJwkFromOpenssh} derives the part itself before the JWK is built.
 */
function privateKeyFromOpenssh(
  keyType: string,
  r: SshReader,
  copies: Buffer[],
  publicBlob: Buffer,
): KeyObject {
  if (keyType === "ssh-ed25519") {
    const publicField = r.readString(); // 32-byte A
    const priv = r.readString(); // 64 bytes = seed(32) ‖ A(32)
    if (
      priv.length !== ED25519_PRIVATE_FIELD_BYTES ||
      !priv.subarray(SEED_BYTES).equals(publicField)
    ) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    readContainerEnd(r);
    const key = ed25519KeyOfSeed(priv.subarray(0, SEED_BYTES), copies);
    const built = publicKeyBlobFor(key);
    if (!built.equals(publicBlob) || !built.equals(ed25519PublicKeyBlob(publicField))) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    return key;
  }
  return createPrivateKey({
    key: privateJwkFromOpenssh(keyType, r, copies, publicBlob),
    format: "jwk",
  });
}

/**
 * What stands behind a key's fields, held as OpenSSH holds it (`sshkey_parse_private2`): a comment,
 * which a NUL can only end, and a padding of bytes that count from 1.
 */
function readContainerEnd(r: SshReader): void {
  const comment = r.readString();
  const nul = comment.indexOf(0);
  let holds = nul === -1 || nul === comment.length - 1;
  for (let count = 1; r.remaining > 0; count += 1) {
    if (r.readByte() !== (count & 0xff)) holds = false;
  }
  if (!holds) throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
}

/**
 * The private JWK of the RSA or EC key `r` reads, refused where `publicBlob` or the private
 * section's public copy is not the public part its private part gives; each private part it copies
 * out of the container goes into `copies`. An RSA key's `e` is held as well as its `n`: a node
 * that takes a foreign `e` builds a key whose signatures do not verify under the key it offers. Its
 * `d` is held to its modulus's length here, since not every node's import of a JWK does so.
 *
 * Its coefficient is worked out of its primes, as the two remainders are, and the container's own is
 * not looked at: by a wrong one OpenSSL signs anew with `d`, for five times as long, and by one longer
 * than its prime it can fail to sign at all.
 */
function privateJwkFromOpenssh(
  keyType: string,
  r: SshReader,
  copies: Buffer[],
  publicBlob: Buffer,
): Record<string, string> {
  if (keyType === "ssh-rsa") {
    const n = r.readMpint();
    const e = r.readMpint();
    const d = r.readMpint();
    r.readMpint();
    const p = r.readMpint();
    const q = r.readMpint();
    readContainerEnd(r);
    const dBig = toBig(d);
    const pBig = toBig(p);
    const qBig = toBig(q);
    const dp = bigToBuf(dBig % (pBig - 1n));
    copies.push(dp);
    const dq = bigToBuf(dBig % (qBig - 1n));
    copies.push(dq);
    const ed = toBig(e) * dBig;
    if (
      bitsOf(d) > bitsOf(n) ||
      pBig * qBig !== toBig(n) ||
      (ed - 1n) % (pBig - 1n) !== 0n ||
      (ed - 1n) % (qBig - 1n) !== 0n ||
      !rsaPublicKeyBlob(e, n).equals(publicBlob)
    ) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    assertRsaSize(bitsOf(n));
    assertOpensslVerifies({ n, e });
    const iqmp = bigToBuf(inverse(qBig, pBig));
    copies.push(iqmp);
    return {
      kty: "RSA",
      n: b64url(n),
      e: b64url(e),
      d: b64url(d),
      p: b64url(p),
      q: b64url(q),
      dp: b64url(dp),
      dq: b64url(dq),
      qi: b64url(iqmp),
    };
  }

  if (keyType.startsWith("ecdsa-sha2-")) {
    const curveId = r.readCString(); // "nistp256" etc.
    const point = r.readString(); // 0x04 ‖ x ‖ y
    const d = r.readMpint();
    const jwkCrv = Object.keys(EC_BY_JWK_CRV).find((c) => EC_BY_JWK_CRV[c]?.curve === curveId);
    const ec = jwkCrv ? EC_BY_JWK_CRV[jwkCrv] : undefined;
    if (!jwkCrv || !ec) throw unsupportedCurve(curveId);
    if (keyType.replace(/\0$/, "") !== `ecdsa-sha2-${curveId}`) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    if (point[0] !== 0x04) {
      throw VaultError.sshAgentFailed(
        vaultText`unsupported ECDSA point encoding (not uncompressed)`,
      );
    }
    readContainerEnd(r);
    const coord = ec.size;
    const scalar = padScalar(d, coord, copies);
    if (!isScalarInRange(ec, scalar)) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    const derived = pointOf(ec.nodeCurve, scalar);
    if (!derived.equals(point) || !ecdsaPublicKeyBlob(curveId, derived).equals(publicBlob)) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    return {
      kty: "EC",
      crv: jwkCrv,
      x: b64url(point.subarray(1, 1 + coord)),
      y: b64url(point.subarray(1 + coord, 1 + 2 * coord)),
      d: b64url(scalar),
    };
  }

  throw unsupportedKeyType(keyType);
}

// --- Public-key blob + signer from a KeyObject ------------------------------

function publicKeyBlobFor(key: KeyObject): Buffer {
  if (key.asymmetricKeyType === "ed25519") {
    return ed25519PublicKeyBlob(fromB64url(publicJwk(key).x as string));
  }
  if (key.asymmetricKeyType === "rsa") {
    const { n, e } = rsaPublicPart(key);
    assertRsaSize(bitsOf(n));
    return rsaPublicKeyBlob(e, n);
  }
  if (key.asymmetricKeyType === "ec") {
    const jwk = publicJwk(key);
    const ec = EC_BY_JWK_CRV[jwk.crv as string];
    if (!ec) throw unsupportedCurve(jwk.crv);
    const x = leftPad(fromB64url(jwk.x as string), ec.size);
    const y = leftPad(fromB64url(jwk.y as string), ec.size);
    const point = Buffer.concat([Buffer.from([0x04]), x, y]);
    return ecdsaPublicKeyBlob(ec.curve, point);
  }
  throw unsupportedKeyType(key.asymmetricKeyType);
}

/** node refuses a JWK for a curve off its JWK set (brainpool, secp224r1). */
function publicJwk(key: KeyObject): Record<string, string> {
  try {
    return createPublicKey(key).export({ format: "jwk" }) as Record<string, string>;
  } catch {
    throw key.asymmetricKeyType === "ec"
      ? unsupportedCurve(key.asymmetricKeyDetails?.namedCurve)
      : VaultError.sshAgentFailed(vaultText`unsupported or malformed private key`);
  }
}

function signerFor(key: KeyObject): (data: Buffer, flags: number) => Buffer {
  if (key.asymmetricKeyType === "ed25519") {
    return (data) => encodeSignature("ssh-ed25519", cryptoSign(null, data, key));
  }

  if (key.asymmetricKeyType === "rsa") {
    return (data, flags) => {
      const useSha512 = (flags & SSH_AGENT_RSA_SHA2_512) !== 0;
      const useSha256 = (flags & SSH_AGENT_RSA_SHA2_256) !== 0;
      // The vault always drives a modern ssh, which sets a SHA-2 flag; default
      // to sha256 if none is set (legacy ssh-rsa/SHA-1 is intentionally unused).
      const [digest, formatId] = useSha512
        ? ["sha512", "rsa-sha2-512"]
        : useSha256
          ? ["sha256", "rsa-sha2-256"]
          : ["sha256", "rsa-sha2-256"];
      return encodeSignature(formatId, cryptoSign(digest, data, key));
    };
  }

  if (key.asymmetricKeyType === "ec") {
    const ec = ecParamsOf(key);
    return (data) => {
      const rs = cryptoSign(ec.hash, data, { key, dsaEncoding: "ieee-p1363" });
      return encodeEcdsaSignature(`ecdsa-sha2-${ec.curve}`, rs);
    };
  }

  throw unsupportedKeyType(key.asymmetricKeyType);
}

/**
 * OpenSSL verifies no signature of a longer modulus (`rsa_ossl_public_decrypt`); of a container
 * OpenSSH, and `readMpint` with it, reads no longer integer.
 */
function assertRsaSize(modulusBits: number): void {
  if (modulusBits < RSA_MINIMUM_BITS) {
    throw VaultError.sshAgentFailed(
      vaultText`unsupported RSA key: its modulus is under ${num(RSA_MINIMUM_BITS)} bits`,
    );
  }
  if (modulusBits > RSA_MAXIMUM_BITS) {
    throw VaultError.sshAgentFailed(
      vaultText`unsupported RSA key: its modulus is over ${num(RSA_MAXIMUM_BITS)} bits`,
    );
  }
}

/**
 * Not from the key's details, whose exponent node makes a bigint at a cost that grows with its
 * square, nor from its JWK: that of a modulus over 16384 bits leaves an error behind on Node
 * 24.22.3, for which the next key's import, a sound one's too, is refused.
 */
function rsaPublicPart(key: KeyObject): RsaPublicPart {
  return rsaPublicIntegers(spkiPublicPart(spkiDerOf(key)));
}

function ecParamsOf(key: KeyObject): EcParams {
  const named = key.asymmetricKeyDetails?.namedCurve ?? "";
  const jwkCrv = EC_BY_NAMED_CURVE[named];
  const ec = jwkCrv ? EC_BY_JWK_CRV[jwkCrv] : undefined;
  if (!ec) throw unsupportedCurve(named);
  return ec;
}

// --- small helpers ----------------------------------------------------------

function powerOfTwo(exponent: number, bytes: number): Buffer {
  const value = Buffer.alloc(bytes);
  value[bytes - 1 - (exponent >> 3)] = 1 << (exponent & 7);
  return value;
}

function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

function fromB64url(s: string): Buffer {
  return Buffer.from(s, "base64url");
}

function leftPad(buf: Buffer, len: number): Buffer {
  if (buf.length >= len) return buf.subarray(buf.length - len);
  return Buffer.concat([Buffer.alloc(len - buf.length), buf]);
}

/** The uncompressed point (0x04 ‖ x ‖ y) of `scalar` on the curve node names `curve`. */
function pointOf(curve: string, scalar: Buffer): Buffer {
  const ecdh = createECDH(curve);
  ecdh.setPrivateKey(scalar);
  return ecdh.getPublicKey();
}

/**
 * `scalar` at `len` bytes: itself where it is that long, else a padded copy of its own, put into
 * `copies`. A longer one is refused, as OpenSSH refuses it: its last bytes are another key's scalar.
 */
function padScalar(scalar: Buffer, len: number, copies: Buffer[]): Buffer {
  if (scalar.length > len) {
    throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
  }
  if (scalar.length === len) return scalar;
  const padded = Buffer.alloc(len);
  scalar.copy(padded, len - scalar.length);
  copies.push(padded);
  return padded;
}

function toBig(buf: Buffer): bigint {
  return buf.length ? BigInt(`0x${buf.toString("hex")}`) : 0n;
}

/** The number below `modulus` by which `value` is 1 modulo it; where the two share a factor there is none, and it is another below it. */
function inverse(value: bigint, modulus: bigint): bigint {
  let [rest, next] = [modulus, value % modulus];
  let [factor, nextFactor] = [0n, 1n];
  while (next !== 0n) {
    const quotient = rest / next;
    [rest, next] = [next, rest - quotient * next];
    [factor, nextFactor] = [nextFactor, factor - quotient * nextFactor];
  }
  return factor < 0n ? factor + modulus : factor;
}

function bigToBuf(x: bigint): Buffer {
  let hex = x.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  return ownBytes(hex, "hex");
}
