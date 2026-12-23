import { createECDH, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { VaultError, token, vaultText } from "@harpoc/shared";
import { ownBytes, withOwnBytes } from "../../crypto/plaintext.js";
import { wipeBuffer } from "../../crypto/random.js";
import { hasEncryptedPemMarker } from "./key-detection.js";
import {
  SshReader,
  ecdsaPublicKeyBlob,
  ed25519PublicKeyBlob,
  encodeEcdsaSignature,
  encodeSignature,
  rsaPublicKeyBlob,
} from "./ssh-wire.js";

const OPENSSH_MAGIC = "openssh-key-v1\0";

// RSA sign-request flags (OpenSSH PROTOCOL.agent).
const SSH_AGENT_RSA_SHA2_256 = 2;
const SSH_AGENT_RSA_SHA2_512 = 4;

interface EcParams {
  curve: string; // SSH curve id, e.g. "nistp256"
  nodeCurve: string;
  hash: string; // node digest, e.g. "sha256"
  size: number; // coordinate byte length
}

const EC_BY_JWK_CRV: Record<string, EcParams> = {
  "P-256": { curve: "nistp256", nodeCurve: "prime256v1", hash: "sha256", size: 32 },
  "P-384": { curve: "nistp384", nodeCurve: "secp384r1", hash: "sha384", size: 48 },
  "P-521": { curve: "nistp521", nodeCurve: "secp521r1", hash: "sha512", size: 66 },
};

const EC_BY_NAMED_CURVE: Record<string, string> = {
  prime256v1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
};

/** The key types OpenSSH 9.5p2 (`ssh -Q key`) and node name that the loader does not take. */
const KNOWN_UNSUPPORTED_KEY_TYPES: ReadonlySet<string> = new Set([
  "ssh-dss",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "ssh-ed25519-cert-v01@openssh.com",
  "sk-ssh-ed25519-cert-v01@openssh.com",
  "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
  "ssh-dss-cert-v01@openssh.com",
  "ssh-rsa-cert-v01@openssh.com",
  "ed448",
  "x25519",
  "x448",
  "ml-dsa-44",
  "ml-dsa-65",
  "ml-dsa-87",
]);

const KNOWN_UNSUPPORTED_CURVES: ReadonlySet<string> = new Set(["secp256k1"]);

/** The fixed head of an Ed25519 private key's PKCS#8 DER (RFC 8410), its 32-byte seed after it. */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SEED_BYTES = 32;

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
 * an ed25519 key's PKCS#8 DER, an RSA or EC key's JWK. A PEM and that DER reach
 * node as bytes of the loader's own, zeroed once the key is built, never as a
 * string, which node's import copies into its shared pool. No third-party
 * crypto, and no secret material in any thrown message.
 */
export function loadPrivateKey(pem: string): LoadedKey {
  const trimmed = pem.trim();
  const keyObject = trimmed.includes("BEGIN OPENSSH PRIVATE KEY")
    ? keyObjectFromOpenssh(trimmed)
    : keyObjectFromPem(trimmed);

  const publicKeyBlob = publicKeyBlobFor(keyObject);
  return { publicKeyBlob, sign: signerFor(keyObject) };
}

/**
 * authorized_keys-style public line ("<algo> <base64-blob> <comment>") for a
 * loaded key. Written to disk as the ssh IdentityFile: under IdentitiesOnly=yes
 * ssh offers only identities backed by a configured file — an agent-only key is
 * never attempted — and with the private half absent locally ssh obtains the
 * signature from the agent (ssh_config(5), IdentityFile).
 */
export function opensshPublicKeyLine(key: LoadedKey, comment: string): string {
  const algo = new SshReader(key.publicKeyBlob).readCString();
  return `${algo} ${key.publicKeyBlob.toString("base64")} ${comment}`;
}

function keyObjectFromPem(pem: string): KeyObject {
  if (hasEncryptedPemMarker(pem)) {
    throw VaultError.sshAgentFailed(
      vaultText`stored key is encrypted; re-import it with \`harpoc secret set --from-file\` so the vault can decrypt it at import`,
    );
  }
  try {
    return withOwnBytes(pem, "utf8", (bytes) => createPrivateKey({ key: bytes, format: "pem" }));
  } catch {
    throw VaultError.sshAgentFailed(vaultText`unsupported or malformed private key`);
  }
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

/** The base64 body of an OpenSSH container, its armor and white space stripped. */
function opensshBody(pem: string): string {
  return pem
    .replace(/-----BEGIN OPENSSH PRIVATE KEY-----/, "")
    .replace(/-----END OPENSSH PRIVATE KEY-----/, "")
    .replace(/\s+/g, "");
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

function keyObjectFromOpenssh(pem: string): KeyObject {
  const copies: Buffer[] = [];
  try {
    return withOwnBytes(opensshBody(pem), "base64", (raw) => {
      const r = openOpensshContainer(raw);
      const cipher = r.readCString();
      r.readString(); // kdfname
      r.readString(); // kdfoptions
      const nkeys = r.readUint32();

      if (cipher !== "none") {
        throw VaultError.sshAgentFailed(
          vaultText`encrypted private keys are not supported; convert with \`ssh-keygen -p -f <keyfile> -m PKCS8\` (RSA/ECDSA, passphrase kept) or strip the passphrase with \`ssh-keygen -p -f <keyfile> -N ''\` (ed25519), then re-import via \`harpoc secret set --from-file\` — the vault stores the key under its own encryption`,
        );
      }
      if (nkeys !== 1) {
        throw VaultError.sshAgentFailed(
          vaultText`OpenSSH keys with multiple identities are not supported`,
        );
      }

      const publicBlob = r.readString();
      const priv = new SshReader(r.readString());

      const check1 = priv.readUint32();
      const check2 = priv.readUint32();
      if (check1 !== check2) {
        throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key (check mismatch)`);
      }

      const keyType = priv.readCString();
      return privateKeyFromOpenssh(keyType, priv, copies, publicBlob);
    });
  } catch (err) {
    if (err instanceof VaultError) throw err;
    throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
  } finally {
    for (const copy of copies) wipeBuffer(copy);
  }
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
    if (priv.length < ED25519_SEED_BYTES) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
    const der = Buffer.alloc(ED25519_PKCS8_PREFIX.length + ED25519_SEED_BYTES);
    copies.push(der);
    ED25519_PKCS8_PREFIX.copy(der);
    priv.copy(der, ED25519_PKCS8_PREFIX.length, 0, ED25519_SEED_BYTES);
    const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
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
 * The private JWK of the RSA or EC key `r` reads, refused where `publicBlob` or the private
 * section's public copy is not the public part its private part gives; each private part it copies
 * out of the container goes into `copies`. An RSA key's `e` is held as well as its `n`: a node
 * that takes a foreign `e` builds a key whose signatures do not verify under the key it offers.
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
    const iqmp = r.readMpint();
    const p = r.readMpint();
    const q = r.readMpint();
    const dBig = toBig(d);
    const pBig = toBig(p);
    const qBig = toBig(q);
    const dp = bigToBuf(dBig % (pBig - 1n));
    copies.push(dp);
    const dq = bigToBuf(dBig % (qBig - 1n));
    copies.push(dq);
    const ed = toBig(e) * dBig;
    if (
      pBig * qBig !== toBig(n) ||
      (ed - 1n) % (pBig - 1n) !== 0n ||
      (ed - 1n) % (qBig - 1n) !== 0n ||
      !rsaPublicKeyBlob(e, n).equals(publicBlob)
    ) {
      throw VaultError.sshAgentFailed(vaultText`malformed OpenSSH private key`);
    }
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
    if (point[0] !== 0x04) {
      throw VaultError.sshAgentFailed(
        vaultText`unsupported ECDSA point encoding (not uncompressed)`,
      );
    }
    const coord = ec.size;
    const scalar = padScalar(d, coord, copies);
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
    const jwk = publicJwk(key);
    return rsaPublicKeyBlob(fromB64url(jwk.e as string), fromB64url(jwk.n as string));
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
    const named = key.asymmetricKeyDetails?.namedCurve ?? "";
    const jwkCrv = EC_BY_NAMED_CURVE[named];
    const ec = jwkCrv ? EC_BY_JWK_CRV[jwkCrv] : undefined;
    if (!ec) throw unsupportedCurve(named);
    return (data) => {
      const rs = cryptoSign(ec.hash, data, { key, dsaEncoding: "ieee-p1363" });
      return encodeEcdsaSignature(`ecdsa-sha2-${ec.curve}`, rs);
    };
  }

  throw unsupportedKeyType(key.asymmetricKeyType);
}

// --- small helpers ----------------------------------------------------------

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

/** `scalar` at `len` bytes: a view where it is that long, else a padded copy of its own, put into `copies`. */
function padScalar(scalar: Buffer, len: number, copies: Buffer[]): Buffer {
  if (scalar.length >= len) return scalar.subarray(scalar.length - len);
  const padded = Buffer.alloc(len);
  scalar.copy(padded, len - scalar.length);
  copies.push(padded);
  return padded;
}

function toBig(buf: Buffer): bigint {
  return buf.length ? BigInt(`0x${buf.toString("hex")}`) : 0n;
}

function bigToBuf(x: bigint): Buffer {
  let hex = x.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  return ownBytes(hex, "hex");
}
