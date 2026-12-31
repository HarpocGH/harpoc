import { createPrivateKey } from "node:crypto";
import { VaultError } from "@harpoc/shared";
import { withPkcs8 } from "../../crypto/pkcs8.js";
import {
  ANY_KEY_ARMOR,
  LEGACY_ENCRYPTED_HEADER,
  LEGACY_KEY_ARMOR,
  OPENSSH_ARMOR,
  PKCS8_ENCRYPTED_ARMOR,
  hasCompanionPemBlocks,
} from "./key-detection.js";
import { loadPrivateKey, opensshKeyCipher } from "./key-loader.js";

/**
 * Import-side classification of incoming secret material (thesis §4.5.7,
 * decrypt-at-import). Purely armor/header-based — content behind valid armor
 * is not validated here; an unparseable OpenSSH container classifies as
 * "not-a-key". Whether an unencrypted OpenSSH container loads is
 * {@link assertOpensshKeyLoads}'s to judge.
 */
export type KeyMaterialKind =
  | "encrypted-pkcs8"
  | "encrypted-legacy-pem"
  | "encrypted-openssh"
  | "encrypted-key-bundle"
  | "unencrypted-key"
  | "not-a-key";

export function analyzeKeyMaterial(material: string): KeyMaterialKind {
  const trimmed = material.trim();

  if (trimmed.includes(PKCS8_ENCRYPTED_ARMOR)) {
    // A cert-chain + encrypted-key bundle must not reach the decrypt path:
    // decryptKeyForImport returns only the key, silently dropping the
    // companion blocks from the stored value.
    return hasCompanionPemBlocks(trimmed) ? "encrypted-key-bundle" : "encrypted-pkcs8";
  }

  if (trimmed.includes(OPENSSH_ARMOR)) {
    try {
      return opensshKeyCipher(trimmed) === "none" ? "unencrypted-key" : "encrypted-openssh";
    } catch {
      return "not-a-key";
    }
  }

  if (LEGACY_KEY_ARMOR.test(trimmed)) {
    if (LEGACY_ENCRYPTED_HEADER.test(trimmed)) {
      return hasCompanionPemBlocks(trimmed) ? "encrypted-key-bundle" : "encrypted-legacy-pem";
    }
    return "unencrypted-key";
  }

  if (ANY_KEY_ARMOR.test(trimmed)) {
    return "unencrypted-key";
  }

  return "not-a-key";
}

/**
 * An import's check that an OpenSSH key would not fail at its first SSH use:
 * it throws what the use-time loader throws. A plain value that mentions the
 * armor must stay a plain value, so the loader is not run on every text that
 * holds it: only on one that begins with it, and on one with other text in
 * front that {@link analyzeKeyMaterial} still reads as an unencrypted OpenSSH
 * key, which the loader would read at use as well. The loader is handed the
 * value as it is stored, not its trimmed text: it counts the bytes of the first.
 */
export function assertOpensshKeyLoads(material: string): void {
  const trimmed = material.trim();
  if (!trimmed.startsWith(OPENSSH_ARMOR) && !readsAsUnencryptedOpenssh(trimmed)) return;
  loadPrivateKey(material);
}

function readsAsUnencryptedOpenssh(trimmed: string): boolean {
  return trimmed.includes(OPENSSH_ARMOR) && analyzeKeyMaterial(trimmed) === "unencrypted-key";
}

/**
 * Decrypt an encrypted PKCS#8 or legacy-PEM private key in memory and return
 * it as an unencrypted PKCS#8 PEM buffer — exactly what `loadPrivateKey`
 * accepts at use time. node:crypto only; the OpenSSH container format
 * (bcrypt-pbkdf) is deliberately outside this function's reach.
 *
 * The text and the passphrase are the operator's own, at the CLI, so what node takes to read them
 * is not bounded, as `privateKeyFromPem` bounds a caller's text: never hand it a daemon's caller's.
 * The key is asked for its DER alone, which node refuses where it cannot write it.
 *
 * The returned buffer is the caller's to wipe after the engine handoff.
 * Residuals: the passphrase string and the KeyObject's native handle are not
 * wipeable (same class as the master-password prompt and use-time loader).
 */
export function decryptKeyForImport(material: string, passphrase: string): Buffer {
  try {
    return withPkcs8(createPrivateKey({ key: material, passphrase }), derToPkcs8Pem);
  } catch {
    throw VaultError.keyPassphraseInvalid();
  }
}

function derToPkcs8Pem(der: Buffer): Buffer {
  const b64 = der.toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return Buffer.from(
    `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`,
    "utf8",
  );
}
