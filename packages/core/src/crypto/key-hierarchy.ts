import { createHmac } from "node:crypto";
import {
  AAD_DEK_WRAP,
  AAD_NAME_ENCRYPTION,
  AAD_SECRET_PAYLOAD,
  AAD_UNLOCK_KEY_WRAP,
  AAD_VAULT_KEK,
  AAD_WRAPPED_AUDIT_KEY,
  AAD_WRAPPED_JWT_KEY,
  AES_KEY_LENGTH,
  ErrorCode,
  HKDF_INFO_NAME_INDEX,
  VaultError,
} from "@harpoc/shared";
import { decrypt, encrypt } from "./aes-gcm.js";
import { deriveKey, generateSalt } from "./argon2.js";
import { deriveSubkey } from "./hkdf.js";
import { generateRandomBytes, generateUUIDv7, wipeBuffer } from "./random.js";

/** A key wrapped with AES-256-GCM. */
export interface WrappedKey {
  ciphertext: Uint8Array;
  iv: Uint8Array;
  tag: Uint8Array;
}

/** Result of creating a new vault. */
export interface VaultKeys {
  salt: Uint8Array;
  wrappedKek: Uint8Array;
  wrappedKekIv: Uint8Array;
  wrappedKekTag: Uint8Array;
  kek: Uint8Array;
  jwtKey: Uint8Array;
  auditKey: Uint8Array;
  vaultId: string;
  wrappedJwtKey: WrappedKey;
  wrappedAuditKey: WrappedKey;
}

/** Result of unlocking a vault. */
export interface UnlockedKeys {
  kek: Uint8Array;
  jwtKey: Uint8Array;
  auditKey: Uint8Array;
}

/** The unlock-key slot: the KEK wrapped under a random unlock key (deployment model B, M1). */
export interface UnlockKeySlot {
  unlockKey: Uint8Array;
  wrappedKekUk: Uint8Array;
  wrappedKekUkIv: Uint8Array;
  wrappedKekUkTag: Uint8Array;
}

/** Wrapped DEK result. */
export interface WrappedDek {
  wrappedDek: Uint8Array;
  dekIv: Uint8Array;
  dekTag: Uint8Array;
}

/** Encrypted value result. */
export interface EncryptedValue {
  ciphertext: Uint8Array;
  iv: Uint8Array;
  tag: Uint8Array;
}

/**
 * Create a new vault: generate KEK, wrap it with master key, derive JWT/audit keys.
 */
export async function createVaultKeys(password: string): Promise<VaultKeys> {
  const salt = generateSalt();
  const masterKey = await deriveKey(password, salt);

  try {
    // Generate random KEK
    const kek = generateRandomBytes(AES_KEY_LENGTH);

    // Keys generated so far must not be abandoned live if a later step throws.
    let jwtKey: Uint8Array | null = null;
    let auditKey: Uint8Array | null = null;
    try {
      // Wrap KEK with master key
      const {
        ciphertext: wrappedKek,
        iv: wrappedKekIv,
        tag: wrappedKekTag,
      } = encrypt(masterKey, kek, AAD_VAULT_KEK);

      // Generate vault ID
      const vaultId = generateUUIDv7();

      // Generate RANDOM JWT and audit keys (not HKDF-derived)
      jwtKey = generateRandomBytes(AES_KEY_LENGTH);
      auditKey = generateRandomBytes(AES_KEY_LENGTH);

      // Wrap JWT and audit keys with KEK for persistent storage
      const wrappedJwtKey = wrapKeyWithKek(kek, jwtKey, AAD_WRAPPED_JWT_KEY);
      const wrappedAuditKey = wrapKeyWithKek(kek, auditKey, AAD_WRAPPED_AUDIT_KEY);

      return {
        salt,
        wrappedKek,
        wrappedKekIv,
        wrappedKekTag,
        kek,
        jwtKey,
        auditKey,
        vaultId,
        wrappedJwtKey,
        wrappedAuditKey,
      };
    } catch (err) {
      wipeBuffer(kek);
      if (jwtKey) {
        wipeBuffer(jwtKey);
      }
      if (auditKey) {
        wipeBuffer(auditKey);
      }
      throw err;
    }
  } finally {
    wipeBuffer(masterKey);
  }
}

/**
 * Unlock vault: derive master key from password, unwrap KEK, then unwrap the
 * random JWT/audit keys from the KEK — the key hierarchy is instantiated
 * exactly as specified, with no derivation fallback. A vault missing the
 * wrapped keys fails closed at the engine (VAULT_CORRUPTED) before this runs.
 * A failed KEK unwrap is a wrong password; a failed sub-key unwrap under a KEK
 * that did unwrap is corruption and is reported as such, never counted
 * against the lockout.
 */
export async function unlockVault(
  password: string,
  salt: Uint8Array,
  wrappedKek: Uint8Array,
  wrappedKekIv: Uint8Array,
  wrappedKekTag: Uint8Array,
  wrappedJwtKey: WrappedKey,
  wrappedAuditKey: WrappedKey,
): Promise<UnlockedKeys> {
  const masterKey = await deriveKey(password, salt);

  try {
    const kek = decrypt(masterKey, wrappedKek, wrappedKekIv, wrappedKekTag, AAD_VAULT_KEK);
    return unwrapSubKeys(kek, wrappedJwtKey, wrappedAuditKey);
  } finally {
    wipeBuffer(masterKey);
  }
}

/**
 * Wrap the KEK under a fresh random 256-bit unlock key — the vault's second
 * KEK slot (deployment model B, M1): the password slot's AES-256-GCM wrap
 * without a KDF. The unlock key is the caller's to hand over and wipe.
 */
export function wrapKekWithUnlockKey(kek: Uint8Array): UnlockKeySlot {
  const unlockKey = generateRandomBytes(AES_KEY_LENGTH);
  try {
    const { ciphertext, iv, tag } = encrypt(unlockKey, kek, AAD_UNLOCK_KEY_WRAP);
    return { unlockKey, wrappedKekUk: ciphertext, wrappedKekUkIv: iv, wrappedKekUkTag: tag };
  } catch (err) {
    wipeBuffer(unlockKey);
    throw err;
  }
}

/**
 * Unlock through the unlock-key slot: unwrap the KEK under the unlock key,
 * then the JWT and audit keys as unlockVault does. A failed KEK unwrap is a
 * wrong key (ENCRYPTION_ERROR); a failed sub-key unwrap is corruption. The
 * unlock key stays the caller's to wipe.
 */
export function unlockVaultWithKey(
  unlockKey: Uint8Array,
  wrappedKekUk: Uint8Array,
  wrappedKekUkIv: Uint8Array,
  wrappedKekUkTag: Uint8Array,
  wrappedJwtKey: WrappedKey,
  wrappedAuditKey: WrappedKey,
): UnlockedKeys {
  const kek = decrypt(
    unlockKey,
    wrappedKekUk,
    wrappedKekUkIv,
    wrappedKekUkTag,
    AAD_UNLOCK_KEY_WRAP,
  );
  return unwrapSubKeys(kek, wrappedJwtKey, wrappedAuditKey);
}

/**
 * The JWT and audit keys under a KEK that unwrapped — the tail both slots
 * share. On success, key ownership passes to the caller; on a failure the keys
 * unwrapped so far must not be abandoned live in memory.
 */
function unwrapSubKeys(
  kek: Uint8Array,
  wrappedJwtKey: WrappedKey,
  wrappedAuditKey: WrappedKey,
): UnlockedKeys {
  let jwtKey: Uint8Array | null = null;
  try {
    jwtKey = decrypt(
      kek,
      wrappedJwtKey.ciphertext,
      wrappedJwtKey.iv,
      wrappedJwtKey.tag,
      AAD_WRAPPED_JWT_KEY,
    );
    const auditKey = decrypt(
      kek,
      wrappedAuditKey.ciphertext,
      wrappedAuditKey.iv,
      wrappedAuditKey.tag,
      AAD_WRAPPED_AUDIT_KEY,
    );

    return { kek, jwtKey, auditKey };
  } catch (err) {
    wipeBuffer(kek);
    if (jwtKey) {
      wipeBuffer(jwtKey);
    }
    throw err instanceof VaultError && err.code === ErrorCode.ENCRYPTION_ERROR
      ? VaultError.vaultCorrupted("wrapped key hierarchy does not unwrap under the vault key")
      : err;
  }
}

/**
 * Wrap a per-secret DEK with the vault KEK.
 */
export function wrapDek(kek: Uint8Array, dek: Uint8Array, secretId: string): WrappedDek {
  const {
    ciphertext: wrappedDek,
    iv: dekIv,
    tag: dekTag,
  } = encrypt(kek, dek, AAD_DEK_WRAP(secretId));
  return { wrappedDek, dekIv, dekTag };
}

/**
 * Unwrap a per-secret DEK with the vault KEK.
 */
export function unwrapDek(
  kek: Uint8Array,
  wrappedDek: Uint8Array,
  dekIv: Uint8Array,
  dekTag: Uint8Array,
  secretId: string,
): Uint8Array {
  return decrypt(kek, wrappedDek, dekIv, dekTag, AAD_DEK_WRAP(secretId));
}

/**
 * Encrypt a secret value with its DEK.
 */
export function encryptSecretValue(
  dek: Uint8Array,
  plaintext: Uint8Array,
  secretId: string,
  version: number,
): EncryptedValue {
  const { ciphertext, iv, tag } = encrypt(dek, plaintext, AAD_SECRET_PAYLOAD(secretId, version));
  return { ciphertext, iv, tag };
}

/**
 * Decrypt a secret value with its DEK.
 */
export function decryptSecretValue(
  dek: Uint8Array,
  ciphertext: Uint8Array,
  iv: Uint8Array,
  tag: Uint8Array,
  secretId: string,
  version: number,
): Uint8Array {
  return decrypt(dek, ciphertext, iv, tag, AAD_SECRET_PAYLOAD(secretId, version));
}

/**
 * Encrypt a secret name with the vault KEK (not per-secret DEK).
 */
export function encryptName(kek: Uint8Array, name: string, secretId: string): EncryptedValue {
  const plaintext = new Uint8Array(Buffer.from(name, "utf8"));
  const { ciphertext, iv, tag } = encrypt(kek, plaintext, AAD_NAME_ENCRYPTION(secretId));
  return { ciphertext, iv, tag };
}

/**
 * Decrypt a secret name with the vault KEK.
 */
export function decryptName(
  kek: Uint8Array,
  ciphertext: Uint8Array,
  iv: Uint8Array,
  tag: Uint8Array,
  secretId: string,
): string {
  const plaintext = decrypt(kek, ciphertext, iv, tag, AAD_NAME_ENCRYPTION(secretId));
  return Buffer.from(plaintext).toString("utf8");
}

/**
 * Change vault password: re-wraps KEK with new master key. O(1) — no DEKs/ciphertexts touched.
 * JWT and audit keys are unchanged (wrapped with KEK, not derived from master key).
 * `afterDerivation` runs after each of the two key derivations, before its key is used; a
 * throw from it ends the change with every key buffer it holds wiped.
 */
export async function changePassword(
  oldPassword: string,
  newPassword: string,
  salt: Uint8Array,
  wrappedKek: Uint8Array,
  wrappedKekIv: Uint8Array,
  wrappedKekTag: Uint8Array,
  afterDerivation?: () => undefined,
): Promise<{
  newSalt: Uint8Array;
  newWrappedKek: Uint8Array;
  newWrappedKekIv: Uint8Array;
  newWrappedKekTag: Uint8Array;
}> {
  // Unwrap KEK with old password
  const oldMasterKey = await deriveKey(oldPassword, salt);
  let kek: Uint8Array;

  try {
    afterDerivation?.();
    kek = decrypt(oldMasterKey, wrappedKek, wrappedKekIv, wrappedKekTag, AAD_VAULT_KEK);
  } finally {
    wipeBuffer(oldMasterKey);
  }

  // The unwrapped KEK must be wiped on every exit — including a failing
  // new-master-key derivation, which the previous narrower try leaked past.
  try {
    // Re-wrap KEK with new password
    const newSalt = generateSalt();
    const newMasterKey = await deriveKey(newPassword, newSalt);

    try {
      afterDerivation?.();
      const {
        ciphertext: newWrappedKek,
        iv: newWrappedKekIv,
        tag: newWrappedKekTag,
      } = encrypt(newMasterKey, kek, AAD_VAULT_KEK);

      return { newSalt, newWrappedKek, newWrappedKekIv, newWrappedKekTag };
    } finally {
      wipeBuffer(newMasterKey);
    }
  } finally {
    wipeBuffer(kek);
  }
}

/**
 * Wrap a key with the vault KEK using a specific AAD string.
 */
export function wrapKeyWithKek(kek: Uint8Array, key: Uint8Array, aad: string): WrappedKey {
  const { ciphertext, iv, tag } = encrypt(kek, key, aad);
  return { ciphertext, iv, tag };
}

/**
 * Unwrap a key from the vault KEK using a specific AAD string.
 */
export function unwrapKeyFromKek(kek: Uint8Array, wrapped: WrappedKey, aad: string): Uint8Array {
  return decrypt(kek, wrapped.ciphertext, wrapped.iv, wrapped.tag, aad);
}

/**
 * Compute an HMAC for secret name lookup. Enables O(1) resolution without
 * decrypting all secret names.
 *
 * HMAC(HKDF(kek, "name-index-v1"), name + ":" + project)
 */
export async function computeNameHmac(
  kek: Uint8Array,
  name: string,
  project: string | null,
): Promise<string> {
  // Guard against delimiter collision: name/project must not contain ":"
  // (enforced by namePattern regex at schema layer, but defense-in-depth here)
  if (name.includes(":") || (project && project.includes(":"))) {
    throw new Error("Name and project must not contain ':'");
  }

  const hmacKey = await deriveSubkey(kek, HKDF_INFO_NAME_INDEX, HKDF_INFO_NAME_INDEX);
  try {
    const data = project ? `${name}:${project}` : name;
    return createHmac("sha256", hmacKey).update(data).digest("hex");
  } finally {
    wipeBuffer(hmacKey);
  }
}
