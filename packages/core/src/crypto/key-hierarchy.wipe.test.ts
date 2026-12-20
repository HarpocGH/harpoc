import type { MockInstance } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AAD_NAME_ENCRYPTION,
  AAD_UNLOCK_KEY_WRAP,
  AAD_VAULT_KEK,
  AAD_WRAPPED_AUDIT_KEY,
  AAD_WRAPPED_JWT_KEY,
  HKDF_INFO_NAME_INDEX,
} from "@harpoc/shared";
import { allZero, copiesOf } from "@harpoc/test-utils";

// Capture every buffer the real decrypt returns, and allow forcing a failure
// on a specific AAD so we can drive the unwrap-failure path.
const decryptResults: { aad: string; result: Uint8Array }[] = [];
let throwOnAad: string | null = null;
const encryptInputs: { aad: string; key: Uint8Array; plaintext: Uint8Array }[] = [];
let throwOnEncryptAad: string | null = null;
const derivedKeys: Uint8Array[] = [];
let deriveCalls = 0;
let failDeriveCall: number | null = null;
const derivedSubkeys: { info: string; key: Uint8Array }[] = [];
let throwOnHmac = false;

vi.mock("./aes-gcm.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("./aes-gcm.js")>();
  return {
    ...original,
    encrypt: (key: Uint8Array, plaintext: Uint8Array, aad: string) => {
      encryptInputs.push({ aad, key, plaintext });
      if (throwOnEncryptAad !== null && aad === throwOnEncryptAad) {
        throw new Error("forced encrypt failure");
      }
      return original.encrypt(key, plaintext, aad);
    },
    decrypt: (
      key: Uint8Array,
      ciphertext: Uint8Array,
      iv: Uint8Array,
      tag: Uint8Array,
      aad: string,
    ): Uint8Array => {
      if (throwOnAad !== null && aad === throwOnAad) {
        throw new Error("forced decrypt failure");
      }
      const result = original.decrypt(key, ciphertext, iv, tag, aad);
      decryptResults.push({ aad, result });
      return result;
    },
  };
});

// Fast KDF — the wipe behavior under test is independent of the derivation cost.
vi.mock("./argon2.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("./argon2.js")>();
  return {
    ...original,
    deriveKey: async (password: string, salt: Uint8Array): Promise<Uint8Array> => {
      deriveCalls += 1;
      if (deriveCalls === failDeriveCall) {
        throw new Error("forced derive failure");
      }
      const { createHash } = await import("node:crypto");
      const key = new Uint8Array(createHash("sha256").update(password).update(salt).digest());
      derivedKeys.push(key);
      return key;
    },
  };
});

// Keep every subkey the HKDF derivation returns — the buffer computeNameHmac
// holds, by reference — and allow forcing the HMAC computation to throw.
vi.mock("./hkdf.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("./hkdf.js")>();
  return {
    ...original,
    deriveSubkey: async (
      ...args: Parameters<typeof original.deriveSubkey>
    ): Promise<Uint8Array> => {
      const key = await original.deriveSubkey(...args);
      derivedSubkeys.push({ info: args[2], key });
      return key;
    },
  };
});

vi.mock("node:crypto", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:crypto")>();
  return {
    ...original,
    createHmac: (...args: Parameters<typeof original.createHmac>) => {
      if (throwOnHmac) {
        throw new Error("forced HMAC failure");
      }
      return original.createHmac(...args);
    },
  };
});

const {
  changePassword,
  computeNameHmac,
  createVaultKeys,
  decryptName,
  encryptName,
  unlockVault,
  unlockVaultWithKey,
  wrapKekWithUnlockKey,
} = await import("./key-hierarchy.js");

beforeEach(() => {
  decryptResults.length = 0;
  throwOnAad = null;
  encryptInputs.length = 0;
  throwOnEncryptAad = null;
  derivedKeys.length = 0;
  deriveCalls = 0;
  failDeriveCall = null;
  derivedSubkeys.length = 0;
  throwOnHmac = false;
});

afterEach(() => {
  throwOnAad = null;
  throwOnEncryptAad = null;
  failDeriveCall = null;
  throwOnHmac = false;
});

describe("unlockVault key-buffer wiping on unwrap failure", () => {
  it("wipes the derived KEK (and JWT key) when the audit-key unwrap throws", async () => {
    const keys = await createVaultKeys("password");

    throwOnAad = AAD_WRAPPED_AUDIT_KEY;

    await expect(
      unlockVault(
        "password",
        keys.salt,
        keys.wrappedKek,
        keys.wrappedKekIv,
        keys.wrappedKekTag,
        keys.wrappedJwtKey,
        keys.wrappedAuditKey,
      ),
    ).rejects.toThrow("forced decrypt failure");

    const kek = decryptResults.find((c) => c.aad === AAD_VAULT_KEK)?.result;
    const jwtKey = decryptResults.find((c) => c.aad === AAD_WRAPPED_JWT_KEY)?.result;

    expect(kek).toBeInstanceOf(Uint8Array);
    expect(jwtKey).toBeInstanceOf(Uint8Array);
    // Both intermediate keys derived before the failure must be zeroed, not
    // abandoned live in memory.
    expect(allZero(kek as Uint8Array)).toBe(true);
    expect(allZero(jwtKey as Uint8Array)).toBe(true);
  });

  it("wipes the KEK when the JWT-key unwrap throws (before the audit key exists)", async () => {
    const keys = await createVaultKeys("password");

    throwOnAad = AAD_WRAPPED_JWT_KEY;

    await expect(
      unlockVault(
        "password",
        keys.salt,
        keys.wrappedKek,
        keys.wrappedKekIv,
        keys.wrappedKekTag,
        keys.wrappedJwtKey,
        keys.wrappedAuditKey,
      ),
    ).rejects.toThrow("forced decrypt failure");

    const kek = decryptResults.find((c) => c.aad === AAD_VAULT_KEK)?.result;
    expect(kek).toBeInstanceOf(Uint8Array);
    expect(allZero(kek as Uint8Array)).toBe(true);
  });

  it("returns live keys on the success path (control)", async () => {
    const keys = await createVaultKeys("password");

    const unlocked = await unlockVault(
      "password",
      keys.salt,
      keys.wrappedKek,
      keys.wrappedKekIv,
      keys.wrappedKekTag,
      keys.wrappedJwtKey,
      keys.wrappedAuditKey,
    );

    // The returned KEK must NOT be zeroed — ownership passed to the caller.
    expect(allZero(unlocked.kek)).toBe(false);
    expect(unlocked.kek.length).toBe(32);
  });
});

describe("unlockVault master-key wiping", () => {
  it("wipes the master key after a successful unlock", async () => {
    const keys = await createVaultKeys("password");
    derivedKeys.length = 0;

    await unlockVault(
      "password",
      keys.salt,
      keys.wrappedKek,
      keys.wrappedKekIv,
      keys.wrappedKekTag,
      keys.wrappedJwtKey,
      keys.wrappedAuditKey,
    );

    expect(derivedKeys).toHaveLength(1);
    expect(allZero(derivedKeys[0] as Uint8Array)).toBe(true);
  });
});

describe("unlock-key slot key-buffer wiping", () => {
  it("wrapKekWithUnlockKey wipes the unlock key it drew when the wrap throws, and leaves the KEK live", async () => {
    const keys = await createVaultKeys("password");
    encryptInputs.length = 0;
    throwOnEncryptAad = AAD_UNLOCK_KEY_WRAP;

    expect(() => wrapKekWithUnlockKey(keys.kek)).toThrow("forced encrypt failure");

    const unlockKey = encryptInputs.find((c) => c.aad === AAD_UNLOCK_KEY_WRAP)?.key;
    expect(unlockKey).toBeInstanceOf(Uint8Array);
    expect(unlockKey?.length).toBe(32);
    expect(allZero(unlockKey as Uint8Array)).toBe(true);
    expect(allZero(keys.kek)).toBe(false);
  });

  it("wrapKekWithUnlockKey leaves the KEK it wraps and the key it returns live (control)", async () => {
    const keys = await createVaultKeys("password");

    const slot = wrapKekWithUnlockKey(keys.kek);

    expect(allZero(keys.kek)).toBe(false);
    expect(allZero(slot.unlockKey)).toBe(false);
  });

  it.each([
    {
      failing: "audit key",
      aad: AAD_WRAPPED_AUDIT_KEY,
      unwrapped: [AAD_UNLOCK_KEY_WRAP, AAD_WRAPPED_JWT_KEY],
    },
    { failing: "JWT key", aad: AAD_WRAPPED_JWT_KEY, unwrapped: [AAD_UNLOCK_KEY_WRAP] },
  ])(
    "unlockVaultWithKey wipes every key it unwrapped when the $failing unwrap throws",
    async ({ aad, unwrapped }) => {
      const keys = await createVaultKeys("password");
      const slot = wrapKekWithUnlockKey(keys.kek);
      decryptResults.length = 0;
      throwOnAad = aad;

      expect(() =>
        unlockVaultWithKey(
          slot.unlockKey,
          slot.wrappedKekUk,
          slot.wrappedKekUkIv,
          slot.wrappedKekUkTag,
          keys.wrappedJwtKey,
          keys.wrappedAuditKey,
        ),
      ).toThrow("forced decrypt failure");

      for (const step of unwrapped) {
        const key = decryptResults.find((c) => c.aad === step)?.result;
        expect(key).toBeInstanceOf(Uint8Array);
        expect(allZero(key as Uint8Array)).toBe(true);
      }
    },
  );

  it("unlockVaultWithKey returns live keys and leaves the unlock key to its caller (control)", async () => {
    const keys = await createVaultKeys("password");
    const slot = wrapKekWithUnlockKey(keys.kek);

    const unlocked = unlockVaultWithKey(
      slot.unlockKey,
      slot.wrappedKekUk,
      slot.wrappedKekUkIv,
      slot.wrappedKekUkTag,
      keys.wrappedJwtKey,
      keys.wrappedAuditKey,
    );

    expect(allZero(unlocked.kek)).toBe(false);
    expect(allZero(unlocked.jwtKey)).toBe(false);
    expect(allZero(unlocked.auditKey)).toBe(false);
    expect(allZero(slot.unlockKey)).toBe(false);
  });
});

describe("createVaultKeys key-buffer wiping on failure", () => {
  it.each([
    { key: "KEK", aad: AAD_VAULT_KEK },
    { key: "JWT key", aad: AAD_WRAPPED_JWT_KEY },
    { key: "audit key", aad: AAD_WRAPPED_AUDIT_KEY },
  ])("wipes the generated $key when the audit-key wrap throws", async ({ aad }) => {
    throwOnEncryptAad = AAD_WRAPPED_AUDIT_KEY;

    await expect(createVaultKeys("password")).rejects.toThrow("forced encrypt failure");

    const key = encryptInputs.find((c) => c.aad === aad)?.plaintext;
    expect(key).toBeInstanceOf(Uint8Array);
    expect(allZero(key as Uint8Array)).toBe(true);
  });
});

describe("changePassword key-buffer wiping", () => {
  async function changeFromFreshVault(): Promise<void> {
    const keys = await createVaultKeys("password");
    derivedKeys.length = 0;
    await changePassword(
      "password",
      "new-password",
      keys.salt,
      keys.wrappedKek,
      keys.wrappedKekIv,
      keys.wrappedKekTag,
    );
  }

  it("wipes the old master key once the KEK is unwrapped", async () => {
    await changeFromFreshVault();

    expect(derivedKeys).toHaveLength(2);
    expect(allZero(derivedKeys[0] as Uint8Array)).toBe(true);
  });

  it("wipes the new master key once the KEK is re-wrapped", async () => {
    await changeFromFreshVault();

    expect(derivedKeys).toHaveLength(2);
    expect(allZero(derivedKeys[1] as Uint8Array)).toBe(true);
  });

  it("wipes the unwrapped KEK when the new-master-key derivation throws", async () => {
    const keys = await createVaultKeys("password");
    failDeriveCall = deriveCalls + 2;

    await expect(
      changePassword(
        "password",
        "new-password",
        keys.salt,
        keys.wrappedKek,
        keys.wrappedKekIv,
        keys.wrappedKekTag,
      ),
    ).rejects.toThrow("forced derive failure");

    const kek = decryptResults.find((c) => c.aad === AAD_VAULT_KEK)?.result;
    expect(kek).toBeInstanceOf(Uint8Array);
    expect(allZero(kek as Uint8Array)).toBe(true);
  });

  it.each([
    { after: "the first derivation", call: 1, derivations: 1, unwrapped: 0 },
    { after: "the second derivation", call: 2, derivations: 2, unwrapped: 1 },
  ])(
    "a callback that throws after $after ends the change with every derived key and KEK zero, nothing re-wrapped",
    async ({ call, derivations, unwrapped }) => {
      const keys = await createVaultKeys("password");
      derivedKeys.length = 0;
      decryptResults.length = 0;
      encryptInputs.length = 0;
      let calls = 0;

      await expect(
        changePassword(
          "password",
          "new-password",
          keys.salt,
          keys.wrappedKek,
          keys.wrappedKekIv,
          keys.wrappedKekTag,
          () => {
            calls += 1;
            if (calls === call) throw new Error("sealed meanwhile");
          },
        ),
      ).rejects.toThrow("sealed meanwhile");

      expect(derivedKeys).toHaveLength(derivations);
      expect(derivedKeys.every(allZero)).toBe(true);
      const keks = decryptResults.filter((c) => c.aad === AAD_VAULT_KEK).map((c) => c.result);
      expect(keks).toHaveLength(unwrapped);
      expect(keks.every(allZero)).toBe(true);
      expect(encryptInputs.filter((c) => c.aad === AAD_VAULT_KEK)).toEqual([]);
    },
  );
});

// computeNameHmac's `finally { wipeBuffer(hmacKey) }`.
describe("computeNameHmac name-index key wiping", () => {
  const kek = new Uint8Array(32).fill(0x2a);

  function nameIndexKeys(): Uint8Array[] {
    return derivedSubkeys.filter((d) => d.info === HKDF_INFO_NAME_INDEX).map((d) => d.key);
  }

  it("wipes the derived name-index key once the HMAC is computed", async () => {
    const hmac = await computeNameHmac(kek, "wiped-name", null);

    expect(hmac).toMatch(/^[0-9a-f]{64}$/);
    const keys = nameIndexKeys();
    expect(keys).toHaveLength(1);
    expect(keys[0]?.length).toBe(32);
    expect(allZero(keys[0] as Uint8Array)).toBe(true);
  });

  it("wipes the derived name-index key when the HMAC computation throws", async () => {
    throwOnHmac = true;

    await expect(computeNameHmac(kek, "wiped-name", "proj")).rejects.toThrow("forced HMAC failure");

    const keys = nameIndexKeys();
    expect(keys).toHaveLength(1);
    expect(keys[0]?.length).toBe(32);
    expect(allZero(keys[0] as Uint8Array)).toBe(true);
  });
});

const NAME_ID = "name-wipe-id";
const SECRET_NAME = "zq-schl\u00fcssel-name";

describe("secret name plaintext wiping", () => {
  const kek = new Uint8Array(32).fill(0x2a);
  const aad = AAD_NAME_ENCRYPTION(NAME_ID);
  let from: MockInstance<typeof Buffer.from>;

  beforeEach(() => {
    from = vi.spyOn(Buffer, "from");
  });

  afterEach(() => {
    from.mockRestore();
  });

  function decryptedNames(): Uint8Array[] {
    const sealed = encryptName(kek, SECRET_NAME, NAME_ID);
    expect(decryptName(kek, sealed.ciphertext, sealed.iv, sealed.tag, NAME_ID)).toBe(SECRET_NAME);
    return decryptResults.filter((c) => c.aad === aad).map((c) => c.result);
  }

  function encryptedNames(): Uint8Array[] {
    return encryptInputs.filter((c) => c.aad === aad).map((c) => c.plaintext);
  }

  it("decryptName zeroes the name's plaintext once it has decoded it", () => {
    const plaintexts = decryptedNames();

    expect(plaintexts).toHaveLength(1);
    expect(plaintexts[0]?.length).toBeGreaterThan(0);
    expect(allZero(plaintexts[0] as Uint8Array)).toBe(true);
  });

  it("decryptName decodes the name's plaintext through a view, with no Buffer.from copy of it", () => {
    const plaintexts = decryptedNames();

    expect(plaintexts).toHaveLength(1);
    expect(copiesOf(from, plaintexts[0] as Uint8Array)).toHaveLength(0);
  });

  it("encryptName zeroes the name's plaintext once it is encrypted", () => {
    encryptName(kek, SECRET_NAME, NAME_ID);

    const plaintexts = encryptedNames();
    expect(plaintexts).toHaveLength(1);
    expect(plaintexts[0]?.length).toBeGreaterThan(0);
    expect(allZero(plaintexts[0] as Uint8Array)).toBe(true);
  });

  it("encryptName zeroes the name's plaintext when the encrypt throws", () => {
    throwOnEncryptAad = aad;

    expect(() => encryptName(kek, SECRET_NAME, NAME_ID)).toThrow("forced encrypt failure");

    const plaintexts = encryptedNames();
    expect(plaintexts).toHaveLength(1);
    expect(plaintexts[0]?.length).toBeGreaterThan(0);
    expect(allZero(plaintexts[0] as Uint8Array)).toBe(true);
  });

  it("encryptName hands Buffer.from no copy of the name", () => {
    encryptName(kek, SECRET_NAME, NAME_ID);

    expect((from.mock.calls as unknown[][]).filter((args) => args[0] === SECRET_NAME)).toEqual([]);
  });
});
