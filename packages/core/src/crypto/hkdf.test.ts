import { hkdf, randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { AES_KEY_LENGTH, ErrorCode } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { deriveSubkey } from "./hkdf.js";

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, hkdf: vi.fn(actual.hkdf) };
});

const ikm = new Uint8Array(randomBytes(32));
const salt = "test-vault-id";
const INFO_A = "test-info-a";
const INFO_B = "test-info-b";
const MARKER = "zq-foreign-text-marker";

describe("deriveSubkey", () => {
  it("returns 32 bytes by default", async () => {
    const key = await deriveSubkey(ikm, salt, INFO_A);
    expect(key).toBeInstanceOf(Uint8Array);
    expect(key.length).toBe(AES_KEY_LENGTH);
  });

  it("returns custom length when specified", async () => {
    const key = await deriveSubkey(ikm, salt, INFO_A, 64);
    expect(key.length).toBe(64);
  });

  it("is deterministic for same inputs", async () => {
    const k1 = await deriveSubkey(ikm, salt, INFO_A);
    const k2 = await deriveSubkey(ikm, salt, INFO_A);
    expect(Buffer.from(k1).equals(Buffer.from(k2))).toBe(true);
  });

  it("produces different keys for different info strings", async () => {
    const k1 = await deriveSubkey(ikm, salt, INFO_A);
    const k2 = await deriveSubkey(ikm, salt, INFO_B);
    expect(Buffer.from(k1).equals(Buffer.from(k2))).toBe(false);
  });

  it("produces different keys for different salts", async () => {
    const k1 = await deriveSubkey(ikm, "vault-1", INFO_A);
    const k2 = await deriveSubkey(ikm, "vault-2", INFO_A);
    expect(Buffer.from(k1).equals(Buffer.from(k2))).toBe(false);
  });

  it("produces different keys for different IKM", async () => {
    const ikm2 = new Uint8Array(randomBytes(32));
    const k1 = await deriveSubkey(ikm, salt, INFO_A);
    const k2 = await deriveSubkey(ikm2, salt, INFO_A);
    expect(Buffer.from(k1).equals(Buffer.from(k2))).toBe(false);
  });

  it.each([
    {
      how: "calls back an error",
      double: (...args: unknown[]): void => {
        const callback = args[5] as (err: Error | null, derivedKey: ArrayBuffer) => void;
        callback(new Error(MARKER), new ArrayBuffer(0));
      },
    },
    {
      how: "throws at the call",
      double: (): void => {
        throw new Error(MARKER);
      },
    },
  ])(
    "a derivation that $how answers KEY_DERIVATION_ERROR with the fixed words alone",
    async ({ double }) => {
      vi.mocked(hkdf).mockImplementationOnce(double as unknown as typeof hkdf);

      const err = await expectVaultError(
        () => deriveSubkey(ikm, salt, INFO_A),
        ErrorCode.KEY_DERIVATION_ERROR,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe("HKDF derivation failed");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});
