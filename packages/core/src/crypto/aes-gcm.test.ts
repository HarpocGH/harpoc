import { randomBytes } from "node:crypto";
import type { Decipheriv } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { AES_KEY_LENGTH, ErrorCode, recordOf } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { allZero } from "../__fixtures__/render-suite.js";
import { decrypt, encrypt } from "./aes-gcm.js";

const decipherSpies: {
  update: MockInstance<Decipheriv["update"]>;
  final: MockInstance<Decipheriv["final"]>;
}[] = [];

vi.mock("node:crypto", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:crypto")>();
  return {
    ...original,
    createDecipheriv: (...args: Parameters<typeof original.createDecipheriv>) => {
      const decipher = original.createDecipheriv(...args);
      decipherSpies.push({
        update: vi.spyOn(decipher, "update"),
        final: vi.spyOn(decipher, "final"),
      });
      return decipher;
    },
  };
});

const validKey = new Uint8Array(randomBytes(AES_KEY_LENGTH));
const aad = "test-aad";

/** What the last decrypt's decipher returned from `update` and `final`, by reference. */
function lastDecipherOutput(): { update: Buffer; final: Buffer | undefined } {
  const spies = decipherSpies.at(-1);
  const update: unknown = spies?.update.mock.results[0]?.value;
  const final = spies?.final.mock.results[0];
  const finalValue: unknown = final?.type === "return" ? final.value : undefined;
  return { update: update as Buffer, final: finalValue as Buffer | undefined };
}

describe("encrypt", () => {
  it("returns ciphertext, iv, and tag", () => {
    const plaintext = new Uint8Array(Buffer.from("hello world"));
    const result = encrypt(validKey, plaintext, aad);

    expect(result.ciphertext).toBeInstanceOf(Uint8Array);
    expect(result.iv).toBeInstanceOf(Uint8Array);
    expect(result.tag).toBeInstanceOf(Uint8Array);
    expect(result.iv.length).toBe(12);
    expect(result.tag.length).toBe(16);
  });

  it("produces different ciphertext for the same plaintext (fresh IV)", () => {
    const plaintext = new Uint8Array(Buffer.from("same input"));
    const r1 = encrypt(validKey, plaintext, aad);
    const r2 = encrypt(validKey, plaintext, aad);

    expect(Buffer.from(r1.iv).equals(Buffer.from(r2.iv))).toBe(false);
    expect(Buffer.from(r1.ciphertext).equals(Buffer.from(r2.ciphertext))).toBe(false);
  });

  it("rejects a key that is not 32 bytes", () => {
    const shortKey = new Uint8Array(16);
    const plaintext = new Uint8Array(Buffer.from("data"));

    expect(() => encrypt(shortKey, plaintext, aad)).toThrow("AES key must be 32 bytes");
  });

  it("refuses a key of the wrong length in the vault's words and numbers", () => {
    let thrown: unknown;
    try {
      encrypt(new Uint8Array(16), new Uint8Array(Buffer.from("data")), aad);
    } catch (err) {
      thrown = err;
    }

    expect((thrown as Error).message).toBe("AES key must be 32 bytes, got 16");
    expect(recordOf(thrown)).toBeDefined();
  });

  it("handles empty plaintext", () => {
    const result = encrypt(validKey, new Uint8Array(0), aad);
    expect(result.ciphertext.length).toBe(0);
    expect(result.tag.length).toBe(16);
  });
});

describe("decrypt", () => {
  it("roundtrips correctly", () => {
    const plaintext = new Uint8Array(Buffer.from("secret data 123"));
    const { ciphertext, iv, tag } = encrypt(validKey, plaintext, aad);
    const result = decrypt(validKey, ciphertext, iv, tag, aad);

    expect(Buffer.from(result).toString()).toBe("secret data 123");
  });

  it("roundtrips empty plaintext", () => {
    const plaintext = new Uint8Array(0);
    const { ciphertext, iv, tag } = encrypt(validKey, plaintext, aad);
    const result = decrypt(validKey, ciphertext, iv, tag, aad);
    expect(result.length).toBe(0);
  });

  it("fails with wrong key", () => {
    const plaintext = new Uint8Array(Buffer.from("data"));
    const { ciphertext, iv, tag } = encrypt(validKey, plaintext, aad);

    const wrongKey = new Uint8Array(randomBytes(AES_KEY_LENGTH));
    expect(() => decrypt(wrongKey, ciphertext, iv, tag, aad)).toThrow("decryption failed");
  });

  it("fails with wrong AAD", () => {
    const plaintext = new Uint8Array(Buffer.from("data"));
    const { ciphertext, iv, tag } = encrypt(validKey, plaintext, aad);

    expect(() => decrypt(validKey, ciphertext, iv, tag, "wrong-aad")).toThrow("decryption failed");
  });

  it("fails with tampered ciphertext", () => {
    const plaintext = new Uint8Array(Buffer.from("data"));
    const { ciphertext, iv, tag } = encrypt(validKey, plaintext, aad);

    const tampered = new Uint8Array(ciphertext);
    tampered[0] = (tampered[0] ?? 0) ^ 0xff;

    expect(() => decrypt(validKey, tampered, iv, tag, aad)).toThrow("decryption failed");
  });

  it("fails with tampered tag", () => {
    const plaintext = new Uint8Array(Buffer.from("data"));
    const { ciphertext, iv, tag } = encrypt(validKey, plaintext, aad);

    const tamperedTag = new Uint8Array(tag);
    tamperedTag[0] = (tamperedTag[0] ?? 0) ^ 0xff;

    expect(() => decrypt(validKey, ciphertext, iv, tamperedTag, aad)).toThrow("decryption failed");
  });

  it("rejects invalid key length", () => {
    expect(() =>
      decrypt(new Uint8Array(16), new Uint8Array(10), new Uint8Array(12), new Uint8Array(16), aad),
    ).toThrow("AES key must be 32 bytes");
  });

  it("rejects invalid IV length", () => {
    expect(() =>
      decrypt(validKey, new Uint8Array(10), new Uint8Array(8), new Uint8Array(16), aad),
    ).toThrow("IV must be 12 bytes");
  });

  it("rejects invalid tag length", () => {
    expect(() =>
      decrypt(validKey, new Uint8Array(10), new Uint8Array(12), new Uint8Array(8), aad),
    ).toThrow("Auth tag must be 16 bytes");
  });

  it.each([
    {
      what: "a key of the wrong length",
      args: [new Uint8Array(16), new Uint8Array(10), new Uint8Array(12), new Uint8Array(16)],
      text: "AES key must be 32 bytes, got 16",
    },
    {
      what: "an IV of the wrong length",
      args: [validKey, new Uint8Array(10), new Uint8Array(8), new Uint8Array(16)],
      text: "IV must be 12 bytes, got 8",
    },
    {
      what: "a tag of the wrong length",
      args: [validKey, new Uint8Array(10), new Uint8Array(12), new Uint8Array(8)],
      text: "Auth tag must be 16 bytes, got 8",
    },
    {
      what: "a tag that does not verify",
      args: [validKey, new Uint8Array(10), new Uint8Array(12), new Uint8Array(16)],
      text: "Encryption error: AES-GCM decryption failed (auth tag mismatch or corrupted)",
    },
  ] as const)("refuses $what in the vault's words and numbers", ({ args, text }) => {
    let thrown: unknown;
    try {
      decrypt(args[0], args[1], args[2], args[3], aad);
    } catch (err) {
      thrown = err;
    }

    expect((thrown as Error).message).toBe(text);
    expect(recordOf(thrown)).toBeDefined();
  });
});

describe("decrypt — the plaintext buffers it leaves", () => {
  const PLAINTEXT = "the plaintext the decipher hands back";

  it("a success zeroes what update and final returned and answers one buffer of its own", () => {
    const { ciphertext, iv, tag } = encrypt(validKey, new Uint8Array(Buffer.from(PLAINTEXT)), aad);

    const result = decrypt(validKey, ciphertext, iv, tag, aad);

    const { update, final } = lastDecipherOutput();
    expect(update.length).toBe(PLAINTEXT.length);
    expect(allZero(update)).toBe(true);
    expect(final).toBeInstanceOf(Buffer);
    expect(allZero(final as Buffer)).toBe(true);
    expect(Buffer.from(result).toString("utf8")).toBe(PLAINTEXT);
    expect(result.buffer.byteLength).toBe(result.byteLength);
  });

  it("a tag that does not verify zeroes what update returned and answers ENCRYPTION_ERROR", async () => {
    const { ciphertext, iv, tag } = encrypt(validKey, new Uint8Array(Buffer.from(PLAINTEXT)), aad);
    const badTag = new Uint8Array(tag);
    badTag[0] = (badTag[0] ?? 0) ^ 0xff;

    await expectVaultError(
      () => decrypt(validKey, ciphertext, iv, badTag, aad),
      ErrorCode.ENCRYPTION_ERROR,
    );

    const { update } = lastDecipherOutput();
    expect(update.length).toBe(PLAINTEXT.length);
    expect(allZero(update)).toBe(true);
  });
});

describe("AAD binding", () => {
  it("different AAD strings produce different ciphertext", () => {
    const plaintext = new Uint8Array(Buffer.from("data"));
    const r1 = encrypt(validKey, plaintext, "aad-1");
    const r2 = encrypt(validKey, plaintext, "aad-2");

    // Decrypt with matching AAD works
    const d1 = decrypt(validKey, r1.ciphertext, r1.iv, r1.tag, "aad-1");
    const d2 = decrypt(validKey, r2.ciphertext, r2.iv, r2.tag, "aad-2");
    expect(Buffer.from(d1).toString()).toBe("data");
    expect(Buffer.from(d2).toString()).toBe("data");

    // Decrypt with swapped AAD fails
    expect(() => decrypt(validKey, r1.ciphertext, r1.iv, r1.tag, "aad-2")).toThrow(
      "decryption failed",
    );
  });
});
