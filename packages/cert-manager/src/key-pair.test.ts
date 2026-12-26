import { describe, expect, it } from "vitest";
import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { generateCertKeyPair } from "./key-pair.js";
import type { KeyPairOptions } from "./key-pair.js";

// An ML-DSA key has no details: its type's name carries the parameter set.
function typeOf({ privateKeyPem }: { privateKeyPem: string }): unknown[] {
  const { asymmetricKeyType, asymmetricKeyDetails } = createPrivateKey(privateKeyPem);
  return [
    asymmetricKeyType,
    asymmetricKeyDetails?.namedCurve ?? asymmetricKeyDetails?.modulusLength,
  ];
}

describe("generateCertKeyPair", () => {
  it("generates RSA 2048 PEM pairs", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "rsa",
      modulusLength: 2048,
    });
    expect(privateKeyPem).toMatch(/^-----BEGIN PRIVATE KEY-----\n/);
    expect(publicKeyPem).toMatch(/^-----BEGIN PUBLIC KEY-----\n/);
    const key = createPrivateKey(privateKeyPem);
    expect(key.asymmetricKeyType).toBe("rsa");
    expect(key.asymmetricKeyDetails?.modulusLength).toBe(2048);
    expect(createPublicKey(publicKeyPem).asymmetricKeyDetails?.modulusLength).toBe(2048);
  });

  it("generates RSA 4096 on request", () => {
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "rsa", modulusLength: 4096 });
    expect(createPrivateKey(privateKeyPem).asymmetricKeyDetails?.modulusLength).toBe(4096);
  });

  it("generates EC P-256 and P-384 on request", () => {
    expect(typeOf(generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" }))).toEqual([
      "ec",
      "prime256v1",
    ]);
    expect(typeOf(generateCertKeyPair({ algorithm: "ec", namedCurve: "P-384" }))).toEqual([
      "ec",
      "secp384r1",
    ]);
  });

  it.each([44, 65, 87] as const)("generates an ML-DSA-%i PEM pair on request", (parameterSet) => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "ml-dsa",
      parameterSet,
    });
    expect(privateKeyPem).toMatch(/^-----BEGIN PRIVATE KEY-----\n/);
    expect(publicKeyPem).toMatch(/^-----BEGIN PUBLIC KEY-----\n/);
    expect(createPrivateKey(privateKeyPem).asymmetricKeyType).toBe(`ml-dsa-${parameterSet}`);
    const message = Buffer.from("one pair");
    expect(verify(null, message, publicKeyPem, sign(null, message, privateKeyPem))).toBe(true);
  });

  it("the defaults are EC P-384, RSA 3072 and ML-DSA-65", () => {
    expect(typeOf(generateCertKeyPair())).toEqual(["ec", "secp384r1"]);
    expect(typeOf(generateCertKeyPair({ algorithm: "rsa" }))).toEqual(["rsa", 3072]);
    expect(typeOf(generateCertKeyPair({ algorithm: "ml-dsa" }))).toEqual(["ml-dsa-65", undefined]);
  });

  it("a parameter without an algorithm is read against EC", () => {
    expect(typeOf(generateCertKeyPair({ namedCurve: "P-256" }))).toEqual(["ec", "prime256v1"]);
  });

  it.each<[KeyPairOptions, string]>([
    [{ modulusLength: 4096 }, 'modulusLength applies only to algorithm "rsa"'],
    [{ algorithm: "ml-dsa", modulusLength: 3072 }, 'modulusLength applies only to algorithm "rsa"'],
    [{ algorithm: "rsa", namedCurve: "P-384" }, 'namedCurve applies only to algorithm "ec"'],
    [{ algorithm: "ec", parameterSet: 65 }, 'parameterSet applies only to algorithm "ml-dsa"'],
  ])("a parameter of another algorithm is refused: %j", async (options, words) => {
    const err = await expectVaultError(
      () => generateCertKeyPair(options),
      ErrorCode.CERT_CSR_FAILED,
    );
    expect(err.message).toBe(`CSR generation failed: ${words}`);
  });

  it.each(["ML-DSA", "mldsa", "ed25519"])(
    "an algorithm that is not listed is refused: %s",
    async (algorithm) => {
      const err = await expectVaultError(
        () => generateCertKeyPair({ algorithm } as unknown as KeyPairOptions),
        ErrorCode.CERT_CSR_FAILED,
      );
      expect(err.message).toBe("CSR generation failed: algorithm must be one of rsa, ec, ml-dsa");
    },
  );

  it.each([
    [{ algorithm: "rsa", modulusLength: 1024 }, "modulusLength must be one of 2048, 3072, 4096"],
    [{ algorithm: "ec", namedCurve: "P-521" }, "namedCurve must be one of P-256, P-384"],
    [{ algorithm: "ml-dsa", parameterSet: 66 }, "parameterSet must be one of 44, 65, 87"],
  ])("a value outside its table is refused: %j", async (options, words) => {
    const err = await expectVaultError(
      () => generateCertKeyPair(options as KeyPairOptions),
      ErrorCode.CERT_CSR_FAILED,
    );
    expect(err.message).toBe(`CSR generation failed: ${words}`);
  });

  it.each([{ algorithm: null }, { algorithm: "rsa", modulusLength: null }])(
    "null is no choice and does not stand for the default: %j",
    async (options) => {
      await expectVaultError(
        () => generateCertKeyPair(options as unknown as KeyPairOptions),
        ErrorCode.CERT_CSR_FAILED,
      );
    },
  );
});
