import { describe, expect, it, vi } from "vitest";
import { createPrivateKey } from "node:crypto";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { generateCertKeyPair, mlDsaKeyPair } from "./key-pair.js";

// The error of a Node without ML-DSA, as thrown by 22.24.0 and by 24.0.0 on OpenSSL 3.0.16.
vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  const generate = actual.generateKeyPairSync as (type: string, options: unknown) => unknown;
  return {
    ...actual,
    generateKeyPairSync: (type: string, options: unknown): unknown => {
      if (!type.startsWith("ml-dsa-")) return generate(type, options);
      throw Object.assign(
        new TypeError(`The argument 'type' must be a supported key type. Received '${type}'`),
        { code: "ERR_INVALID_ARG_VALUE" },
      );
    },
  };
});

const NO_ML_DSA =
  "CSR generation failed: this Node.js cannot make an ML-DSA key (it needs OpenSSL 3.5 or later)";

describe("a key pair on a Node without ML-DSA", () => {
  it("a Node without ML-DSA answers one fixed error", async () => {
    const calls = [
      () => generateCertKeyPair({ algorithm: "ml-dsa" }),
      () => generateCertKeyPair({ algorithm: "ml-dsa", parameterSet: 44 }),
      () => mlDsaKeyPair(87),
    ];
    for (const call of calls) {
      const err = await expectVaultError(call, ErrorCode.CERT_CSR_FAILED);
      expect(err.message).toBe(NO_ML_DSA);
      expect(err.cause).toBeUndefined();
    }
  });

  it("makes the default key all the same", () => {
    const { privateKeyPem } = generateCertKeyPair();
    expect(createPrivateKey(privateKeyPem).asymmetricKeyDetails?.namedCurve).toBe("secp384r1");
  });
});
