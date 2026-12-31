import { describe, expect, it } from "vitest";
import { ErrorCode, MAX_PEM_TEXT_BYTES } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { publicJwk, signJws } from "./acme/jws.js";
import { buildCsr } from "./csr-generator.js";
import { generateCertKeyPair } from "./key-pair.js";

describe("a private key's text over the cap, where a site has words of its own for a key that does not parse", () => {
  it.each([
    {
      site: "buildCsr",
      read: (privateKeyPem: string) => buildCsr({ privateKeyPem, commonName: "x.example.com" }),
    },
    {
      site: "signJws",
      read: (privateKeyPem: string) => signJws({ payload: "", protectedHeader: {}, privateKeyPem }),
    },
    { site: "publicJwk", read: publicJwk },
  ])(
    "$site takes a text of 262144 bytes and refuses one of a byte more CERT_INVALID, 400, in the words that name the limit",
    async ({ read }) => {
      const atCap = generateCertKeyPair({ algorithm: "ec" }).privateKeyPem.padEnd(
        MAX_PEM_TEXT_BYTES,
      );
      expect(() => read(atCap)).not.toThrow();

      const err = await expectVaultError(() => read(`${atCap} `), ErrorCode.CERT_INVALID);

      expect([err.statusCode, err.message]).toEqual([
        400,
        "Certificate invalid: private key PEM is over 262144 bytes",
      ]);
    },
  );
});
