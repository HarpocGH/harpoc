import { ErrorCode, MAX_PEM_TEXT_BYTES } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { describe, expect, it } from "vitest";
import { assertCertificatePemFits, isOverPemTextCap } from "./pem-text.js";

const AT_CAP = "é".repeat(MAX_PEM_TEXT_BYTES / 2);

describe("the cap of a PEM text", () => {
  it.each([
    { what: "a text", as: (text: string): string | Buffer => text },
    { what: "its bytes", as: (text: string): string | Buffer => Buffer.from(text) },
  ])("$what of 262144 bytes in UTF-8 is within it, one of a byte more over it", ({ as }) => {
    expect(isOverPemTextCap(as(""))).toBe(false);
    expect(isOverPemTextCap(as(AT_CAP))).toBe(false);
    expect(isOverPemTextCap(as(`${AT_CAP} `))).toBe(true);
  });

  it.each([undefined, null, 7, {}])(
    "what code without the types hands in place of a text is left to its reader: %s",
    (value) => {
      expect(isOverPemTextCap(value as never)).toBe(false);
    },
  );

  it("a certificate's text over it is refused CERT_INVALID in words that name the limit alone", async () => {
    expect(assertCertificatePemFits(AT_CAP)).toBeUndefined();

    const err = await expectVaultError(
      () => assertCertificatePemFits(`${AT_CAP} `),
      ErrorCode.CERT_INVALID,
    );

    expect(err.message).toBe("Certificate invalid: certificate PEM is over 262144 bytes");
  });
});
