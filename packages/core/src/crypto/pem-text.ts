import { MAX_PEM_TEXT_BYTES, VaultError } from "@harpoc/shared";

/**
 * Whether a PEM text has more than {@link MAX_PEM_TEXT_BYTES} bytes in UTF-8. Ask it of the text as it
 * was given, before anything reads or trims it: that text is what the vault stores and reads again.
 * What code without the types hands in its place is left to the reader, which refuses it.
 */
export function isOverPemTextCap(pem: string | Buffer): boolean {
  const isText = typeof pem === "string" || Buffer.isBuffer(pem);
  return isText && Buffer.byteLength(pem, "utf8") > MAX_PEM_TEXT_BYTES;
}

/**
 * Refuses a certificate's text over the cap, where a caller hands one in and ahead of anything that
 * reads it. A stored text and a CA's answer are not asked: they are read as they are.
 */
export function assertCertificatePemFits(pem: string): void {
  if (isOverPemTextCap(pem)) {
    throw VaultError.certInvalid(`certificate PEM is over ${MAX_PEM_TEXT_BYTES} bytes`);
  }
}
