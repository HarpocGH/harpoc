/**
 * Passphrase-protected private-key PEM detection: PKCS#8 "ENCRYPTED PRIVATE KEY"
 * and legacy PEM "Proc-Type: 4,ENCRYPTED". OpenSSH-format encryption is not
 * header-detectable here and is refused downstream by the key parser.
 * This file also carries the shared import-refusal text
 * (`ENCRYPTED_KEY_IMPORT_REFUSAL`), so the REST and SDK surfaces cannot drift apart.
 */
export function isEncryptedPrivateKeyPem(pem: string): boolean {
  return (
    pem.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----") ||
    /Proc-Type:\s*4\s*,\s*ENCRYPTED/i.test(pem)
  );
}

/**
 * Refusal text for passphrase-protected private keys on the REST/SDK import
 * paths. One constant so the surfaces cannot drift apart.
 */
export const ENCRYPTED_KEY_IMPORT_REFUSAL =
  "private_key_pem is passphrase-protected — decrypt it first or import via 'harpoc cert import', which prompts for the passphrase";

/** The two labels of RFC 7468 § 7. */
const REQUEST_PEM =
  /-----BEGIN (NEW )?CERTIFICATE REQUEST-----([A-Za-z0-9+/=\s]+)-----END \1CERTIFICATE REQUEST-----/;

/**
 * The base64 text of the first PKCS#10 request in a PEM text, its line ends in it; `undefined`
 * where the text holds none. What stands around the block is passed over (RFC 7468 § 2).
 */
export function requestPemBody(pem: string): string | undefined {
  return REQUEST_PEM.exec(pem)?.[2];
}
