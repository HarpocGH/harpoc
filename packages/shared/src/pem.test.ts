import { describe, expect, it } from "vitest";

import { ENCRYPTED_KEY_IMPORT_REFUSAL, isEncryptedPrivateKeyPem, requestPemBody } from "./pem.js";

describe("isEncryptedPrivateKeyPem", () => {
  it("detects a PKCS#8 encrypted private key", () => {
    const pem =
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE...\n-----END ENCRYPTED PRIVATE KEY-----";
    expect(isEncryptedPrivateKeyPem(pem)).toBe(true);
  });

  it("detects a legacy PEM with a Proc-Type: 4,ENCRYPTED header", () => {
    const pem =
      "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,...\n\nMIIE...\n-----END RSA PRIVATE KEY-----";
    expect(isEncryptedPrivateKeyPem(pem)).toBe(true);
  });

  it("returns false for a plain unencrypted private key", () => {
    const pem = "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----";
    expect(isEncryptedPrivateKeyPem(pem)).toBe(false);
  });

  it("returns false for a certificate", () => {
    const pem = "-----BEGIN CERTIFICATE-----\nMIIE...\n-----END CERTIFICATE-----";
    expect(isEncryptedPrivateKeyPem(pem)).toBe(false);
  });
});

describe("ENCRYPTED_KEY_IMPORT_REFUSAL", () => {
  it("is the refusal text word for word", () => {
    expect(ENCRYPTED_KEY_IMPORT_REFUSAL).toBe(
      "private_key_pem is passphrase-protected — decrypt it first or import via 'harpoc cert import', which prompts for the passphrase",
    );
  });
});

describe("requestPemBody", () => {
  const block = (label: string, body = "MIIB\nWDCC"): string =>
    `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
  const REQUEST = block("CERTIFICATE REQUEST");

  it.each([
    ["the block alone", REQUEST, "\nMIIB\nWDCC\n"],
    ["the label NEW CERTIFICATE REQUEST", block("NEW CERTIFICATE REQUEST"), "\nMIIB\nWDCC\n"],
    ["text before and behind it", `Subject: CN = a\n${REQUEST}end\n`, "\nMIIB\nWDCC\n"],
    ["lines that end in CR LF", REQUEST.replaceAll("\n", "\r\n"), "\r\nMIIB\r\nWDCC\r\n"],
    ["a certificate before it", `${block("CERTIFICATE", "AAAA")}${REQUEST}`, "\nMIIB\nWDCC\n"],
    [
      "a second request behind it",
      `${REQUEST}${block("CERTIFICATE REQUEST", "AAAA")}`,
      "\nMIIB\nWDCC\n",
    ],
  ])("answers the first request's base64: %s", (_label, text, body) => {
    expect(requestPemBody(text)).toBe(body);
  });

  it.each([
    ["an empty text", ""],
    ["base64 without its boundaries", "MIIBWDCC"],
    ["a certificate", block("CERTIFICATE")],
    ["a request without its end line", REQUEST.slice(0, REQUEST.indexOf("-----END"))],
    ["an end line of the other label", REQUEST.replace("END CERT", "END NEW CERT")],
    ["a body that is no base64", block("CERTIFICATE REQUEST", "Proc-Type: 4,ENCRYPTED")],
  ])("answers undefined for %s", (_label, text) => {
    expect(requestPemBody(text)).toBeUndefined();
  });
});
