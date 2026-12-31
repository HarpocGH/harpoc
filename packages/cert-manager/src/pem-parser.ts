import { X509Certificate } from "node:crypto";
import { privateKeyFromPem } from "@harpoc/core";
import { certificateSubjectOf, VaultError } from "@harpoc/shared";

export interface ParsedCertificate {
  subject: string;
  issuer: string;
  serialNumber: string;
  notBefore: number;
  notAfter: number;
  sans: string[];
}

const BEGIN_CERTIFICATE = "-----BEGIN CERTIFICATE-----";
const END_CERTIFICATE = "-----END CERTIFICATE-----";

export function parseCertificate(pem: string): ParsedCertificate {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(pem);
  } catch {
    throw VaultError.certInvalid("certificate PEM is not parseable");
  }
  const sans = (cert.subjectAltName ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.startsWith("DNS:") || s.startsWith("IP Address:"))
    .map((s) => s.replace(/^DNS:|^IP Address:/, ""));
  return {
    subject: certificateSubjectOf(cert),
    issuer: cert.issuer,
    serialNumber: cert.serialNumber,
    notBefore: new Date(cert.validFrom).getTime(),
    notAfter: new Date(cert.validTo).getTime(),
    sans,
  };
}

const noCertificateBlock = (): VaultError => VaultError.certInvalid("no certificate block found");

/**
 * The certificate blocks of a text, each from a BEGIN mark to the first END mark behind it, found in
 * one pass. Never by a pattern: one that seeks the END mark anew from each BEGIN mark costs the square
 * of the text's length where none follows, minutes for a text of 4 MiB.
 */
export function splitChain(bundlePem: string): { leaf: string; chain: string | null } {
  // Code without the types can hand in a Buffer, whose blocks would be stored as bytes.
  if (typeof bundlePem !== "string") throw noCertificateBlock();
  const blocks: string[] = [];
  let begin = bundlePem.indexOf(BEGIN_CERTIFICATE);
  while (begin !== -1) {
    const end = bundlePem.indexOf(END_CERTIFICATE, begin + BEGIN_CERTIFICATE.length);
    if (end === -1) break;
    const behind = end + END_CERTIFICATE.length;
    blocks.push(bundlePem.slice(begin, behind));
    begin = bundlePem.indexOf(BEGIN_CERTIFICATE, behind);
  }
  const [leaf, ...rest] = blocks;
  if (leaf === undefined) throw noCertificateBlock();
  return { leaf, chain: rest.length > 0 ? rest.join("\n") : null };
}

export function assertKeyMatchesCert(privateKeyPem: string, certPem: string): void {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(certPem);
  } catch {
    throw VaultError.certInvalid("certificate PEM is not parseable");
  }
  const key = privateKeyFromPem(privateKeyPem);
  if (key === undefined) throw VaultError.certInvalid("private key PEM is not parseable");
  if (!cert.checkPrivateKey(key)) throw VaultError.certPrivateKeyMismatch();
}
