import { sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { derChildren } from "@harpoc/shared";
import type { DerTlv } from "@harpoc/shared";
import { element, pemOf } from "./der-element.js";

const TAG_BIT_STRING = 0x03;
const TAG_SEQUENCE = 0x30;
/** Where a v3 certificate (RFC 5280 § 4.1) and a request (RFC 2986 § 4) name their key among their fields. */
const KEY_FIELD = { CERTIFICATE: 6, "CERTIFICATE REQUEST": 2 } as const;

/**
 * `pem`, a certificate or a request, written anew over the public key of `spki`. Its signature stays
 * and no longer holds; `signer`, an EC key, makes a new one, which holds where the text's algorithm
 * is ECDSA with SHA-256.
 */
export function overPublicKey(pem: string, spki: Buffer, signer?: KeyObject): string {
  const label = pem.includes("CERTIFICATE REQUEST") ? "CERTIFICATE REQUEST" : "CERTIFICATE";
  const der = Buffer.from(pem.replace(/-----[^-]+-----/g, ""), "base64");
  const partsOf = (at: number): Buffer[] =>
    (derChildren(der, at) as DerTlv[]).map(({ start, end }) => der.subarray(start, end));
  const [signed] = derChildren(der, 0) as [DerTlv];
  const fields = partsOf(signed.start);
  fields[KEY_FIELD[label]] = spki;
  const [, algorithm, signature] = partsOf(0) as [Buffer, Buffer, Buffer];
  const info = element(TAG_SEQUENCE, ...fields);
  const over = signer
    ? element(TAG_BIT_STRING, Buffer.alloc(1), sign("sha256", info, signer))
    : signature;
  return pemOf(label, element(TAG_SEQUENCE, info, algorithm, over));
}

/** `spki`, an EC key's, with the point at infinity for its public point: node reads it and writes no such key. */
export function atInfinity(spki: Buffer): Buffer {
  const [algorithm] = derChildren(spki, 0) as [DerTlv];
  return element(
    TAG_SEQUENCE,
    spki.subarray(algorithm.start, algorithm.end),
    element(TAG_BIT_STRING, Buffer.alloc(2)),
  );
}
