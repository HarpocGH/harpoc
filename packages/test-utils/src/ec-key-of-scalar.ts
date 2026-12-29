import { createPrivateKey } from "node:crypto";
import { derChildren } from "@harpoc/shared";
import type { DerTlv } from "@harpoc/shared";
import { element, pemOf } from "./der-element.js";

const TAG_OCTET_STRING = 0x04;
const TAG_SEQUENCE = 0x30;
const PKCS8_VERSION = Buffer.from("020100", "hex");
const OID_EC_PUBLIC_KEY = Buffer.from("06072a8648ce3d0201", "hex");

/** RFC 5915's ECPrivateKey by itself, or inside RFC 5958's PKCS#8. */
export type EcKeyForm = "SEC1" | "PKCS#8";

/**
 * `privateKeyPem`, an EC key's, written anew with the scalar `change` makes of its own. The curve
 * and the public point stay, so the certificate and the request of the key name the new text's
 * public part too. Node writes no key itself whose scalar is longer than its curve.
 */
export function ecKeyOfScalar(
  privateKeyPem: string,
  change: (scalar: Buffer) => Buffer,
  form: EcKeyForm = "PKCS#8",
): string {
  const sec1 = createPrivateKey(privateKeyPem).export({ type: "sec1", format: "der" });
  const [version, scalar, curve, point] = derChildren(sec1, 0) as [DerTlv, DerTlv, DerTlv, DerTlv];
  const whole = ({ start, end }: DerTlv): Buffer => sec1.subarray(start, end);
  const inside = ({ contentStart, end }: DerTlv): Buffer => sec1.subarray(contentStart, end);
  const changed = element(TAG_OCTET_STRING, change(inside(scalar)));

  if (form === "SEC1") {
    return pemOf(
      "EC PRIVATE KEY",
      element(TAG_SEQUENCE, whole(version), changed, whole(curve), whole(point)),
    );
  }
  const ecPrivateKey = element(TAG_SEQUENCE, whole(version), changed, whole(point));
  return pemOf(
    "PRIVATE KEY",
    element(
      TAG_SEQUENCE,
      PKCS8_VERSION,
      element(TAG_SEQUENCE, OID_EC_PUBLIC_KEY, inside(curve)),
      element(TAG_OCTET_STRING, ecPrivateKey),
    ),
  );
}

/** The key's scalar behind a byte of 1: a byte longer than its curve. */
export function longScalarKey(privateKeyPem: string, form?: EcKeyForm): string {
  return ecKeyOfScalar(privateKeyPem, (scalar) => Buffer.concat([Buffer.from([1]), scalar]), form);
}
