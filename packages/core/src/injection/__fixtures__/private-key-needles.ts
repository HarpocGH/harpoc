import { createPrivateKey } from "node:crypto";
import ssh2 from "ssh2";
import type { ParsedKey } from "ssh2";

const { utils } = ssh2;

/** The forms of the key's private part a leak would take: the PEM's body lines, the scalar; with `wholePem` the PEM first. */
export function privateKeyNeedles(pem: string, options: { wholePem?: boolean } = {}): string[] {
  const lines = pem.split(/\r?\n/).filter((line) => line.length >= 16 && !line.startsWith("-----"));
  const parsed = utils.parseKey(pem) as ParsedKey;
  const jwk = createPrivateKey(parsed.getPrivatePEM()).export({ format: "jwk" });
  const scalar = Buffer.from(jwk.d as string, "base64url");
  return [
    ...(options.wholePem === true ? [pem] : []),
    ...lines,
    scalar.toString("base64url"),
    scalar.toString("base64"),
    scalar.toString("hex"),
  ];
}
