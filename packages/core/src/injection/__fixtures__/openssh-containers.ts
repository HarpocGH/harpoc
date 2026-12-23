import { generateKeyPairSync } from "node:crypto";
import {
  ecdsaPublicKeyBlob,
  rsaPublicKeyBlob,
  writeMpint,
  writeString,
  writeUint32,
} from "../ssh-agent/ssh-wire.js";

const NODE_CURVE = {
  nistp256: "prime256v1",
  nistp384: "secp384r1",
  nistp521: "secp521r1",
} as const;

export type EcdsaCurve = keyof typeof NODE_CURVE;

export const CURVES = ["nistp256", "nistp384", "nistp521"] as const;

export const NISTP256_POINT = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 7)]);

/** The parts of an RSA key pair made at run time, each the magnitude its JWK holds. */
export interface RsaParts {
  n: Buffer;
  e: Buffer;
  d: Buffer;
  iqmp: Buffer;
  p: Buffer;
  q: Buffer;
}

/** What an RSA container names in place of its key's own: the public section's modulus and exponent, the private section's `n` and `e`. */
export interface RsaSwap {
  publicSection?: { n?: Buffer; e?: Buffer };
  n?: Buffer;
  e?: Buffer;
}

/** The parts of an ECDSA key pair made at run time: its uncompressed point and its scalar at the curve's length. */
export interface EcdsaParts {
  curve: EcdsaCurve;
  point: Buffer;
  d: Buffer;
}

/** What an ECDSA container names in place of its key's own: the public section's point, the private section's. */
export interface EcdsaSwap {
  publicSection?: Buffer;
  point?: Buffer;
}

function part(value: unknown): Buffer {
  return Buffer.from(value as string, "base64url");
}

export function armor(body: Buffer): string {
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString("base64")}\n-----END OPENSSH PRIVATE KEY-----`;
}

/** An unencrypted one-key `openssh-key-v1` container: `publicBlob` its public section, `fields` its private section's after the check pair. */
export function containerWithPublic(publicBlob: Buffer, ...fields: Buffer[]): string {
  const priv = Buffer.concat([writeUint32(7), writeUint32(7), ...fields, writeString("comment")]);
  return armor(
    Buffer.concat([
      Buffer.from("openssh-key-v1\0", "binary"),
      writeString("none"),
      writeString("none"),
      writeString(""),
      writeUint32(1),
      writeString(publicBlob),
      writeString(priv),
    ]),
  );
}

/** {@link containerWithPublic} whose public section is empty. */
export function container(...fields: Buffer[]): string {
  return containerWithPublic(Buffer.alloc(0), ...fields);
}

export function rsaParts(): RsaParts {
  const jwk = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({
    format: "jwk",
  });
  return {
    n: part(jwk.n),
    e: part(jwk.e),
    d: part(jwk.d),
    iqmp: part(jwk.qi),
    p: part(jwk.p),
    q: part(jwk.q),
  };
}

/** `own` in an OpenSSH container whose public section and private section name its modulus and exponent, `swap`'s in their place where given. */
export function rsaContainer(own: RsaParts, swap: RsaSwap = {}): string {
  return containerWithPublic(
    rsaPublicKeyBlob(swap.publicSection?.e ?? own.e, swap.publicSection?.n ?? own.n),
    writeString("ssh-rsa"),
    writeMpint(swap.n ?? own.n),
    writeMpint(swap.e ?? own.e),
    writeMpint(own.d),
    writeMpint(own.iqmp),
    writeMpint(own.p),
    writeMpint(own.q),
  );
}

export function ecdsaParts(curve: EcdsaCurve): EcdsaParts {
  const jwk = generateKeyPairSync("ec", { namedCurve: NODE_CURVE[curve] }).privateKey.export({
    format: "jwk",
  });
  return {
    curve,
    point: Buffer.concat([Buffer.from([0x04]), part(jwk.x), part(jwk.y)]),
    d: part(jwk.d),
  };
}

/** `own` in an OpenSSH container whose public section and private section name its point, `swap`'s in their place where given. */
export function ecdsaContainer(own: EcdsaParts, swap: EcdsaSwap = {}): string {
  return containerWithPublic(
    ecdsaPublicKeyBlob(own.curve, swap.publicSection ?? own.point),
    writeString(`ecdsa-sha2-${own.curve}`),
    writeString(own.curve),
    writeString(swap.point ?? own.point),
    writeMpint(own.d),
  );
}
