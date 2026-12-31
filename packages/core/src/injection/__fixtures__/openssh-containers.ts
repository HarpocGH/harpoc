import { generateKeyPairSync, generatePrimeSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import {
  ecdsaPublicKeyBlob,
  rsaPublicKeyBlob,
  writeMpint,
  writeString,
  writeUint32,
} from "../ssh-agent/ssh-wire.js";

export const NODE_CURVE = {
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

/** The parts of a hybrid key `ssh-mldsa44-ed25519` made at run time: each its ML-DSA-44 half with its Ed25519 half behind it. */
export interface CompositeParts {
  seeds: Buffer;
  publicPart: Buffer;
}

/** What a hybrid key's container names in place of its key's own: the public section's public part, the private section's, the private field. */
export interface CompositeSwap {
  publicSection?: Buffer;
  publicField?: Buffer;
  seeds?: Buffer;
}

function part(value: unknown): Buffer {
  return Buffer.from(value as string, "base64url");
}

export function armor(body: Buffer): string {
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString("base64")}\n-----END OPENSSH PRIVATE KEY-----`;
}

/** What a container holds around its key's fields in place of what `ssh-keygen` writes there. */
export interface Framing {
  kdf?: string;
  comment?: string;
  /** The padding of the private section, which is `missing` bytes short of a block: never 0 unless a comment is given. */
  padding?: (missing: number) => Buffer;
  /** Bytes behind the private section. */
  tail?: Buffer;
}

const BLOCK_BYTES = 8;

/** The padding `ssh-keygen` writes: each byte its own position, counted from 1. */
export function countedPadding(bytes: number): Buffer {
  return Buffer.from(Array.from({ length: bytes }, (_, at) => (at + 1) & 0xff));
}

/** An unencrypted one-key `openssh-key-v1` container: `publicBlob` its public section, `fields` its private section's after the check pair. */
export function containerFramed(framing: Framing, publicBlob: Buffer, ...fields: Buffer[]): string {
  const { kdf = "none", padding = countedPadding, tail = Buffer.alloc(0) } = framing;
  const section = (comment: string): Buffer =>
    Buffer.concat([writeUint32(7), writeUint32(7), ...fields, writeString(comment)]);
  const fills = section("comment").length % BLOCK_BYTES === 0;
  const priv = section(framing.comment ?? (fills ? "a comment" : "comment"));
  const missing = (BLOCK_BYTES - (priv.length % BLOCK_BYTES)) % BLOCK_BYTES;
  return armor(
    Buffer.concat([
      Buffer.from("openssh-key-v1\0", "binary"),
      writeString("none"),
      writeString(kdf),
      writeString(""),
      writeUint32(1),
      writeString(publicBlob),
      writeString(Buffer.concat([priv, padding(missing)])),
      tail,
    ]),
  );
}

/** {@link containerFramed} as `ssh-keygen` frames it. */
export function containerWithPublic(publicBlob: Buffer, ...fields: Buffer[]): string {
  return containerFramed({}, publicBlob, ...fields);
}

/** {@link containerWithPublic} whose public section is empty. */
export function container(...fields: Buffer[]): string {
  return containerWithPublic(Buffer.alloc(0), ...fields);
}

export function rsaParts(modulusLength = 2048): RsaParts {
  const jwk = generateKeyPairSync("rsa", { modulusLength }).privateKey.export({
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

/** {@link rsaParts} of a public exponent that node does not generate a key for; `e` a prime. */
export function rsaPartsOfExponent(modulusLength: number, e: bigint): RsaParts {
  const own = rsaParts(modulusLength);
  const lessOne = (prime: Buffer): bigint => BigInt(`0x${prime.toString("hex")}`) - 1n;
  return { ...own, e: bytesOf(e), d: bytesOf(inverse(e, lessOne(own.p) * lessOne(own.q))) };
}

export function rsaPartsOfPrimes(p: bigint, q: bigint, e: bigint): RsaParts {
  const d = inverse(e, (p - 1n) * (q - 1n));
  const [n, exponent, own, iqmp, first, second] = [p * q, e, d, inverse(q, p), p, q].map(bytesOf);
  return { n, e: exponent, d: own, iqmp, p: first, q: second } as RsaParts;
}

/** A prime of `bits` bits of which 65537 can be an RSA key's exponent. */
export function primeOf(bits: number): bigint {
  for (;;) {
    const prime = generatePrimeSync(bits, { bigint: true });
    if ((prime - 1n) % 65537n !== 0n) return prime;
  }
}

/**
 * An RSA key whose two primes are one number, `d` inverted modulo p(p − 1): no coefficient can be worked
 * out of them, and OpenSSL signs by `d` alone.
 */
export function rsaPartsOfOnePrimeTwice(): RsaParts {
  const p = primeOf(513);
  const numbers = [p * p, 65537n, inverse(65537n, p * (p - 1n)), 5n, p, p].map(bytesOf);
  const [n, e, d, iqmp, first, second] = numbers;
  return { n, e, d, iqmp, p: first, q: second } as RsaParts;
}

/** (p − 1)(q − 1), modulo which an RSA key's two exponents can be written longer. */
export function rsaExponentsModulus({ p, q }: RsaParts): bigint {
  return (numberOf(p) - 1n) * (numberOf(q) - 1n);
}

/** The least number of more than `bits` bits that is `value` modulo `modulus`. */
export function longerThan(bits: number, value: Buffer, modulus: bigint): Buffer {
  const least = 1n << BigInt(bits);
  const over = (((numberOf(value) - least) % modulus) + modulus) % modulus;
  return bytesOf(least + over);
}

export function numberOf(magnitude: Buffer): bigint {
  return magnitude.length === 0 ? 0n : BigInt(`0x${magnitude.toString("hex")}`);
}

export function inverse(value: bigint, modulus: bigint): bigint {
  let [r, next] = [modulus, value];
  let [t, nextT] = [0n, 1n];
  while (next !== 0n) {
    const quotient = r / next;
    [r, next] = [next, r - quotient * next];
    [t, nextT] = [nextT, t - quotient * nextT];
  }
  return ((t % modulus) + modulus) % modulus;
}

export function bytesOf(value: bigint): Buffer {
  const hex = value.toString(16);
  return Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex");
}

/** `own` in an OpenSSH container whose public section and private section name its modulus and exponent, `swap`'s in their place where given. */
export function rsaContainer(own: RsaParts, swap: RsaSwap = {}, framing: Framing = {}): string {
  return containerFramed(
    framing,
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
export function ecdsaContainer(
  own: EcdsaParts,
  swap: EcdsaSwap = {},
  framing: Framing = {},
): string {
  return containerFramed(
    framing,
    ecdsaPublicKeyBlob(own.curve, swap.publicSection ?? own.point),
    writeString(`ecdsa-sha2-${own.curve}`),
    writeString(own.curve),
    writeString(swap.point ?? own.point),
    writeMpint(own.d),
  );
}

export function compositeParts(): CompositeParts {
  const jwkOf = ({ privateKey }: { privateKey: KeyObject }): Record<string, unknown> =>
    privateKey.export({ format: "jwk" }) as Record<string, unknown>;
  const mlDsa = jwkOf(generateKeyPairSync("ml-dsa-44"));
  const ed25519 = jwkOf(generateKeyPairSync("ed25519"));
  return {
    seeds: Buffer.concat([part(mlDsa.priv), part(ed25519.d)]),
    publicPart: Buffer.concat([part(mlDsa.pub), part(ed25519.x)]),
  };
}

/** `own` in an OpenSSH container whose public section and private section name its public part, `swap`'s in their place where given. */
export function compositeContainer(
  own: CompositeParts,
  swap: CompositeSwap = {},
  framing: Framing = {},
): string {
  const type = writeString("ssh-mldsa44-ed25519");
  return containerFramed(
    framing,
    Buffer.concat([type, writeString(swap.publicSection ?? own.publicPart)]),
    type,
    writeString(swap.publicField ?? own.publicPart),
    writeString(swap.seeds ?? own.seeds),
  );
}
