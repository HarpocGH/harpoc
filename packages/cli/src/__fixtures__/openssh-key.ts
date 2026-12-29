import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";

export const OPENSSH_MAGIC = Buffer.from("openssh-key-v1\0", "binary");

/** The private-key files `ssh-keygen` wrote without a passphrase among core's SSH fixtures. */
export const KEYGEN_FIXTURES = [
  "ecdsa256_openssh",
  "ecdsa256_pem",
  "ecdsa384_openssh",
  "ecdsa521_openssh",
  "ed25519_openssh",
  "mldsa44_ed25519_openssh",
  "rsa_openssh",
  "rsa_pem",
] as const;

/**
 * The path of one of core's SSH fixtures, read where it stands and never copied: core is a
 * declared dependency of this package, and its build task, which this package's test task
 * depends on, hashes the file.
 */
export function coreSshFixturePath(name: (typeof KEYGEN_FIXTURES)[number]): string {
  return fileURLToPath(
    new URL(`../../../core/src/injection/__fixtures__/ssh/${name}`, import.meta.url),
  );
}

function uint32(value: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
}

function field(data: Buffer | string): Buffer {
  const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  return Buffer.concat([uint32(bytes.length), bytes]);
}

function ed25519Pair(): { seed: Buffer; publicKey: Buffer } {
  const jwk = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
  return {
    seed: Buffer.from(jwk.d as string, "base64url"),
    publicKey: Buffer.from(jwk.x as string, "base64url"),
  };
}

/** `body` as an OpenSSH private-key file: the armor around its base64, a line feed at its end. */
export function opensshArmor(body: Buffer): string {
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString("base64")}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

/** `section` filled to a block of 8 bytes as `ssh-keygen` fills it: each byte its own position, from 1. */
function padded(section: Buffer): Buffer {
  const missing = (8 - (section.length % 8)) % 8;
  return Buffer.concat([section, Buffer.from([1, 2, 3, 4, 5, 6, 7].slice(0, missing))]);
}

/**
 * An unencrypted one-key `openssh-key-v1` file of an ed25519 key made at run time, written field by
 * field; with `foreignPublicSection` its public section names another key's public key.
 */
export function opensshEd25519Key(options: { foreignPublicSection?: boolean } = {}): string {
  const own = ed25519Pair();
  const named = options.foreignPublicSection ? ed25519Pair().publicKey : own.publicKey;
  const privateSection = Buffer.concat([
    uint32(7),
    uint32(7),
    field("ssh-ed25519"),
    field(own.publicKey),
    field(Buffer.concat([own.seed, own.publicKey])),
    field("comment"),
  ]);
  return opensshArmor(
    Buffer.concat([
      OPENSSH_MAGIC,
      field("none"),
      field("none"),
      field(""),
      uint32(1),
      field(Buffer.concat([field("ssh-ed25519"), field(named)])),
      field(padded(privateSection)),
    ]),
  );
}
