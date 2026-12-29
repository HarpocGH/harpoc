import type { PublicKeyDescriptor } from "@harpoc/shared";
import { bitsOf } from "../../crypto/pkcs8.js";
import {
  COMPOSITE_KEY_TYPE,
  ED25519_PUBLIC_BYTES,
  ML_DSA_44_PUBLIC_BYTES,
} from "./composite-key.js";
import { loadPrivateKey } from "./key-loader.js";
import { COORDINATE_BYTES, SshReader } from "./ssh-wire.js";

/** The hybrid draft's other type, of which the vault takes no key; a peer's blob can be one. */
const P384_COMPOSITE_KEY_TYPE = "ssh-mldsa87-p384";
const ML_DSA_87_PUBLIC_BYTES = 2592;

/** The length of an uncompressed point on each curve: a map, since a peer's blob names the curve asked. */
const POINT_BYTES: ReadonlyMap<string, number> = new Map(
  Object.entries(COORDINATE_BYTES).map(([curve, bytes]) => [curve, 1 + 2 * bytes]),
);
const UNCOMPRESSED_POINT = 0x04;

/**
 * What names the key of an SSH public-key blob, a peer's or a file's; `null` for a type without a
 * place in the table of key classes and for bytes that are no whole blob of the type they name. The
 * bytes alone are read: node is asked nothing about them.
 */
export function sshPublicKeyDescriptor(blob: Uint8Array): PublicKeyDescriptor | null {
  try {
    const reader = new SshReader(Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength));
    const key = readKey(reader.readCString(), reader);
    return reader.remaining === 0 ? key : null;
  } catch {
    return null;
  }
}

/** The fields behind the type's name: RFC 8709 § 4, RFC 4253 § 6.6, RFC 5656 § 3.1 and draft-ietf-sshm-composite-sigs-04 § 4.1.1.1, § 4.1.2.1 and § 4.1.3. */
function readKey(type: string, reader: SshReader): PublicKeyDescriptor | null {
  if (type === "ssh-ed25519") {
    return reader.readString().length === ED25519_PUBLIC_BYTES ? { type: "ed25519" } : null;
  }
  if (type === "ssh-rsa") {
    reader.readMpint();
    const bits = bitsOf(reader.readMpint());
    return bits > 0 ? { type: "rsa", bits } : null;
  }
  if (type === COMPOSITE_KEY_TYPE) {
    const publicPart = reader.readString();
    const holds = publicPart.length === ML_DSA_44_PUBLIC_BYTES + ED25519_PUBLIC_BYTES;
    return holds ? { type } : null;
  }
  if (type === P384_COMPOSITE_KEY_TYPE) {
    const ecdsaHalf = new SshReader(reader.readString().subarray(ML_DSA_87_PUBLIC_BYTES));
    return isPointOf("nistp384", ecdsaHalf.readString()) && ecdsaHalf.remaining === 0
      ? { type }
      : null;
  }
  if (type.startsWith("ecdsa-sha2-")) {
    const curve = reader.readCString();
    const point = reader.readString();
    return type === `ecdsa-sha2-${curve}` && isPointOf(curve, point) ? { type: "ec", curve } : null;
  }
  return null;
}

function isPointOf(curve: string, point: Buffer): boolean {
  return point.length === POINT_BYTES.get(curve) && point[0] === UNCOMPRESSED_POINT;
}

/**
 * What names the public key of a private key's text, `null` for every text the SSH key loader takes no
 * key from. The loader reads the text, once, and the public blob of the key it serves names it.
 */
export function sshPrivateKeyDescriptor(text: string): PublicKeyDescriptor | null {
  try {
    return sshPublicKeyDescriptor(loadPrivateKey(text).publicKeyBlob);
  } catch {
    return null;
  }
}
