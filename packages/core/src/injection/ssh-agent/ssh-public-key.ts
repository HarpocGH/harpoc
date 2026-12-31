import {
  COMPOSITE_KEY_TYPE,
  ED25519_PUBLIC_BYTES,
  ML_DSA_44_PUBLIC_BYTES,
} from "./composite-key.js";
import { COORDINATE_BYTES, SshReader } from "./ssh-wire.js";

/** The hybrid draft's other type, of which the vault takes no key; a peer's blob can be one. */
export const P384_COMPOSITE_KEY_TYPE = "ssh-mldsa87-p384";
const ML_DSA_87_PUBLIC_BYTES = 2592;

const UNCOMPRESSED_POINT = 0x04;

export type SshCurve = keyof typeof COORDINATE_BYTES;

/** An SSH public key by its type. A caller's switch over `type` ends in `assertNever`, so a type that joins here compiles only once each caller has decided on it. */
export type SshPublicKey =
  | { type: "ssh-ed25519"; publicPart: Buffer }
  | { type: "ssh-rsa"; exponent: Buffer; modulus: Buffer }
  | { type: `ecdsa-sha2-${SshCurve}`; curve: SshCurve; point: Buffer }
  | { type: typeof COMPOSITE_KEY_TYPE; publicPart: Buffer }
  | { type: typeof P384_COMPOSITE_KEY_TYPE };

/**
 * The key of an SSH public-key blob, a peer's or a file's; `null` for a type that is not in
 * {@link SshPublicKey} and for bytes that are no whole blob of the type they name. Its fields are
 * views of `blob`. The bytes alone are read: an RSA key too short to trust and a point off its curve
 * are answered, and a caller that minds them judges them itself.
 */
export function readSshPublicKey(blob: Uint8Array): SshPublicKey | null {
  try {
    const reader = new SshReader(Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength));
    const key = readKey(reader.readCString(), reader);
    return reader.remaining === 0 ? key : null;
  } catch {
    return null;
  }
}

/** The fields behind the type's name: RFC 8709 § 4, RFC 4253 § 6.6, RFC 5656 § 3.1 and draft-ietf-sshm-composite-sigs-04 § 4.1.1.1, § 4.1.2.1 and § 4.1.3. */
function readKey(type: string, reader: SshReader): SshPublicKey | null {
  switch (type) {
    case "ssh-ed25519": {
      const publicPart = reader.readString();
      return publicPart.length === ED25519_PUBLIC_BYTES ? { type, publicPart } : null;
    }
    case "ssh-rsa": {
      const exponent = reader.readMpint();
      const modulus = reader.readMpint();
      return { type, exponent, modulus };
    }
    case "ecdsa-sha2-nistp256":
      return readEcdsaKey("nistp256", reader);
    case "ecdsa-sha2-nistp384":
      return readEcdsaKey("nistp384", reader);
    case "ecdsa-sha2-nistp521":
      return readEcdsaKey("nistp521", reader);
    case COMPOSITE_KEY_TYPE: {
      const publicPart = reader.readString();
      const holds = publicPart.length === ML_DSA_44_PUBLIC_BYTES + ED25519_PUBLIC_BYTES;
      return holds ? { type, publicPart } : null;
    }
    case P384_COMPOSITE_KEY_TYPE: {
      const ecdsaHalf = new SshReader(reader.readString().subarray(ML_DSA_87_PUBLIC_BYTES));
      return isPointOf("nistp384", ecdsaHalf.readString()) && ecdsaHalf.remaining === 0
        ? { type }
        : null;
    }
    default:
      return null;
  }
}

function readEcdsaKey(curve: SshCurve, reader: SshReader): SshPublicKey | null {
  const namedCurve = reader.readCString();
  const point = reader.readString();
  return namedCurve === curve && isPointOf(curve, point)
    ? { type: `ecdsa-sha2-${curve}`, curve, point }
    : null;
}

function isPointOf(curve: SshCurve, point: Buffer): boolean {
  return point.length === 1 + 2 * COORDINATE_BYTES[curve] && point[0] === UNCOMPRESSED_POINT;
}
