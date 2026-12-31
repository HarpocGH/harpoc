import { vaultText } from "@harpoc/shared";
import type { PublicKeyDescriptor } from "@harpoc/shared";
import { assertNever } from "../../assert-never.js";
import { bitsOf } from "../../crypto/pkcs8.js";
import { COMPOSITE_KEY_TYPE } from "./composite-key.js";
import { loadPrivateKey } from "./key-loader.js";
import { P384_COMPOSITE_KEY_TYPE, readSshPublicKey } from "./ssh-public-key.js";

/**
 * What names the key of an SSH public-key blob, a peer's or a file's; `null` for a type without a
 * place in the table of key classes and for bytes that are no whole blob of the type they name. The
 * bytes alone are read: node is asked nothing about them.
 */
export function sshPublicKeyDescriptor(blob: Uint8Array): PublicKeyDescriptor | null {
  const key = readSshPublicKey(blob);
  if (key === null) return null;
  switch (key.type) {
    case "ssh-ed25519":
      return { type: "ed25519" };
    case "ssh-rsa": {
      const bits = bitsOf(key.modulus);
      return bits > 0 ? { type: "rsa", bits } : null;
    }
    case "ecdsa-sha2-nistp256":
    case "ecdsa-sha2-nistp384":
    case "ecdsa-sha2-nistp521":
      return { type: "ec", curve: key.curve };
    case COMPOSITE_KEY_TYPE:
    case P384_COMPOSITE_KEY_TYPE:
      return { type: key.type };
    default:
      return assertNever(key, vaultText`SSH key type`);
  }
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
