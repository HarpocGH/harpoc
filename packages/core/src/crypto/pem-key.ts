import { createPrivateKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { takeFromBlocks, withTextForNode } from "./pem-blocks.js";
import type { KeyLabel } from "./pem-blocks.js";
import {
  ENCRYPTED,
  hasPrimesOverModulus,
  isEcKeyToAskAbout,
  privateKeyForm,
  UNKNOWN,
  withPkcs8,
} from "./pkcs8.js";
import type { PrivateKeyForm } from "./pkcs8.js";
import { spkiDerOf } from "./public-key.js";

interface ReadUnder {
  type?: PrivateKeyForm["type"];
  of?: readonly string[];
  /** Only a key node has no type for: SM2's algorithm can be EC's. */
  untyped?: true;
}

/** The keys node reads under each label (measured on 24.19.0, 24.22.3 and 26.15.1). */
const READ_UNDER: Record<KeyLabel, ReadUnder> = {
  "PRIVATE KEY": { type: "pkcs8" },
  "ENCRYPTED PRIVATE KEY": { type: "pkcs8" },
  "EC PRIVATE KEY": { of: ["ec"] },
  "EC PARAMETERS": { of: ["ec"] },
  "RSA PRIVATE KEY": { of: ["rsa"] },
  "RSA PUBLIC KEY": { of: ["rsa"] },
  "DSA PRIVATE KEY": { of: ["dsa"] },
  "DSA PUBLIC KEY": { of: ["dsa"] },
  "DSA PARAMETERS": { of: ["dsa"] },
  "DH PARAMETERS": { of: ["dh"] },
  "X9.42 DH PARAMETERS": { of: ["x9.42 dh"] },
  "SM2 PRIVATE KEY": { of: ["ec", "sm2"], untyped: true },
  "SM2 PARAMETERS": { of: ["ec", "sm2"], untyped: true },
};

/**
 * The most blocks under a private key's label that a PEM text may have up to its key, whatever stands
 * in them. It bounds what node is asked about their bytes, and what its reading of the text works on:
 * there node multiplies for a key that is passed over here, too.
 */
const MAX_KEY_BLOCKS = 8;
/**
 * The longest DER node is asked about, whatever the key's type. An RSA 16384 key with its public
 * part behind it takes 11.4 KB. OpenSSL multiplies an RSA key's further primes at its import, however
 * many they are, at a cost that grows with the square of their length.
 */
export const MAX_KEY_BYTES = 32 * 1024;
/** Of a PKCS#8 of one of these types node computes the public part as it reads it. */
const COMPUTED_AT_IMPORT: ReadonlySet<string> = new Set(["dsa", "dh", "x9.42 dh"]);
/**
 * The longest DER of such a key that node works on: the cost grows with the cube of the length, and
 * at this one is at most 40 ms (measured on 24.19.0, 24.22.3 and 26.15.1). The longest standard keys
 * as node and OpenSSL 3 write them are DSA 3072 with 874 bytes at most and Diffie-Hellman 8192 with
 * 1113. It bounds a key of an {@link UNKNOWN} type too: node can come to compute that one's public
 * part as well.
 */
export const MAX_COMPUTED_KEY_BYTES = 1152;

/** Whether node computes the public part of a key of `form` as it reads it. */
export function isComputedAtImport({ type, of }: PrivateKeyForm): boolean {
  return type === "pkcs8" && COMPUTED_AT_IMPORT.has(of);
}

/** The block a key was made of. `der` is zeroed once `judge` returns or throws. */
export interface KeyBlock {
  der: Buffer;
  form: PrivateKeyForm;
}

/**
 * What `judge` answers of the key node reads from a PEM text, `undefined` where no block gives one.
 * The key is made anew of the DER of the block it stands in, since only what that block says of the
 * key can be judged. Which block that is `takeFromBlocks` tells after OpenSSL's reader and can tell
 * wrong, so no key is answered but one that node's own reading of the text gives too. Node reads the
 * text for that alone, up to that block, and works on each block in front of it, passed over here or
 * not, so every refusal goes ahead of it.
 *
 * A block is bounded by its own bytes, whatever its label admits: node's older reader takes a PKCS#8
 * of any type under a label of another, and computes its key before it compares the two. And a block
 * of whose bytes node, asked, makes no key ends the text: at some of them its decoder ends, and the
 * older reader starts.
 *
 * `capOf` says of a form that its label admits, before node is asked about it, the longest DER to ask
 * about, or throws to refuse it. An EC key comes to `judge` as node made it: ask {@link withPkcs8}
 * first, which says why. What either throws is thrown as it is; the refusals made here have no words
 * for a caller.
 */
export function takePemKey<T>(
  pem: Buffer,
  capOf: (form: PrivateKeyForm) => number,
  judge: (key: KeyObject, block: KeyBlock) => T,
): T | undefined {
  let blocks = 0;
  return takeFromBlocks(pem, (der, label, end) => {
    if (blocks === MAX_KEY_BLOCKS) throw new Error("pem: too many blocks");
    blocks += 1;
    const form = privateKeyForm(der);
    const read = form !== undefined && label !== undefined && isReadUnder(label, form);
    if (read && form.of === ENCRYPTED) throw new Error("pem: an encrypted key");
    if (der.length > (read ? capOf(form) : capOfUnread(form))) throw new Error("pem: a long block");
    const canGiveKey = isEcKeyToAskAbout(der, form);
    if (!read || !canGiveKey) return undefined;
    if (hasPrimesOverModulus(der, form)) throw new Error("pem: primes over their modulus");
    const key = keyFromDer(der, form.type);
    if (READ_UNDER[label].untyped && key.asymmetricKeyType) return undefined;
    const taken = judge(key, { der, form });
    if (!spkiDerOf(key).equals(spkiDerOfText(pem, end))) throw new Error("pem: another key");
    return taken;
  });
}

function isReadUnder(label: KeyLabel, form: PrivateKeyForm): boolean {
  if (form.of === UNKNOWN) return false;
  const { type, of } = READ_UNDER[label];
  return (type ?? form.type) === form.type && (of?.includes(form.of) ?? true);
}

function capOfUnread(form: PrivateKeyForm | undefined): number {
  const isShort = form !== undefined && (form.of === UNKNOWN || isComputedAtImport(form));
  return isShort ? MAX_COMPUTED_KEY_BYTES : MAX_KEY_BYTES;
}

function keyFromDer(der: Buffer, type: PrivateKeyForm["type"]): KeyObject {
  try {
    return createPrivateKey({ key: der, format: "der", type });
  } catch {
    throw new Error("pem: a block node makes no key of");
  }
}

/** Of an EC key {@link withPkcs8} is asked first; it says why. */
function spkiDerOfText(pem: Buffer, end: number): Buffer {
  return withTextForNode(pem, end, (text) => {
    const key = createPrivateKey({ key: text, format: "pem" });
    if (key.asymmetricKeyType === "ec") withPkcs8(key, () => undefined);
    return spkiDerOf(key);
  });
}
