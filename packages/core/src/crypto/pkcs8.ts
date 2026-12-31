import type { KeyObject } from "node:crypto";
import { wipeBuffer } from "./random.js";

const TAG_INTEGER = 0x02;
const TAG_OCTET_STRING = 0x04;
const TAG_OBJECT_IDENTIFIER = 0x06;
const TAG_SEQUENCE = 0x30;
const CONSTRUCTED = 0x20;
const TAG_PUBLIC_KEY = 0x81;
const TAG_PUBLIC_KEY_CONSTRUCTED = 0xa1;
/** `parameters` of an ECPrivateKey (RFC 5915 § 3). */
const TAG_EC_PARAMETERS = 0xa0;
const INDEFINITE_LENGTH = 0x80;
const LONG_TAG = 0x1f;

/** Of an RSAPrivateKey (RFC 8017 § A.1.2), and of the form a DSA key had before PKCS#8; node tells them by it too. */
const RSA_INTEGERS = 9;
const DSA_INTEGERS = 6;

const identifiedBy = (of: string, hex: string): { of: string; identifier: Buffer } => ({
  of,
  identifier: Buffer.from(hex, "hex"),
});
/**
 * The algorithms of the private keys node makes, by node's name for the type where it has one
 * (measured over every identifier of OpenSSL's `obj_dat.h`). Left out are the two under which node
 * takes a key the loader serves with its older reader alone: 2.5.8.1.1, RSA's too, and {@link SM2}
 * beside another curve than its own.
 */
const ALGORITHMS = [
  identifiedBy("rsa", "2a864886f70d010101"), // RFC 8017 § A.1
  identifiedBy("rsa-pss", "2a864886f70d01010a"),
  identifiedBy("ec", "2a8648ce3d0201"), // RFC 5480 § 2.1.1; an SM2 key's too
  identifiedBy("x25519", "2b656e"), // RFC 8410 § 3
  identifiedBy("x448", "2b656f"),
  identifiedBy("ed25519", "2b6570"),
  identifiedBy("ed448", "2b6571"),
  identifiedBy("dsa", "2a8648ce380401"), // RFC 3279 § 2.3.2
  identifiedBy("dsa", "2b0e03020c"), // an older one, which node reads where the text holds no other key
  identifiedBy("dh", "2a864886f70d010301"),
  identifiedBy("x9.42 dh", "2a8648ce3e0201"), // RFC 3279 § 2.3.3
  identifiedBy("ml-dsa-44", "608648016503040311"), // RFC 9881 § 2
  identifiedBy("ml-dsa-65", "608648016503040312"),
  identifiedBy("ml-dsa-87", "608648016503040313"),
  // RFC 9909 § 3, twelve in a row
  ...Array.from({ length: 12 }, (_, set) =>
    identifiedBy("slh-dsa", `6086480165030403${(0x14 + set).toString(16)}`),
  ),
  // RFC 9935 § 3
  ...[1, 2, 3].map((set) => identifiedBy("ml-kem", `60864801650304040${set}`)),
];
/** Of a string in pieces, how deep OpenSSL follows them (`ASN1_MAX_STRING_NEST`, `crypto/asn1/tasn_dec.c`). */
const MAX_STRING_NESTING = 5;
/**
 * The most lengths without end that may stand in one another, and the most elements a walk to such a
 * length's end, or a string in pieces, may have. Node bounds neither. OpenSSL's and OpenSSH's tools
 * leave no length of a key open, and a P-521 key in pieces of one byte has 214 of them.
 */
const MAX_OPEN_LENGTHS = 64;
const MAX_ELEMENTS_WALKED = 4096;
/**
 * The most bytes of an EC key's scalar, its leading zeros aside: OpenSSL takes a field of 661 bits at
 * most (`OPENSSL_ECC_MAX_FIELD_BITS`, `openssl/ec.h`) and an order of one bit more
 * (`EC_GROUP_set_generator`, `crypto/ec/ec_lib.c`; both read at openssl-3.5.7).
 */
const MAX_EC_SCALAR_BYTES = 83;
/** 1.2.156.10197.1.301: SM2's algorithm, where its key has not EC's, and its curve. */
const SM2 = Buffer.from("2a811ccf5501822d", "hex");

/**
 * Hands a synchronous `use` a private key's PKCS#8 DER, which node writes into a buffer of its
 * own, and zeroes it once `use` returns or throws, so `use` must not answer the buffer or a view
 * of it. Node's error where it cannot write the DER is thrown as it is.
 *
 * Ask this of an EC key that a caller supplied before anything else of it: node refuses the DER
 * where the scalar is longer than the curve, and on Node 24.19.0 the process ends where such a key
 * is asked for its details or a JWK, on 24.20.0 at a JWK alone.
 */
export function withPkcs8<T>(
  key: KeyObject,
  use: (der: Buffer) => T extends PromiseLike<unknown> ? never : T,
): T {
  const der = key.export({ type: "pkcs8", format: "der" });
  try {
    return use(der);
  } finally {
    wipeBuffer(der);
  }
}

/** What a PKCS#8 is told to be of that is encrypted (RFC 5958 § 3) and so names no type. */
export const ENCRYPTED = "encrypted";
/** What a PKCS#8 is told to be of whose identifier is none of {@link ALGORITHMS}, {@link SM2} beside another curve among them. */
export const UNKNOWN = "unknown";

/** The structure a private key stands in, by node's name for it, and the key's type. */
export interface PrivateKeyForm {
  type: "pkcs8" | "sec1" | "pkcs1";
  of: string;
}

/**
 * Thrown where the bytes are read and hold no key: node, whose reader is no more lenient there, makes
 * none of them either. Every other error is this reader's own and says nothing of node, so it must
 * end the text: a block passed over for it can be one that node reads, at any cost.
 */
class NoKey extends Error {}

/** What `read` answers, `undefined` where it finds that the bytes hold no key; any other error is thrown on. */
function unlessNoKey<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch (err) {
    if (err instanceof NoKey) return undefined;
    throw err;
  }
}

/**
 * The form of the private key that `ber` can be by its first fields, `undefined` where it can be
 * none. It says nothing of whether node reads the key. Ask it ahead of node, which computes the
 * public part of a DSA or a Diffie-Hellman key at its import, at a cost that grows with the cube of
 * the key's length. It reads no further than it must, so no nesting behind those fields hides a key,
 * and throws where it can read them only beyond its bounds.
 *
 * It throws first of all for bytes whose outer length is left open, a key's or not: OpenSSL takes
 * such a block from its stream header by header (`asn1_d2i_read_bio`, `crypto/asn1/a_d2i_fp.c`), for a
 * tenth of a second under the cap, at each reading of its bytes and of a text it stands in.
 */
export function privateKeyForm(ber: Buffer): PrivateKeyForm | undefined {
  return unlessNoKey(() => formOf(ber));
}

function formOf(ber: Buffer): PrivateKeyForm | undefined {
  if (headerFrom(ber, 0).length === undefined) throw new Error("ber: an open outer length");
  const fields = fieldsFrom(ber, 0);
  const { tag } = headerFrom(fields, 0);
  if (tag !== TAG_INTEGER && tag !== TAG_SEQUENCE) return undefined;
  const second = headerFrom(fields, elementFrom(fields, 0).next);
  if (tag === TAG_SEQUENCE) return isString(second) ? { type: "pkcs8", of: ENCRYPTED } : undefined;
  if (isString(second)) return { type: "sec1", of: "ec" };
  if (second.tag === TAG_INTEGER) {
    const integers = leadingIntegers(fields);
    if (integers === RSA_INTEGERS) return { type: "pkcs1", of: "rsa" };
    return integers === DSA_INTEGERS ? { type: "pkcs1", of: "dsa" } : undefined;
  }
  if (second.tag !== TAG_SEQUENCE) return undefined;
  const named = elementFrom(fields, second.start);
  if (named.content.equals(SM2) && isIdentifier(fields, named.next, SM2)) {
    return { type: "pkcs8", of: "sm2" };
  }
  const algorithm = ALGORITHMS.find(({ identifier }) => identifier.equals(named.content));
  if (algorithm) return { type: "pkcs8", of: algorithm.of };
  const holdsKey = named.tag === TAG_OBJECT_IDENTIFIER && isStringBehind(fields, second);
  return holdsKey ? { type: "pkcs8", of: UNKNOWN } : undefined;
}

function isString({ tag }: BerHeader): boolean {
  return (tag | CONSTRUCTED) === (TAG_OCTET_STRING | CONSTRUCTED);
}

/**
 * Whether behind a PKCS#8's algorithm stands the string of its key: a curve's parameters in full (X9.62)
 * begin alike and hold none. It is taken to stand behind an algorithm whose length is left open, since
 * the walk to that end has bounds, and beyond them the text would end.
 */
function isStringBehind(fields: Buffer, { start, length }: BerHeader): boolean {
  return length === undefined || isString(headerFrom(fields, start + length));
}

/**
 * Whether node is to be asked about a key told by {@link privateKeyForm}: not where the bytes are an
 * EC key's and hold none that node makes. Throws for one that node must not be asked to read: one
 * whose parameters are no named curve's identifier, but stand in full or are named as inherited (RFC
 * 5480 § 2.1.1 forbids both), one whose scalar is longer than any order OpenSSL takes, and one that
 * can be read only beyond this reader's bounds. It says nothing of any other key.
 *
 * Where such parameters give an order too short for OpenSSL to guess the cofactor, it multiplies by
 * the whole scalar as it reads a key without a point, for seconds at a length under the cap. And on a
 * named curve alone can be said when Node 24.19.0 ends the process at a key's details
 * (`ecPublicKeyOf` says it).
 *
 * `form` is what {@link privateKeyForm} said of the bytes: {@link UNKNOWN}, of a key under SM2's
 * identifier beside another curve, by whose scalar node's reading of a text multiplies all the same.
 */
export function isEcKeyToAskAbout(ber: Buffer, form: PrivateKeyForm | undefined): boolean {
  const isNamed = form !== undefined && form.of !== UNKNOWN;
  if (isNamed ? form.of !== "ec" && form.of !== "sm2" : !isUnderSm2(ber)) return true;
  const copies: Buffer[] = [];
  try {
    const parts = unlessNoKey(() => ecPrivateKeyParts(ber, form?.type === "sec1", copies));
    if (parts === undefined) return false;
    if (parts.parameters.some((tag) => tag !== TAG_OBJECT_IDENTIFIER)) {
      throw new Error("ec: no named curve");
    }
    if (isNamed && lengthOfNumber(parts.scalar) > MAX_EC_SCALAR_BYTES) {
      throw new Error("ec: a long scalar");
    }
    return parts.parameters.length > 0;
  } finally {
    for (const copy of copies) wipeBuffer(copy);
  }
}

/**
 * Whether an RSA key's primes, all together, are longer than its modulus and one byte for each but the
 * first, zero bytes in front aside. Primes whose product is the modulus never are. OpenSSL holds each
 * number to the modulus's length alone, not the primes together, and its signature takes as long as a
 * power by each of them: 4 s for a key of 16384 bits with five primes of that length.
 *
 * It throws for a key that it can read only beyond this reader's bounds, since node bounds none of what
 * it stopped at and would make the key, and for one that holds behind its numbers what is neither its
 * end nor a list of primes, of which node makes none. Of any other key, and of bytes that hold none, it
 * says nothing: `false`.
 */
export function hasPrimesOverModulus(ber: Buffer, form: PrivateKeyForm): boolean {
  if (form.of !== "rsa" && form.of !== "rsa-pss") return false;
  const copies: Buffer[] = [];
  try {
    const lengths = unlessNoKey(() =>
      rsaLengths(form.type === "pkcs8" ? pkcs8Key(ber, copies) : ber),
    );
    if (lengths === undefined) return false;
    const { modulus, primes } = lengths;
    return primes.reduce((sum, bytes) => sum + bytes, 0) > modulus + primes.length - 1;
  } finally {
    for (const copy of copies) wipeBuffer(copy);
  }
}

/** Whether a SubjectPublicKeyInfo names an EC key's curve by its identifier (RFC 5480 § 2.1.1). */
export function spkiNamesCurve(der: Buffer): boolean {
  const algorithm = elementAt(elementAt(der, 0).content, 0).content;
  return elementAt(algorithm, 1).tag === TAG_OBJECT_IDENTIFIER;
}

function isUnderSm2(ber: Buffer): boolean {
  const isSm2s = unlessNoKey(() => {
    const fields = fieldsFrom(ber, 0);
    const algorithm = headerFrom(fields, elementFrom(fields, 0).next);
    return algorithm.tag === TAG_SEQUENCE && isIdentifier(fields, algorithm.start, SM2);
  });
  return isSm2s === true;
}

/**
 * The scalar of an EC private key and the tags of the parameters it names: those of its PKCS#8's
 * algorithm and those inside the key, which node takes over the first. What stands behind the key in
 * its PKCS#8, attributes and a public part, is not read, nor what stands behind its parameters.
 */
function ecPrivateKeyParts(
  ber: Buffer,
  isSec1: boolean,
  copies: Buffer[],
): { parameters: number[]; scalar: Buffer } {
  const parameters: number[] = [];
  let key = ber;
  if (!isSec1) {
    const fields = fieldsFrom(ber, 0);
    const algorithm = elementFrom(fields, elementFrom(fields, 0).next);
    const identifier = elementFrom(algorithm.content, 0);
    parameters.push(headerFrom(algorithm.content, identifier.next).tag);
    key = stringBytes(elementFrom(fields, algorithm.next), copies);
  }
  const fields = fieldsFrom(key, 0);
  const string = elementFrom(fields, elementFrom(fields, 0).next);
  const scalar = stringBytes(string, copies);
  if (string.next < fields.length) {
    const behind = headerFrom(fields, string.next);
    if (behind.tag === TAG_EC_PARAMETERS) parameters.push(headerFrom(fields, behind.start).tag);
  }
  return { parameters, scalar };
}

/** The bytes of the string that a PKCS#8 holds its key in; a copy among them is put into `copies`. */
function pkcs8Key(ber: Buffer, copies: Buffer[]): Buffer {
  const fields = fieldsFrom(ber, 0);
  const algorithm = elementFrom(fields, elementFrom(fields, 0).next);
  return stringBytes(elementFrom(fields, algorithm.next), copies);
}

/** The lengths of the modulus and of each prime of an RSAPrivateKey (RFC 8017 § A.1.2), those behind the second among them. */
function rsaLengths(key: Buffer): { modulus: number; primes: number[] } {
  const fields = fieldsFrom(key, 0);
  const numbers: Buffer[] = [];
  let at = 0;
  while (numbers.length < RSA_INTEGERS) {
    const { content, next } = elementFrom(fields, at);
    numbers.push(content);
    at = next;
  }
  const [, modulus, , , p, q] = numbers as [Buffer, Buffer, Buffer, Buffer, Buffer, Buffer];
  const primes = [p, q];
  if (!isEndAt(fields, at)) {
    const further = primesListFrom(fields, at);
    for (let info = 0; !isEndAt(further, info);) {
      const { content, next } = elementFrom(further, info);
      primes.push(elementFrom(content, 0).content);
      info = next;
    }
  }
  return { modulus: lengthOfNumber(modulus), primes: primes.map(lengthOfNumber) };
}

/**
 * What stands in the list of further primes at `offset`. Node reads such a list also under a tag
 * without the bit that says it is constructed, and so its primes count there too.
 */
function primesListFrom(fields: Buffer, offset: number): Buffer {
  const list = headerFrom(fields, offset);
  if ((list.tag | CONSTRUCTED) !== TAG_SEQUENCE) throw new Error("rsa: no list of primes");
  return contentOf(fields, list);
}

/** An OCTET STRING's bytes, a view; of one in pieces, which node reads too, a copy put into `copies`. */
function stringBytes(string: BerElement, copies: Buffer[]): Buffer {
  if (string.tag === TAG_OCTET_STRING) return string.content;
  if (string.tag !== (TAG_OCTET_STRING | CONSTRUCTED)) throw new NoKey("ber: no string");
  const pieces = piecesOf(string.content, 0);
  const whole = Buffer.alloc(pieces.reduce((bytes, piece) => bytes + piece.length, 0));
  copies.push(whole);
  let at = 0;
  for (const piece of pieces) at += piece.copy(whole, at);
  return whole;
}

/** OpenSSL takes a piece under any tag. */
function piecesOf(content: Buffer, nesting: number): Buffer[] {
  if (nesting > MAX_STRING_NESTING) throw new Error("ber: a string nested too deep");
  const pieces: Buffer[] = [];
  for (let at = 0; at < content.length;) {
    const piece = elementFrom(content, at);
    if (piece.tag & CONSTRUCTED) pieces.push(...piecesOf(piece.content, nesting + 1));
    else pieces.push(piece.content);
    if (pieces.length > MAX_ELEMENTS_WALKED) throw new Error("ber: too many pieces");
    at = piece.next;
  }
  return pieces;
}

/** The bytes of a big-endian number from its first that is not zero. */
function lengthOfNumber(bytes: Buffer): number {
  const first = bytes.findIndex((byte) => byte !== 0);
  return first === -1 ? 0 : bytes.length - first;
}

/** How many INTEGERs `fields` begin with, nine told as nine whatever follows. */
function leadingIntegers(fields: Buffer): number {
  let count = 0;
  for (let at = 0; count < RSA_INTEGERS && at < fields.length; count += 1) {
    if (headerFrom(fields, at).tag !== TAG_INTEGER) break;
    at = elementFrom(fields, at).next;
  }
  return count;
}

/** The scalar in an EC key's PKCS#8 (RFC 5915 § 3), a view of `der`; node writes it at its curve's length. */
export function pkcs8EcScalar(der: Buffer): Buffer {
  const ecPrivateKey = elementAt(elementAt(elementAt(der, 0).content, 2).content, 0).content;
  return elementAt(ecPrivateKey, 1).content;
}

/**
 * The public part that a PKCS#8 carries behind its key (`publicKey`, RFC 5958 § 2), a view of
 * `ber`; `undefined` where it carries none. Throws for a structure it cannot read.
 */
export function pkcs8PublicPart(ber: Buffer): Buffer | undefined {
  const fields = elementAt(ber, 0).content;
  for (let at = 0; at < fields.length;) {
    const field = elementFrom(fields, at);
    if (field.tag === TAG_PUBLIC_KEY) return wholeBytes(field.content);
    if (field.tag === TAG_PUBLIC_KEY_CONSTRUCTED) {
      const part = elementFrom(field.content, 0);
      if (part.next !== field.content.length) throw new Error("pkcs8: a public part in pieces");
      return wholeBytes(part.content);
    }
    at = field.next;
  }
  return undefined;
}

/** The public part of a SubjectPublicKeyInfo (RFC 5280 § 4.1), in the form {@link pkcs8PublicPart} has it. */
export function spkiPublicPart(der: Buffer): Buffer {
  return wholeBytes(elementAt(elementAt(der, 0).content, 1).content);
}

/** The magnitudes of an RSA key's public integers, at their shortest. */
export interface RsaPublicPart {
  n: Buffer;
  e: Buffer;
}

/** The integers of an RSAPublicKey (RFC 8017 § A.1.1), the public part an RSA key's SubjectPublicKeyInfo has. */
export function rsaPublicIntegers(publicPart: Buffer): RsaPublicPart {
  const { content } = elementAt(publicPart, 0);
  const [n, e] = [0, 1].map((index) => {
    const signed = elementAt(content, index).content;
    return signed[0] === 0 ? signed.subarray(1) : signed;
  }) as [Buffer, Buffer];
  return { n, e };
}

export function bitsOf(magnitude: Buffer): number {
  return magnitude.length * 8 - (Math.clz32(magnitude[0] ?? 0) - 24);
}

interface BerElement {
  tag: number;
  content: Buffer;
  /** The first offset behind the element. */
  next: number;
}

interface BerHeader {
  tag: number;
  /** The first offset of the content. */
  start: number;
  /** `undefined` for an indefinite length. */
  length?: number;
}

/**
 * It reads BER where shared's `derChildren` reads DER: receivers of a PKCS#8 take BER (RFC 5958
 * § 2), node among them, so a form that DER forbids is no reason to refuse: an indefinite length, a
 * longer length than needed, or a low tag number in the long form.
 */
function headerFrom(ber: Buffer, offset: number): BerHeader {
  const first = byteAt(ber, offset);
  let at = offset + 1;
  let number = first & LONG_TAG;
  if (number === LONG_TAG) {
    let more: boolean;
    number = 0;
    do {
      const byte = byteAt(ber, at);
      number = number * 128 + (byte & 0x7f);
      more = byte > 0x7f;
      at += 1;
    } while (more);
  }
  const tag = (first & ~LONG_TAG) + (number < LONG_TAG ? number : number * 256);

  const short = byteAt(ber, at);
  at += 1;
  if (short === INDEFINITE_LENGTH) return { tag, start: at };
  if (short < INDEFINITE_LENGTH) return { tag, start: at, length: short };
  let length = 0;
  for (const start = at + short - INDEFINITE_LENGTH; at < start; at += 1) {
    length = length * 256 + byteAt(ber, at);
  }
  return { tag, start: at, length };
}

function byteAt(ber: Buffer, offset: number): number {
  const byte = ber[offset];
  if (byte === undefined) throw new NoKey("ber: out of bytes");
  return byte;
}

function elementFrom(ber: Buffer, offset: number): BerElement {
  const { tag, start, length } = headerFrom(ber, offset);
  if (length === undefined) {
    const next = behindOpenLength(ber, start);
    return { tag, content: ber.subarray(start, next - 2), next };
  }
  const next = start + length;
  if (next > ber.length) throw new NoKey("ber: truncated");
  return { tag, content: ber.subarray(start, next), next };
}

/** The first offset behind the end of a length that is left open at `start`, by a count of the open ones, as OpenSSL finds it. */
function behindOpenLength(ber: Buffer, start: number): number {
  let at = start;
  let open = 1;
  for (let walked = 0; open > 0; walked += 1) {
    if (open > MAX_OPEN_LENGTHS || walked > MAX_ELEMENTS_WALKED) {
      throw new Error("ber: beyond the bounds of a walk");
    }
    if (byteAt(ber, at) === 0 && byteAt(ber, at + 1) === 0) {
      open -= 1;
      at += 2;
      continue;
    }
    const inner = headerFrom(ber, at);
    if (inner.length === undefined) open += 1;
    at = inner.start + (inner.length ?? 0);
  }
  return at;
}

/** What stands in the sequence at `offset`. */
function fieldsFrom(ber: Buffer, offset: number): Buffer {
  const sequence = headerFrom(ber, offset);
  if (sequence.tag !== TAG_SEQUENCE) throw new NoKey("ber: no sequence");
  return contentOf(ber, sequence);
}

/** What stands behind a header, to the end of the bytes where its length is left open: it is read from the start, and its end is not looked for. */
function contentOf(ber: Buffer, { start, length }: BerHeader): Buffer {
  const end = length === undefined ? ber.length : start + length;
  if (end > ber.length) throw new NoKey("ber: truncated");
  return ber.subarray(start, end);
}

/** Whether nothing more stands at `offset`: no byte, or the end of a length left open. */
function isEndAt(ber: Buffer, offset: number): boolean {
  return offset >= ber.length || (ber[offset] === 0 && ber[offset + 1] === 0);
}

function isIdentifier(ber: Buffer, offset: number, identifier: Buffer): boolean {
  if (headerFrom(ber, offset).tag !== TAG_OBJECT_IDENTIFIER) return false;
  return elementFrom(ber, offset).content.equals(identifier);
}

function elementAt(content: Buffer, index: number): BerElement {
  let element = elementFrom(content, 0);
  for (let i = 0; i < index; i += 1) element = elementFrom(content, element.next);
  return element;
}

/** A BIT STRING's bytes: its first says how many bits of the last are unused, none in a key. */
function wholeBytes(bitString: Buffer): Buffer {
  if (bitString[0] !== 0) throw new Error("pkcs8: a public part of broken bytes");
  return bitString.subarray(1);
}
