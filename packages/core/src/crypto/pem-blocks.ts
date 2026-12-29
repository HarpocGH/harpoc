import { wipeBuffer } from "./random.js";

/*
 * The blocks of a PEM text as OpenSSL's reader takes them: `get_name` and `get_header_and_data`
 * (crypto/pem/pem_lib.c), `pem2der_decode` (decode_pem2der.c) and `EVP_DecodeUpdate`
 * (crypto/evp/encode.c), read at openssl-3.5.9 for a signed `char`. The likeness decides which texts
 * give a key: `takePemKey` answers a block's key only where node read the same key from the text, so
 * a text that another OpenSSL reads otherwise is refused. It also decides which blocks are bounded
 * before node works on them.
 */

/** A longer line is read as several, each this long. */
const LINE_BYTES = 254;
/** A longer header is taken for that of an encrypted key, and OpenSSL's decoder ends there. */
const HEADER_CHARACTERS = 10;
/** Behind a header, each line of base64 but the last is this long. */
const BASE64_LINE_BYTES = 64;

const LINE_FEED = 0x0a;
const DASH = 0x2d;
const COLON = 0x3a;
const EQUALS = 0x3d;
const BYTE_ORDER_MARK = Buffer.from([0xef, 0xbb, 0xbf]);
const BEGIN = Buffer.from("-----BEGIN ");
const END = Buffer.from("-----END ");
const TAIL = Buffer.from("-----");

/**
 * Where OpenSSL's decoder ends without a key, node asks its older reader (`pem_read_bio_key_legacy`,
 * pem_pkey.c), which starts anew. It takes the first block under `PRIVATE KEY`, `ENCRYPTED PRIVATE
 * KEY` or a label of this end behind the name of a type, RSA, DSA or EC, compared without regard to
 * case (`check_pem`, pem_lib.c; `EVP_PKEY_asn1_find_str`, ameth_lib.c). Under a type's label it makes
 * the key of a PKCS#8 of any type before it compares the two (`ossl_d2i_PrivateKey_legacy`, d2i_pr.c).
 * It reads that one block and ends there where it holds no key. Read at openssl-3.5.7, -3.5.9 and
 * -3.5.10. Every label of this end counts here, whatever the name in front.
 */
const KEY_LABEL_END = Buffer.from(" PRIVATE KEY");
/** A block the older reader takes and makes no key of: behind it that reader reads nothing. The decoder passes it over. */
const BLOCK_OF_NO_KEY = Buffer.from(
  "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
);

/** The labels under which OpenSSL's decoder reads a private key: of `pem_name_map` (decode_pem2der.c) all but a public key's and a certificate's. */
export const KEY_LABELS = [
  "PRIVATE KEY",
  "ENCRYPTED PRIVATE KEY",
  "EC PRIVATE KEY",
  "EC PARAMETERS",
  "RSA PRIVATE KEY",
  "RSA PUBLIC KEY",
  "DSA PRIVATE KEY",
  "DSA PUBLIC KEY",
  "DSA PARAMETERS",
  "DH PARAMETERS",
  "X9.42 DH PARAMETERS",
  "SM2 PRIVATE KEY",
  "SM2 PARAMETERS",
] as const;
export type KeyLabel = (typeof KEY_LABELS)[number];
const LABEL_BYTES = KEY_LABELS.map((label) => ({ label, bytes: Buffer.from(label) }));

const BLANKS: readonly number[] = [0x09, 0x0d, 0x20];
const NO_BASE64 = 0xff;
const BASE64_VALUES = new Uint8Array(256).fill(NO_BASE64);
Buffer.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/").forEach(
  (character, value) => {
    BASE64_VALUES[character] = value;
  },
);
BASE64_VALUES[EQUALS] = 0;

interface Span {
  start: number;
  end: number;
}

/** Its `end` stands behind its last printable ASCII character: what follows is dropped. */
interface Line extends Span {
  /** Its first NUL, else its end: it is copied as a C string, one cut by a NUL without its line feed. */
  textEnd: number;
  /** Whether the text's line goes on in the next one. */
  partial: boolean;
  next: number;
}

interface Block {
  /** Where its base64 begins; `undefined` for a block that is given up. */
  body?: number;
  /** Whether that stands behind a longer header. */
  headed?: boolean;
  /** Where the text goes on: a block's own lines begin no other. */
  next: number;
}

/**
 * The first answer other than `undefined` that `take` gives to a block of `pem` under a private key's
 * label, in their order: one of {@link KEY_LABELS}, which `take` is told, or another that the older
 * reader can take, for which it is told none. A block under any other label is passed over. A block's
 * bytes stand in a buffer of their own, zeroed once `take` returns or throws; `end` is the first
 * offset behind the block. The text is gone through once. Throws at a block with a longer header,
 * whatever its label.
 */
export function takeFromBlocks<T>(
  pem: Buffer,
  take: (bytes: Buffer, label: KeyLabel | undefined, end: number) => T | undefined,
): T | undefined {
  let searched = 0;
  for (let line = lineAt(pem, 0); line.next > line.start; line = lineAt(pem, line.next)) {
    const named = labelOf(pem, line, line.start === searched);
    if (named === undefined) continue;
    const block = blockBehind(pem, line, named);
    line = { ...line, next: block.next };
    searched = block.next;
    const label = LABEL_BYTES.find(({ bytes }) => isSpan(pem, named, bytes))?.label;
    const isKeys = label !== undefined || endsWith(pem, named, KEY_LABEL_END);
    if (block.body === undefined || (!isKeys && !block.headed)) continue;
    const bytes = decode(pem, block.body);
    if (bytes === undefined) continue;
    try {
      if (block.headed) throw new Error("pem: a longer header");
      const taken = take(bytes, label, block.next);
      if (taken !== undefined) return taken;
    } finally {
      wipeBuffer(bytes);
    }
  }
  return undefined;
}

/**
 * Hands a synchronous `use` the text node is to read a key from: `pem` up to `end`, so that no reader
 * of node's works on what stands behind, and in front of it {@link BLOCK_OF_NO_KEY}, so that the older
 * one reads no block of `pem` at all. The text stands in a buffer of its own, zeroed once `use` returns
 * or throws.
 */
export function withTextForNode<T>(
  pem: Buffer,
  end: number,
  use: (text: Buffer) => T extends PromiseLike<unknown> ? never : T,
): T {
  const text = Buffer.alloc(BLOCK_OF_NO_KEY.length + end);
  try {
    BLOCK_OF_NO_KEY.copy(text);
    pem.copy(text, BLOCK_OF_NO_KEY.length, 0, end);
    return use(text);
  } finally {
    wipeBuffer(text);
  }
}

function blockBehind(pem: Buffer, begin: Line, label: Span): Block {
  let body = begin.next;
  let characters = 0;
  let inHeader = false;
  let behindHeader = false;
  let last = false;
  let goesOn = false;
  let next = begin.next;
  for (let line = lineAt(pem, next); line.next > line.start; line = lineAt(pem, next)) {
    next = line.next;
    // Of the whole line: OpenSSL looks for the colon of a header before it cuts the line at a NUL.
    inHeader ||= pem.subarray(line.start, line.next).includes(COLON);
    const bytes = line.end - line.start;
    if (bytes === 0) {
      if (!goesOn) {
        if (behindHeader) return { next };
        behindHeader = true;
        body = next;
      }
    } else if (startsWith(pem, line, END)) {
      const isGivenUp = (inHeader && !behindHeader) || !closes(pem, line, label);
      if (isGivenUp) return { next };
      return { body, headed: behindHeader && characters > HEADER_CHARACTERS, next };
    } else if (!behindHeader) {
      characters += line.textEnd - line.start + (line.textEnd === line.end ? 1 : 0);
    } else {
      if (last || bytes > BASE64_LINE_BYTES) return { next };
      last = bytes < BASE64_LINE_BYTES;
    }
    goesOn = line.partial;
  }
  return { next };
}

/** The bytes that the base64 from `start` to the first dash says; `undefined` where it is none. */
function decode(pem: Buffer, start: number): Buffer | undefined {
  let count = 0;
  let padding = 0;
  for (const character of base64From(pem, start)) {
    if (character === EQUALS) padding += 1;
    else if (padding > 0 || BASE64_VALUES[character] === NO_BASE64) return undefined;
    count += 1;
  }
  if (count === 0 || count % 4 !== 0 || padding > 2) return undefined;

  const bytes = Buffer.alloc((count / 4) * 3 - padding);
  let held = 0;
  let bits = 0;
  let at = 0;
  for (const character of base64From(pem, start)) {
    held = ((held << 6) | (BASE64_VALUES[character] as number)) & 0xfff;
    bits += 6;
    if (bits < 8 || at === bytes.length) continue;
    bits -= 8;
    bytes[at] = (held >> bits) & 0xff;
    at += 1;
  }
  return bytes;
}

function* base64From(pem: Buffer, start: number): Generator<number> {
  for (let line = lineAt(pem, start); line.next > line.start; line = lineAt(pem, line.next)) {
    for (let at = line.start; at < line.textEnd; at += 1) {
      const character = pem[at] as number;
      if (character === DASH) return;
      if (!BLANKS.includes(character)) yield character;
    }
  }
}

function lineAt(pem: Buffer, start: number): Line {
  const limit = Math.min(start + LINE_BYTES, pem.length);
  let stop = start;
  while (stop < limit && pem[stop] !== LINE_FEED) stop += 1;
  const fed = stop < limit;
  let end = stop;
  while (end > start && !isPrintable(pem[end - 1] as number)) end -= 1;
  const partial = !fed && stop - start === LINE_BYTES;
  return { start, end, textEnd: untilNul(pem, start, end), partial, next: fed ? stop + 1 : stop };
}

function untilNul(pem: Buffer, start: number, end: number): number {
  let at = start;
  while (at < end && pem[at] !== 0) at += 1;
  return at;
}

function isPrintable(byte: number): boolean {
  return byte > 0x20 && byte < 0x80;
}

/**
 * The label of a BEGIN line, cut at a NUL; `undefined` for any other line. A byte order mark is
 * dropped from the first line of a search alone: the text's, and the one behind a block.
 */
function labelOf(pem: Buffer, line: Line, first: boolean): Span | undefined {
  const marked = first && startsWith(pem, line, BYTE_ORDER_MARK) ? BYTE_ORDER_MARK.length : 0;
  const start = line.start + marked;
  const label = { start: start + BEGIN.length, end: line.end - TAIL.length };
  if (label.end < label.start || !startsWith(pem, { start, end: line.end }, BEGIN))
    return undefined;
  if (!endsWith(pem, line, TAIL)) return undefined;
  return { ...label, end: untilNul(pem, label.start, label.end) };
}

/** Whether an END line names `label` and nothing more. */
function closes(pem: Buffer, end: Line, label: Span): boolean {
  const named = { start: end.start + END.length, end: end.end - TAIL.length };
  return (
    named.end - named.start === label.end - label.start &&
    endsWith(pem, end, TAIL) &&
    pem.compare(pem, label.start, label.end, named.start, named.end) === 0
  );
}

function startsWith(pem: Buffer, span: Span, bytes: Buffer): boolean {
  return span.end - span.start >= bytes.length && isAt(pem, span.start, bytes);
}

function endsWith(pem: Buffer, span: Span, bytes: Buffer): boolean {
  return span.end - span.start >= bytes.length && isAt(pem, span.end - bytes.length, bytes);
}

function isSpan(pem: Buffer, span: Span, bytes: Buffer): boolean {
  return span.end - span.start === bytes.length && isAt(pem, span.start, bytes);
}

function isAt(pem: Buffer, at: number, bytes: Buffer): boolean {
  return pem.compare(bytes, 0, bytes.length, at, at + bytes.length) === 0;
}
