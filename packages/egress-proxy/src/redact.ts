import { Transform } from "node:stream";
import type { TransformCallback } from "node:stream";

/** The replacement marker — the one core's `redactSecretEncodings` writes (`output-sanitizer.ts`). */
export const REDACTION_MARKER = "[REDACTED]";

const MARKER = Buffer.from(REDACTION_MARKER);

/** A response-body transform; `changed` is final once the stream has ended. */
export interface RedactingTransform extends Transform {
  readonly changed: boolean;
  /** The raw bytes held for the next write: at most the longest needle's length less one. */
  readonly carried: number;
}

/**
 * Best-effort exact-value redaction of a brokered response, with the output
 * one pass over the whole body gives: every occurrence of every needle is a
 * span, overlapping ones included; spans that overlap become one
 * {@link REDACTION_MARKER}, spans that only touch stay two. A write holds back
 * at most the last `maxNeedleLength − 1` bytes of what it scanned and, where
 * no needle holds a CR or a LF, none up to and including the last of either;
 * what it holds is carried across chunk boundaries and flushed at the end,
 * with the count of its leading bytes a marker already covers. Byte-based,
 * so a needle split inside a UTF-8 sequence is found the same way. The
 * transform holds its own copies of the needles and zero-fills them at its
 * end or destroy; empty needles are dropped, and none left is a pass-through.
 */
export function createRedactingTransform(values: readonly Uint8Array[]): RedactingTransform {
  return new RedactingStream(values);
}

/** The same match over one complete value — a response header's. */
export function redactBytes(
  input: Uint8Array,
  values: readonly Uint8Array[],
): { output: Buffer; changed: boolean } {
  const needles = ownNeedles(values);
  const { output, replaced } = scan(Buffer.from(input), needles, 0, true);
  for (const needle of needles) needle.fill(0);
  return { output, changed: replaced };
}

class RedactingStream extends Transform implements RedactingTransform {
  private readonly needles: Buffer[];
  private readonly lineBound: boolean;
  private carry: Buffer = Buffer.alloc(0);
  private covered = 0;
  private replaced = false;

  constructor(values: readonly Uint8Array[]) {
    super();
    this.needles = ownNeedles(values);
    this.lineBound = !this.needles.some((needle) => needle.includes(0x0d) || needle.includes(0x0a));
  }

  get changed(): boolean {
    return this.replaced;
  }

  get carried(): number {
    return this.carry.length;
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    if (this.needles.length === 0) {
      callback(null, chunk);
      return;
    }
    // A throw of the scan errors this stream, as in `_flush`, whoever feeds it: out of `write` it
    // would leave a direct caller with a stream neither errored nor destroyed and its needles not
    // zeroed, and through a pipe its containment would be node's, not ours.
    let result: Scanned;
    try {
      const buf = this.carry.length === 0 ? chunk : Buffer.concat([this.carry, chunk]);
      result = scan(buf, this.needles, this.covered, false, this.lineBound);
    } catch (error) {
      callback(error as Error);
      return;
    }
    this.carry = result.carry;
    this.covered = result.covered;
    this.replaced ||= result.replaced;
    callback(null, result.output.length > 0 ? result.output : undefined);
  }

  override _flush(callback: TransformCallback): void {
    let result: Scanned;
    try {
      result = scan(this.carry, this.needles, this.covered, true);
    } catch (error) {
      callback(error as Error);
      return;
    }
    this.carry = Buffer.alloc(0);
    this.covered = 0;
    this.replaced ||= result.replaced;
    this.wipe();
    callback(null, result.output.length > 0 ? result.output : undefined);
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    this.wipe();
    callback(error);
  }

  private wipe(): void {
    for (const needle of this.needles) needle.fill(0);
  }
}

function ownNeedles(values: readonly Uint8Array[]): Buffer[] {
  const needles: Buffer[] = [];
  for (const value of values) {
    if (value.length > 0 && !needles.some((needle) => needle.equals(value))) {
      needles.push(Buffer.from(value));
    }
  }
  return needles.sort((a, b) => b.length - a.length);
}

interface Scanned {
  output: Buffer;
  carry: Buffer;
  covered: number;
  replaced: boolean;
}

/**
 * Mark every occurrence that starts before `limit` — where the whole of every
 * needle is already in `buf` or, with `lineBound`, before its last CR or LF;
 * the whole of `buf` on a final scan. Occurrences in start order: one that
 * starts inside the open span extends it, any other opens a span and writes
 * one marker. The first `covered` bytes of `buf` lie in a span whose marker is
 * already out. On a non-final scan the bytes from `limit` — at most
 * `longest − 1`, and with `lineBound` none before that byte — come back
 * as `carry`, with the count of its leading bytes the open span covers.
 */
function scan(
  buf: Buffer,
  needles: readonly Buffer[],
  covered: number,
  final: boolean,
  lineBound = false,
): Scanned {
  const longest = needles[0]?.length ?? 0;
  let limit = buf.length;
  if (!final) {
    limit = Math.max(0, buf.length - (longest - 1));
    if (lineBound) limit = Math.max(limit, buf.lastIndexOf(0x0d) + 1, buf.lastIndexOf(0x0a) + 1);
  }
  let end = covered;
  const next = needles.map((needle) => buf.indexOf(needle, Math.max(0, end - needle.length + 1)));
  const pieces: Buffer[] = [];
  let replaced = false;
  for (;;) {
    let at = -1;
    let length = 0;
    for (let k = 0; k < needles.length; k++) {
      const index = next[k] as number;
      if (index !== -1 && (at === -1 || index < at)) {
        at = index;
        length = (needles[k] as Buffer).length;
      }
    }
    if (at === -1 || at >= limit) break;
    if (at >= end) {
      pieces.push(buf.subarray(end, at), MARKER);
      replaced = true;
    }
    end = Math.max(end, at + length);
    for (let k = 0; k < needles.length; k++) {
      const needle = needles[k] as Buffer;
      const index = next[k] as number;
      if (index !== -1 && index + needle.length <= end) {
        next[k] = buf.indexOf(needle, end - needle.length + 1);
      }
    }
  }
  if (end < limit) pieces.push(buf.subarray(end, limit));
  return {
    output: Buffer.concat(pieces),
    carry: Buffer.from(buf.subarray(limit)),
    covered: Math.max(0, end - limit),
    replaced,
  };
}
