import { isDecimalInteger } from "./decimal-integer.js";

/**
 * Byte-bounded reads of WHATWG response bodies, shared by the HTTP injector
 * and the ACME client. Pure over the web-streams API: the
 * caller maps a refused read onto its own error code.
 */
export type CappedBodyRead = { ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" };

/**
 * True when a declared Content-Length exceeds `maxBytes`. Absent ⇒ false; a value
 * that is not `1*DIGIT` (RFC 9110 § 8.6 — hex, exponent, sign, decimal point, a
 * joined duplicate) ⇒ true, fail-closed; the streaming cap is the
 * second guard.
 */
export function contentLengthExceeds(
  headers: { get(name: string): string | null },
  maxBytes: number,
): boolean {
  const declared = headers.get("content-length");
  if (declared === null) return false;
  if (!isDecimalInteger(declared)) return true;
  return Number(declared) > maxBytes;
}

/**
 * Read `body` up to `maxBytes`. Past the cap the stream is cancelled and the
 * read refused — nothing is truncated, because a body cut mid-string can
 * split an echoed credential past the redactor. A null body reads as empty.
 *
 * Under `zeroChunks` the chunks are the function's once read: each is zeroed
 * once copied, and at the cap or where a read rejects part-way too. Set it only
 * for a stream whose chunks nobody else holds — a stream may enqueue one
 * buffer twice or keep its chunks.
 */
export async function readBodyCapped(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  options: { zeroChunks?: boolean } = {},
): Promise<CappedBodyRead> {
  if (body === null) return { ok: true, bytes: new Uint8Array(0) };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        chunks.push(value);
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, reason: "too_large" };
        }
      }
    } finally {
      reader.releaseLock();
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { ok: true, bytes };
  } finally {
    if (options.zeroChunks === true) {
      for (const chunk of chunks) chunk.fill(0);
    }
  }
}
