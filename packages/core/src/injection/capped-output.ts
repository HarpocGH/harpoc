import { redactCapped, redactValues } from "./output-sanitizer.js";

/**
 * Accumulates stream output up to a byte cap, flagging truncation, and a slack behind the cap
 * that only the redaction reads.
 */
export class CappedOutput {
  private readonly chunks: Buffer[] = [];
  private size = 0;
  truncated = false;

  constructor(
    private readonly max: number,
    private readonly slack = 0,
  ) {}

  push(chunk: Buffer): void {
    if (this.size >= this.max || chunk.length > this.max - this.size) this.truncated = true;
    const room = this.max + this.slack - this.size;
    if (room <= 0) return;
    const kept = chunk.length > room ? chunk.subarray(0, room) : chunk;
    this.chunks.push(kept);
    this.size += kept.length;
  }

  toString(): string {
    return Buffer.concat(this.chunks, Math.min(this.size, this.max)).toString("utf8");
  }

  /** `toString()` redacted of `values`, a value across the cap as one whole marker, and whether that changed it. */
  redacted(values: readonly string[]): { text: string; changed: boolean } {
    const head = this.toString();
    const text =
      this.size > this.max
        ? redactCapped(head, Buffer.concat(this.chunks).toString("utf8"), values)
        : redactValues(head, values);
    return { text, changed: text !== head };
  }
}
