import type { MockInstance } from "vitest";

/** Each buffer a calling-through `Buffer.alloc` spy handed out, in order — the backings core's `ownBytes` allocates — for a row to read once the call settles. */
export function allocatedBy(spy: MockInstance<typeof Buffer.alloc>): Buffer[] {
  return spy.mock.results.flatMap((result) => (result.type === "return" ? [result.value] : []));
}
