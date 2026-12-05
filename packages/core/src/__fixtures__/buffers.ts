import type { MockInstance } from "vitest";

export function allZero(bytes: Uint8Array): boolean {
  return bytes.every((byte) => byte === 0);
}

/** The calls of a spy on `Buffer.from` whose only argument is `buffer` itself: each made a copy of it. */
export function copiesOf(spy: MockInstance<typeof Buffer.from>, buffer: Uint8Array): unknown[][] {
  return (spy.mock.calls as unknown[][]).filter(
    (args) => args.length === 1 && Object.is(args[0], buffer),
  );
}
