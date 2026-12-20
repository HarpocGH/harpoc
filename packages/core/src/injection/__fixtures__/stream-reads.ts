import type { ReadableStreamReadResult } from "node:stream/web";
import { vi } from "vitest";

/** A calling-through spy on the web stream reader's `read`: the moment the first chunk of a body reaches its reader, and every chunk read. */
export function watchReads(): {
  firstChunk: Promise<void>;
  chunks: () => Promise<Uint8Array[]>;
  restore: () => void;
} {
  const read = ReadableStreamDefaultReader.prototype.read;
  const results: Promise<ReadableStreamReadResult<Uint8Array>>[] = [];
  let seen = (): void => undefined;
  const firstChunk = new Promise<void>((resolve) => {
    seen = resolve;
  });
  const spy = vi.spyOn(ReadableStreamDefaultReader.prototype, "read").mockImplementation(function (
    this: ReadableStreamDefaultReader<Uint8Array>,
  ) {
    const result = read.call(this) as Promise<ReadableStreamReadResult<Uint8Array>>;
    results.push(result);
    void result.then(
      (answer) => {
        if (!answer.done) seen();
      },
      () => undefined,
    );
    return result;
  });
  return {
    firstChunk,
    chunks: async () =>
      (await Promise.allSettled(results)).flatMap((settled) =>
        settled.status === "fulfilled" && settled.value.value !== undefined
          ? [settled.value.value]
          : [],
      ),
    restore: () => spy.mockRestore(),
  };
}
