import { afterAll, beforeAll } from "vitest";

export const TOKENLESS_WARNING =
  "[harpoc] WARNING: --allow-tokenless — all tools and resources are unrestricted (no launch token)\n";

/**
 * Call once at file scope, before any `describe` or hook, in a test file that builds an MCP server
 * with `allowTokenless: true` in process: the waiver's warning line is kept off stderr for the whole
 * file. Every other write reaches the function that was there before, and the replacement is a plain
 * function, so a row's own `vi.spyOn(process.stderr, "write")` spies on it and sees the warning.
 */
export function silenceTokenlessWarning(): void {
  let saved: typeof process.stderr.write | undefined;

  beforeAll(() => {
    const previous = process.stderr.write;
    saved = previous;
    process.stderr.write = function (...args: unknown[]): boolean {
      if (args[0] === TOKENLESS_WARNING) return true;
      return Reflect.apply(previous, process.stderr, args) as boolean;
    } as typeof process.stderr.write;
  });

  afterAll(() => {
    if (saved !== undefined) process.stderr.write = saved;
    saved = undefined;
  });
}
