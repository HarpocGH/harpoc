import { vi } from "vitest";
import type { MockInstance } from "vitest";

/**
 * A throw inside the real redactor's own scan: `Buffer.prototype.indexOf`
 * throws `error` where it is asked for `needle` in exactly `target`'s bytes
 * and answers every other call as node does. The caller restores the spy.
 */
export function scanThrowsIn(needle: string, target: string, error: Error): MockInstance {
  const indexOf = Buffer.prototype.indexOf;
  const value = Buffer.from(needle);
  const bytes = Buffer.from(target);
  return vi.spyOn(Buffer.prototype, "indexOf").mockImplementation(function (
    this: Buffer,
    ...args: unknown[]
  ): number {
    const [sought] = args;
    if (Buffer.isBuffer(sought) && sought.equals(value) && this.equals(bytes)) throw error;
    return Reflect.apply(indexOf, this, args) as number;
  });
}
