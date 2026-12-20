import dns from "node:dns";
import type { LookupAddress } from "node:dns";
import { isIP } from "node:net";
import { vi } from "vitest";
import type { MockInstance } from "vitest";

export interface LocalhostResolver {
  /** `dns.lookup`, which node's `net` asks for a bind or a connect by name and the SDK's lookup asks for the name `localhost`. */
  lookup: MockInstance<(...args: unknown[]) => unknown>;
  /** `dns.promises.lookup`, which core's validators and `loopbackBindAddress` ask. */
  promisesLookup: MockInstance<(...args: unknown[]) => Promise<unknown>>;
  /** Restores both. */
  restore: () => void;
}

interface AskedOptions {
  all?: boolean;
  family?: unknown;
}

function askedOptions(options: unknown): AskedOptions {
  if (typeof options === "number") return { family: options };
  return typeof options === "object" && options !== null ? (options as AskedOptions) : {};
}

function servedFor(answer: readonly string[], options: AskedOptions): LookupAddress[] {
  const family = typeof options.family === "number" ? options.family : 0;
  return answer
    .map((address) => ({ address, family: isIP(address) }))
    .filter((entry) => family === 0 || entry.family === family);
}

function notFound(): NodeJS.ErrnoException {
  return Object.assign(new Error("no address of the asked family"), { code: "ENOTFOUND" });
}

/**
 * Stands in for the system resolver for the name `localhost`, in any case: `dns.lookup` and
 * `dns.promises.lookup` answer `answer` — its addresses in order, under `all` every one of the
 * asked family, else the first — or fail with it, and hand every other name and every address
 * literal to node's own lookup.
 */
export function answerLocalhost(answer: readonly string[] | Error): LocalhostResolver {
  const realLookup = dns.lookup;
  const realPromisesLookup = dns.promises.lookup;
  const lookup = vi.spyOn(dns, "lookup").mockImplementation(((...args: unknown[]) => {
    const [hostname, options, callback] = args;
    if (typeof hostname !== "string" || hostname.toLowerCase() !== "localhost") {
      return Reflect.apply(realLookup, dns, args) as unknown;
    }
    const done = (typeof options === "function" ? options : callback) as (
      err: Error | null,
      address?: string | LookupAddress[],
      family?: number,
    ) => void;
    const asked = askedOptions(typeof options === "function" ? undefined : options);
    process.nextTick(() => {
      if (answer instanceof Error) {
        done(answer);
        return;
      }
      const served = servedFor(answer, asked);
      const first = served[0];
      if (first === undefined) done(notFound());
      else if (asked.all === true) done(null, served);
      else done(null, first.address, first.family);
    });
    return undefined;
  }) as unknown as typeof dns.lookup) as unknown as LocalhostResolver["lookup"];
  const promisesLookup = vi.spyOn(dns.promises, "lookup").mockImplementation((async (
    ...args: unknown[]
  ) => {
    const [hostname, options] = args;
    if (typeof hostname !== "string" || hostname.toLowerCase() !== "localhost") {
      return Reflect.apply(realPromisesLookup, dns.promises, args) as unknown;
    }
    if (answer instanceof Error) throw answer;
    const asked = askedOptions(options);
    const served = servedFor(answer, asked);
    const first = served[0];
    if (first === undefined) throw notFound();
    return asked.all === true ? served : first;
  }) as unknown as typeof dns.promises.lookup) as unknown as LocalhostResolver["promisesLookup"];
  return {
    lookup,
    promisesLookup,
    restore: () => {
      lookup.mockRestore();
      promisesLookup.mockRestore();
    },
  };
}
