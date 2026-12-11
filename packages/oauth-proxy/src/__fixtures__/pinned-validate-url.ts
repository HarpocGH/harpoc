import { vi } from "vitest";
import type * as Core from "@harpoc/core";

/**
 * The pinning suites' `@harpoc/core`: `validateUrl` answers `127.0.0.1` for `host` and runs the
 * real check for any other, every other export real. Only types come from `@harpoc/core` here: a
 * value import would load the module being mocked.
 */
export async function pinnedValidateUrl(
  importOriginal: () => Promise<unknown>,
  host: string,
): Promise<typeof Core> {
  const actual = (await importOriginal()) as typeof Core;
  return {
    ...actual,
    validateUrl: vi.fn(async (...args: Parameters<typeof actual.validateUrl>) => {
      const url = new URL(args[0]);
      return url.hostname === host
        ? { url, resolvedAddresses: ["127.0.0.1"] }
        : actual.validateUrl(...args);
    }),
  };
}
