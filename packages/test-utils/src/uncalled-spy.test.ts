import { describe, expect, it, vi } from "vitest";
import { expectAbsent } from "./expect-absent.js";

const REGISTRY_PASSWORD = "s3cr3t-registry-pass-value";
const REGISTRY_USER = "registry-robot";

describe("an absence of calls asserted on a spy called with the spawn seam's call shape", () => {
  it("a failing toHaveBeenCalledTimes(0) prints no argument of the call, where a failing not.toHaveBeenCalled() prints the credential and its redact list", () => {
    const seam = vi.fn();
    seam("docker", ["pull", "registry.example/app:1"], {
      env: { HARPOC_DOCKER_USER: REGISTRY_USER, HARPOC_DOCKER_SECRET: REGISTRY_PASSWORD },
      timeoutMs: 120_000,
      redact: [REGISTRY_PASSWORD, REGISTRY_USER],
    });

    let countFailure:
      (Error & { actual?: unknown; expected?: unknown; showDiff?: unknown }) | undefined;
    try {
      expect(seam).toHaveBeenCalledTimes(0);
    } catch (err) {
      countFailure = err as typeof countFailure;
    }
    expectAbsent(countFailure?.message, REGISTRY_PASSWORD, "the count form's failure");
    expectAbsent(countFailure?.message, REGISTRY_USER, "the count form's failure");
    expect({
      actual: countFailure?.actual,
      expected: countFailure?.expected,
      showDiff: countFailure?.showDiff,
    }).toEqual({ actual: 1, expected: 0, showDiff: false });

    let oldFailure: Error | undefined;
    try {
      // eslint-disable-next-line no-restricted-syntax -- the old form, provoked so the row can show what its failure prints
      expect(seam).not.toHaveBeenCalled();
    } catch (err) {
      oldFailure = err as Error;
    }
    expect(oldFailure?.message.includes(REGISTRY_PASSWORD)).toBe(true);
    expect(oldFailure?.message.includes('"redact"')).toBe(true);
  });
});
