import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { collectSessionWarnings } from "./session-warnings.js";

const UNRESTRICTED =
  "failed to restrict session file permissions to owner-only (ACL restriction failed (exit 5))";
const OTHER = "the session file has more than one link: unlinked without its overwrite";
const FAILED = "a session file could not be restricted to its owner";

describe("collectSessionWarnings", () => {
  let warn: MockInstance<typeof console.warn>;

  beforeEach(() => {
    warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  afterEach(() => {
    warn.mockRestore();
  });

  it("passes and prints nothing where the engine told nothing", () => {
    collectSessionWarnings().check();
    expect(warn).toHaveBeenCalledTimes(0);
  });

  it("fails on a session file that could not be restricted, and on nothing else: another warning is printed", () => {
    const warnings = collectSessionWarnings();
    warnings.hear(new Error(OTHER));
    warnings.check();
    expect(warn.mock.calls).toEqual([[`session file warning: ${OTHER}`]]);

    warnings.hear(new Error(UNRESTRICTED));
    expect(() => warnings.check()).toThrow(FAILED);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it("prints the others also where it fails, and starts empty after each check", () => {
    const warnings = collectSessionWarnings();
    warnings.hear(new Error(UNRESTRICTED));
    warnings.hear(new Error(OTHER));
    expect(() => warnings.check()).toThrow(FAILED);
    expect(warn.mock.calls).toEqual([[`session file warning: ${OTHER}`]]);
    expect(() => warnings.check()).not.toThrow();
  });
});
