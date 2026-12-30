import { expect } from "vitest";

const NOT_RESTRICTED = "failed to restrict session file permissions";

/** What an engine told of its session file; it tells nobody where it is given no callback. */
export interface SessionWarnings {
  /** The engine's `onSessionFilePermissionRepairFailure`. */
  readonly hear: (warning: Error) => void;
  /**
   * For the teardown, after the engine's `destroy()`, which awaits the session's slide: fails where
   * the session file could not be restricted to its owner, and prints every other warning.
   */
  readonly check: () => void;
}

export function collectSessionWarnings(): SessionWarnings {
  const told: string[] = [];
  return {
    hear: (warning) => {
      told.push(warning.message);
    },
    check: () => {
      const unrestricted: string[] = [];
      for (const text of told.splice(0)) {
        if (text.includes(NOT_RESTRICTED)) unrestricted.push(text);
        else console.warn(`session file warning: ${text}`);
      }
      expect(unrestricted, "a session file could not be restricted to its owner").toEqual([]);
    },
  };
}
