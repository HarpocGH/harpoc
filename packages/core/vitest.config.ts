import { availableParallelism, totalmem } from "node:os";
import { configDefaults, defineConfig } from "vitest/config";

if (process.env["VITEST_MAX_WORKERS"]) {
  throw new Error(
    "VITEST_MAX_WORKERS replaces the width of every lane, the capped Argon2id one included: unset it, and set the lane's own maxWorkers in packages/core/vitest.config.ts instead.",
  );
}

// These files run the real Argon2id, 2 GiB a derivation under the RFC 9106
// profile, and their lane is capped because at the default worker count the
// 7 GB macOS runners swap and marginal suites blow even the 30 s ceiling; two
// workers there still lost a single deriveKey to >30 s (run 31592644014).
const ARGON2_FILES = [
  "src/crypto/argon2.params.test.ts",
  "src/crypto/argon2.test.ts",
  "src/crypto/key-hierarchy.test.ts",
  "src/secrets/secret-manager.test.ts",
  "src/secrets/secret-manager.toctou.test.ts",
  "src/secrets/secret-manager.wipe.test.ts",
];

const GIB = 2 ** 30;
// From 30 GiB the six Argon2 workers are dealt across the three capped
// packages, one of them to core.
const ARGON2_LANE_WORKERS = { large: 1, standard: 2, small: 1 };
const argon2LaneWorkers =
  totalmem() >= 30 * GIB
    ? ARGON2_LANE_WORKERS.large
    : totalmem() >= 15 * GIB
      ? ARGON2_LANE_WORKERS.standard
      : ARGON2_LANE_WORKERS.small;

export default defineConfig({
  tsconfig: "tsconfig.typecheck.json",
  test: {
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts", "src/**/*.mjs"],
      exclude: ["src/**/*.test.ts"],
      reporter: ["text-summary"],
    },
    testTimeout: 30_000,
    // Engine-building beforeEach fixtures sporadically blow the 10 s vitest
    // default on loaded CI runners — same ceiling as the tests themselves.
    hookTimeout: 30_000,
    env: {
      // Keystore session wrapping stays off in tests: on Windows every engine
      // session write/read would otherwise spawn a PowerShell DPAPI helper.
      // The protector suites opt back in with explicit instances.
      HARPOC_SESSION_KEYSTORE: "off",
    },
    projects: [
      {
        extends: true,
        test: {
          name: "core-wide",
          exclude: [...configDefaults.exclude, ...ARGON2_FILES],
          setupFiles: ["src/__fixtures__/wide-lane.ts"],
          // On a 24-thread Windows host, in core's whole run alone, the row "a
          // submodule whose pointer the fetched commits move is left to the
          // caller" of git-injector.fetch.test.ts ran out of its 30 s at 12 and
          // at 10 workers and printed, hooks included, 24.8 s at 8, 22.7 s at 7
          // and 18.0 and 20.8 s at 6. At one width it has printed close to a
          // third more in one run than in another, and 6 is the widest that
          // leaves room for that. Vitest takes a number as it stands, so the
          // minimum keeps the CI runners, 3 and 4 processors, on the default
          // they have.
          maxWorkers: Math.min(6, Math.max(availableParallelism() - 1, 1)),
          sequence: { groupOrder: 0 },
        },
      },
      {
        extends: true,
        test: {
          name: "core-argon2",
          include: ARGON2_FILES,
          maxWorkers: argon2LaneWorkers,
          sequence: { groupOrder: 1 },
        },
      },
    ],
  },
});
