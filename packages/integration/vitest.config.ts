import { totalmem } from "node:os";
import { configDefaults, defineConfig } from "vitest/config";

if (process.env["VITEST_MAX_WORKERS"]) {
  throw new Error(
    "VITEST_MAX_WORKERS replaces the width of every lane, the capped Argon2id one included: unset it, and set the lane's own maxWorkers in packages/integration/vitest.config.ts instead.",
  );
}

// These files derive nothing. Every other file is capped, a new one until it is
// listed here: the real Argon2id takes 2 GiB a derivation under the RFC 9106
// profile, unbounded parallel files exhaust the host's memory, and two workers
// still lost two hooks to the 30 s limit on the 7 GB macOS runners (run
// 31592644014).
const WIDE_FILES = [
  "src/build-stamp.test.ts",
  "src/cli-version.test.ts",
  "src/deploy-scripts.test.ts",
  "src/deploy-unit.test.ts",
  "src/helpers/built-tree.test.ts",
  "src/helpers/git-smart-http-plain.test.ts",
  "src/helpers/git-smart-http.test.ts",
  "src/helpers/platform-tiers.test.ts",
  "src/helpers/readme-block.test.ts",
  "src/helpers/wide-lane.test.ts",
  "src/mcp-port-refusal.test.ts",
  "src/monorepo-structure.test.ts",
  "src/notes-only.answer.test.ts",
  "src/notes-only.api.test.ts",
  "src/notes-only.diff.test.ts",
  "src/notes-only.event.test.ts",
  "src/peer-uid.test.ts",
  "src/scaffold.test.ts",
  "src/spawn-other-account.test.ts",
  "src/win32-runtime-imports.test.ts",
];

const GIB = 2 ** 30;
// From 30 GiB the six Argon2 workers are dealt across the three capped
// packages, three of them to integration.
const ARGON2_LANE_WORKERS = { large: 3, standard: 2, small: 1 };
const argon2LaneWorkers =
  totalmem() >= 30 * GIB
    ? ARGON2_LANE_WORKERS.large
    : totalmem() >= 15 * GIB
      ? ARGON2_LANE_WORKERS.standard
      : ARGON2_LANE_WORKERS.small;

export default defineConfig({
  test: {
    coverage: {
      provider: "v8",
      include: ["src/**"],
      exclude: ["src/**/*.test.ts"],
      reporter: ["text-summary"],
    },
    testTimeout: 60_000,
    // The hook bound follows the test bound: a `beforeAll` runs the same
    // Argon2id init a test does, and the windows-latest / Node 24 leg of run
    // 34128203607 timed one out at 30 s under a load spike while
    // the sibling Windows leg ran the whole file in 3.5 s.
    hookTimeout: 60_000,
    env: {
      // Keystore session wrapping off in tests — the DPAPI path is exercised
      // explicitly by the Windows-gated session-sharing test.
      HARPOC_SESSION_KEYSTORE: "off",
    },
    projects: [
      {
        extends: true,
        test: {
          name: "integration-wide",
          include: WIDE_FILES,
          setupFiles: ["src/helpers/wide-lane.ts"],
          sequence: { groupOrder: 0 },
        },
      },
      {
        extends: true,
        test: {
          name: "integration-argon2",
          exclude: [...configDefaults.exclude, ...WIDE_FILES],
          maxWorkers: argon2LaneWorkers,
          sequence: { groupOrder: 1 },
        },
      },
    ],
  },
});
