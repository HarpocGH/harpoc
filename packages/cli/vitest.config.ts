import { totalmem } from "node:os";
import { configDefaults, defineConfig } from "vitest/config";

if (process.env["VITEST_MAX_WORKERS"]) {
  throw new Error(
    "VITEST_MAX_WORKERS replaces the width of every lane, the capped Argon2id one included: unset it, and set the lane's own maxWorkers in packages/cli/vitest.config.ts instead.",
  );
}

// These files run the real Argon2id, 2 GiB a derivation, in process or through
// the built CLI, and their lane is capped because parallel files put the 7 GB
// macOS runners at the paging edge (run 31593548221: a connect.e2e hook past
// 30 s).
const ARGON2_FILES = [
  "src/__fixtures__/vault-template.test.ts",
  "src/cli-binary.e2e.test.ts",
  "src/commands/cert/cert-import.e2e.test.ts",
  "src/commands/oauth/connect.e2e.test.ts",
  "src/commands/policy/grant.test.ts",
  "src/commands/secret/connection.test.ts",
  "src/commands/secret/secret-import.e2e.test.ts",
  "src/commands/secret/set-rotate.ended-token.test.ts",
  "src/commands/secret/set.pending.test.ts",
  "src/commands/unlock.no-keystore.test.ts",
  "src/commands/vault-commands.test.ts",
  "src/commands/vault-engine-flows.test.ts",
  "src/utils/token-caller.test.ts",
  "src/utils/vault-loader.test.ts",
];

const GIB = 2 ** 30;
// From 30 GiB the six Argon2 workers are dealt across the three capped
// packages, two of them to cli.
const ARGON2_LANE_WORKERS = { large: 2, standard: 2, small: 1 };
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
      include: ["src/**/*.ts"],
      exclude: ["src/**/*.test.ts"],
      reporter: ["text-summary"],
    },
    testTimeout: 30_000,
    // Engine-building beforeEach fixtures sporadically blow the 10 s vitest
    // default on loaded CI runners — same ceiling as the tests themselves.
    hookTimeout: 30_000,
    env: {
      // Keystore session wrapping off in tests — command handlers construct
      // engines internally and would spawn a DPAPI helper per session on Windows.
      HARPOC_SESSION_KEYSTORE: "off",
    },
    projects: [
      {
        extends: true,
        test: {
          name: "cli-wide",
          exclude: [...configDefaults.exclude, ...ARGON2_FILES],
          setupFiles: ["src/__fixtures__/wide-lane.ts"],
          sequence: { groupOrder: 0 },
        },
      },
      {
        extends: true,
        test: {
          name: "cli-argon2",
          include: ARGON2_FILES,
          maxWorkers: argon2LaneWorkers,
          sequence: { groupOrder: 1 },
        },
      },
    ],
  },
});
