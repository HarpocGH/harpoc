import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HARPOC_VERSION } from "@harpoc/shared";
import { runCli } from "./helpers/spawn-cli.js";

/** The build's name: the product version, then the stamp's commit, `nogit` or `unstamped`. */
const BUILD_NAME = new RegExp(
  `^${HARPOC_VERSION.replaceAll(".", "\\.")}\\+([0-9a-f]{12}(\\.modified)?|nogit|unstamped)$`,
);

// Through the real binary: commander answers --version before any subcommand
// runs, so no vault exists in the directory and none is created.
describe("harpoc --version (spawned CLI)", () => {
  let vaultDir: string;

  beforeAll(() => {
    vaultDir = mkdtempSync(join(tmpdir(), "harpoc-version-"));
  });

  afterAll(() => {
    rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("prints the build's name on one line and exits 0", async () => {
    const out = await runCli(["--version"], { vaultDir });
    expect(out.code).toBe(0);
    expect(out.stdout.endsWith("\n")).toBe(true);
    expect(out.stdout.slice(0, -1)).toMatch(BUILD_NAME);
    expect(out.stderr).toBe("");
  });
});
