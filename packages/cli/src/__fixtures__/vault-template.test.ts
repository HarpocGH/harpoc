import { spawnSync } from "node:child_process";
import { fchmodSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, onTestFinished, vi } from "vitest";
import { retireTemplate, vaultCopy, vaultTemplate } from "./vault-template.js";
import type { VaultTemplate } from "./vault-template.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawnSync: vi.fn(actual.spawnSync) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, fchmodSync: vi.fn(actual.fchmodSync) };
});

describe("the session file of a vault that the CLI's vaultCopy hands out", () => {
  let template: VaultTemplate;

  beforeAll(async () => {
    template = await vaultTemplate("cli-vault-template-pw");
  }, 120_000);

  afterAll(() => {
    retireTemplate(template);
  }, 60_000);

  it("fails the copy's sessionWarnings.check() where it could not be restricted to its owner", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harpoc-cli-copy-"));
    onTestFinished(() => {
      vi.useRealTimers();
      vi.mocked(spawnSync).mockReset();
      vi.mocked(fchmodSync).mockReset();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });
    // The first use writes the session file only where it moves the expiry by a second or more.
    vi.setSystemTime(Date.now() + 2_000);
    const { engine, sessionWarnings } = await vaultCopy(template, join(dir, "copy"));
    vi.mocked(spawnSync).mockReturnValue({ status: 5 } as ReturnType<typeof spawnSync>);
    vi.mocked(fchmodSync).mockImplementation(() => {
      throw Object.assign(new Error("refused"), { code: "EPERM" });
    });
    try {
      engine.listSecrets();
    } finally {
      await engine.destroy();
    }
    expect(() => sessionWarnings.check()).toThrow(
      "a session file could not be restricted to its owner",
    );
  });
});
