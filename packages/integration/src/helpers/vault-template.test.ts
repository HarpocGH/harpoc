import { spawnSync } from "node:child_process";
import { existsSync, fchmodSync } from "node:fs";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { listWindowsAclSync } from "@harpoc/core";
import type { TestVault } from "./engine-factory.js";
import { destroyRowVault, retireTemplate, vaultCopy, vaultTemplate } from "./vault-template.js";
import type { VaultTemplate } from "./vault-template.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawnSync: vi.fn(actual.spawnSync) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, fchmodSync: vi.fn(actual.fchmodSync) };
});

const FULL_CONTROL = 0x001f01ff;

describe("the session file of a vault that vaultCopy hands out", () => {
  let template: VaultTemplate;
  let vault: TestVault | undefined;

  beforeAll(async () => {
    template = await vaultTemplate("vault-template-helper-pw");
  }, 120_000);

  afterAll(() => {
    retireTemplate(template);
  }, 60_000);

  beforeEach(async () => {
    // The first use writes the session file only where it moves the expiry by a second or more.
    vi.setSystemTime(Date.now() + 2_000);
    vault = await vaultCopy(template);
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.mocked(spawnSync).mockReset();
    vi.mocked(fchmodSync).mockReset();
    await destroyRowVault(vault);
    vault = undefined;
  });

  it.runIf(process.platform === "win32")(
    "win32: carries its directory's access entries until the vault's first use, then its owner's one entry",
    async () => {
      const { engine, sessionPath } = vault as TestVault;
      const copied = listWindowsAclSync(sessionPath);
      expect(copied.rules.map((rule) => rule.inherited)).toContain(true);

      engine.listSecrets();
      await engine.destroy();

      const { user, rules } = listWindowsAclSync(sessionPath);
      expect(rules).toEqual([
        {
          allow: true,
          sid: user,
          rights: FULL_CONTROL,
          inherited: false,
          inheritance: 0,
          propagation: 0,
        },
      ]);
    },
  );

  it("fails the row's teardown where it could not be restricted to its owner, once the copy is removed", async () => {
    const { engine, tmpDir } = vault as TestVault;
    vi.mocked(spawnSync).mockReturnValue({ status: 5 } as ReturnType<typeof spawnSync>);
    vi.mocked(fchmodSync).mockImplementation(() => {
      throw Object.assign(new Error("refused"), { code: "EPERM" });
    });
    engine.listSecrets();
    await expect(destroyRowVault(vault)).rejects.toThrow(
      "a session file could not be restricted to its owner",
    );
    expect(existsSync(tmpDir)).toBe(false);
  });
});
