import { spawnSync } from "node:child_process";
import { existsSync, fchmodSync } from "node:fs";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { holdsOnlyVaultAccounts, listWindowsAclSync } from "@harpoc/core";
import type { WindowsAclEntry, WindowsAclListing } from "@harpoc/core";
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

const SYSTEM = "S-1-5-18";
const ADMINISTRATORS = "S-1-5-32-544";
const USERS = "S-1-5-32-545";

const fullControl = (sid: string): WindowsAclEntry => ({
  allow: true,
  sid,
  rights: 0x001f01ff,
  inherited: false,
  inheritance: 0,
  propagation: 0,
});

/**
 * The step drops what the directory hands down and grants this account; an entry of the file's own
 * stays, so a list may hold SYSTEM's and Administrators' beside it, as on the Windows runners.
 */
function expectRestricted(acl: WindowsAclListing): void {
  expect(acl.rules.filter((rule) => rule.inherited || !rule.allow)).toEqual([]);
  expect(acl.rules).toContainEqual(fullControl(acl.user));
  expect(holdsOnlyVaultAccounts(acl)).toBe(true);
}

describe("expectRestricted", () => {
  const user = "S-1-5-21-1326781838-1725453237-3268527573-500";
  const listed = (...rules: WindowsAclEntry[]): WindowsAclListing => ({ user, owner: user, rules });

  it("takes this account's entry alone, and beside SYSTEM's and Administrators', the list a Windows runner showed", () => {
    expectRestricted(listed(fullControl(user)));
    expectRestricted(listed(fullControl(SYSTEM), fullControl(ADMINISTRATORS), fullControl(user)));
  });

  it.each([
    ["an inherited entry", listed(fullControl(user), { ...fullControl(SYSTEM), inherited: true })],
    ["a deny entry", listed(fullControl(user), { ...fullControl(SYSTEM), allow: false })],
    ["another account's entry", listed(fullControl(user), fullControl(USERS))],
    ["no entry of this account", listed(fullControl(SYSTEM), fullControl(ADMINISTRATORS))],
    ["less than full control for it", listed({ ...fullControl(user), rights: 0x001200a9 })],
    ["no entry at all", listed()],
  ])("refuses a list with %s", (_, acl) => {
    expect(() => expectRestricted(acl)).toThrow();
  });
});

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
    "win32: inherits its directory's access entries until the vault's first use, then none: this account has full control, and no account but SYSTEM and Administrators an entry beside it",
    async () => {
      const { engine, sessionPath } = vault as TestVault;
      const copied = listWindowsAclSync(sessionPath);
      expect(copied.rules.map((rule) => rule.inherited)).toContain(true);

      engine.listSecrets();
      await engine.destroy();

      expectRestricted(listWindowsAclSync(sessionPath));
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
