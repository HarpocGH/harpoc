import { randomBytes } from "node:crypto";
import { cpSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectSessionWarnings, listTree } from "@harpoc/test-utils";
import { COPY_REFUSED } from "@harpoc/test-utils/vault-template";
import type { VaultTemplate } from "@harpoc/test-utils/vault-template";
import { createTestVault, destroyTestVault } from "./engine-factory.js";
import type { TestVault } from "./engine-factory.js";

export { retireTemplate } from "@harpoc/test-utils/vault-template";
export type { VaultTemplate } from "@harpoc/test-utils/vault-template";

/**
 * For a `beforeAll`, or for the first row that takes a copy: a vault built with the real Argon2id
 * and closed, holding its `initVault` alone.
 */
export async function vaultTemplate(password: string): Promise<VaultTemplate> {
  const vault = createTestVault();
  try {
    await vault.engine.initVault(password);
    await vault.engine.destroy();
    return { dir: vault.tmpDir, listing: listTree(vault.tmpDir) };
  } catch (err) {
    await destroyTestVault(vault);
    throw err;
  }
}

/**
 * For a `beforeEach`: a private copy of the template at `dir`, which must not exist, opened by the
 * template's session. That session ends 15 minutes after the template was built.
 *
 * A copy's first operation slides that session in the background. Once the template is a second old
 * the slide replaces the copy's session file and on win32 starts `icacls`; a fresh vault's first
 * slide comes too early to. A row that lists the vault's directory, edits its session file or
 * watches spawned processes may meet it.
 *
 * On win32 a copied session file carries the access entries its directory hands down until such a
 * slide replaces it, where a fresh vault's has the owner's one entry from the start.
 */
export async function vaultCopy(
  template: VaultTemplate,
  dir = join(tmpdir(), `harpoc-integ-${randomBytes(4).toString("hex")}`),
): Promise<TestVault> {
  // Owner-only as `mkdtemp` makes a fresh vault's directory, whatever mode `cpSync` gives one.
  mkdirSync(dir, { mode: 0o700 });
  const vault = createTestVault(dir, collectSessionWarnings());
  try {
    cpSync(template.dir, dir, { recursive: true });
    if (!(await vault.engine.loadSession())) throw new Error(COPY_REFUSED);
    return vault;
  } catch (err) {
    await destroyTestVault(vault);
    throw err;
  }
}

/**
 * For the teardown of a vault that came from `vaultCopy`: `undefined` is a hook that failed before
 * there was one, whose own error is then the only one. Fails where the copy's session file could not
 * be restricted to its owner.
 */
export async function destroyRowVault(vault: TestVault | undefined): Promise<void> {
  if (vault === undefined) return;
  await destroyTestVault(vault);
  vault.sessionWarnings?.check();
}
