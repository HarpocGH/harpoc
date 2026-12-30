import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SESSION_FILE_NAME, VAULT_DB_NAME } from "@harpoc/shared";
import { VaultEngine } from "@harpoc/core";
import { collectSessionWarnings, listTree } from "@harpoc/test-utils";
import type { SessionWarnings } from "@harpoc/test-utils";
import { COPY_REFUSED } from "@harpoc/test-utils/vault-template";
import type { VaultTemplate } from "@harpoc/test-utils/vault-template";

export { retireTemplate } from "@harpoc/test-utils/vault-template";
export type { VaultTemplate } from "@harpoc/test-utils/vault-template";

export interface VaultCopy {
  readonly engine: VaultEngine;
  readonly dbPath: string;
  readonly sessionPath: string;
  /** The caller's to check once the engine is destroyed. */
  readonly sessionWarnings: SessionWarnings;
}

function pathsIn(dir: string): { dbPath: string; sessionPath: string } {
  return { dbPath: join(dir, VAULT_DB_NAME), sessionPath: join(dir, SESSION_FILE_NAME) };
}

/** For a `beforeAll`: a vault built with the real Argon2id and closed, holding its `initVault` alone. */
export async function vaultTemplate(password: string): Promise<VaultTemplate> {
  const dir = mkdtempSync(join(tmpdir(), "harpoc-cli-template-"));
  const engine = new VaultEngine(pathsIn(dir));
  try {
    await engine.initVault(password);
    await engine.destroy();
    return { dir, listing: listTree(dir) };
  } catch (err) {
    await engine.destroy();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    throw err;
  }
}

/**
 * For a `beforeEach`: a private copy of the template at `dir`, which must not exist and is the
 * caller's to remove, opened by the template's session. That session ends 15 minutes after the
 * template was built.
 *
 * A copy's first operation slides that session in the background. Once the template is a second old
 * the slide replaces the copy's session file and on win32 starts `icacls`; a fresh vault's first
 * slide comes too early to. A row that lists the vault's directory, edits its session file or
 * watches spawned processes may meet it.
 *
 * On win32 a copied session file carries the access entries its directory hands down until such a
 * slide replaces it, where a fresh vault's has the owner's one entry from the start.
 */
export async function vaultCopy(template: VaultTemplate, dir: string): Promise<VaultCopy> {
  // `cpSync` alone would copy into a directory that exists. `mkdirSync` is given no mode, since a
  // fresh vault of this package stands in a directory the test makes without one.
  mkdirSync(dir);
  cpSync(template.dir, dir, { recursive: true });
  const paths = pathsIn(dir);
  const sessionWarnings = collectSessionWarnings();
  const engine = new VaultEngine({
    ...paths,
    onSessionFilePermissionRepairFailure: sessionWarnings.hear,
  });
  try {
    if (!(await engine.loadSession())) throw new Error(COPY_REFUSED);
    return { engine, ...paths, sessionWarnings };
  } catch (err) {
    await engine.destroy();
    throw err;
  }
}
