import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { VaultEngine } from "@harpoc/core";
import { VAULT_DB_NAME, SESSION_FILE_NAME } from "@harpoc/shared";
import type { AccessPolicy, Permission, PrincipalType } from "@harpoc/shared";
import { registerAgents } from "@harpoc/test-utils";
import type { SessionWarnings } from "@harpoc/test-utils";
export { registerAgents } from "@harpoc/test-utils";

export interface TestVault {
  engine: VaultEngine;
  dbPath: string;
  sessionPath: string;
  tmpDir: string;
  sessionWarnings?: SessionWarnings;
}

/**
 * Create a VaultEngine with a fresh temp directory.
 * If `sharedDir` is provided, reuses that directory (for multi-engine tests).
 */
export function createTestVault(sharedDir?: string, sessionWarnings?: SessionWarnings): TestVault {
  const tmpDir = sharedDir ?? mkdtempSync(join(tmpdir(), "harpoc-integ-"));
  const dbPath = join(tmpDir, VAULT_DB_NAME);
  const sessionPath = join(tmpDir, SESSION_FILE_NAME);
  const engine = new VaultEngine({
    dbPath,
    sessionPath,
    onSessionFilePermissionRepairFailure: sessionWarnings?.hear,
  });
  return { engine, dbPath, sessionPath, tmpDir, sessionWarnings };
}

/**
 * Destroy an engine and clean up the temp directory.
 */
export async function destroyTestVault(vault: TestVault): Promise<void> {
  await vault.engine.destroy();
  rmSync(vault.tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}

/**
 * Grant `permissions` on `handle` to a principal through the trusted path. The
 * explicit-grant model lets a token-derived caller reach a
 * secret only through a row, so every suite that mints an agent- or tool-type
 * token writes one first. Registers an agent principal as a side effect.
 */
export async function grantOn(
  engine: VaultEngine,
  handle: string,
  principalId: string,
  permissions: Permission[],
  principalType: PrincipalType = "agent",
): Promise<AccessPolicy> {
  if (principalType === "agent") registerAgents(engine, principalId);
  const secretId = await engine.resolveSecretId(handle);
  return engine.grantPolicy(
    { secretId, principalType, principalId, permissions },
    "integration-test",
  );
}
