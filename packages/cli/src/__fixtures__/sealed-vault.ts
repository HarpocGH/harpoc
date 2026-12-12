import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { SESSION_FILE_NAME, VAULT_DB_NAME } from "@harpoc/shared";
import { VaultEngine } from "@harpoc/core";

/** A vault created through the engine in `vaultDir` and sealed (lock erases the session file). */
export async function sealedVault(vaultDir: string, password: string): Promise<void> {
  mkdirSync(vaultDir, { recursive: true });
  const engine = new VaultEngine({
    dbPath: join(vaultDir, VAULT_DB_NAME),
    sessionPath: join(vaultDir, SESSION_FILE_NAME),
  });
  await engine.initVault(password);
  await engine.lock();
  await engine.destroy();
}
