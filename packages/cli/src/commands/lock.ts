import type { Command } from "commander";
import { VaultError, errnoOf } from "@harpoc/shared";
import {
  resolveVaultDir,
  createEngine,
  createSessionManager,
  vaultDirEntries,
} from "../utils/vault-loader.js";
import { errorText, handleError, printSuccess } from "../utils/output.js";
import { restModeOf, runRestMode } from "../utils/rest-mode.js";

const ERASED = "Vault locked. No session could be loaded; the session file was erased.";

function loadFailureText(err: unknown): string {
  if (err instanceof VaultError) return errorText(err);
  const code = errnoOf(err) ?? "unknown error";
  return `the session could not be loaded (${code})`;
}

export function registerLockCommand(program: Command): void {
  program
    .command("lock")
    .description("Lock the vault and erase session")
    .action(async (_options, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        const rest = restModeOf(cmd);
        if (rest) {
          await runRestMode(rest, async (client) => {
            await client.lockVault();
            printSuccess("Vault locked.");
          });
          return;
        }
        const there = vaultDirEntries(vaultDir);
        if (!there.database) {
          const outcome = there.regularFile
            ? await createSessionManager(vaultDir).eraseSessionIf({})
            : "absent";
          if (outcome !== "erased") throw VaultError.vaultNotFound();
          printSuccess(ERASED);
          return;
        }
        const engine = createEngine(vaultDir);
        try {
          const loaded = await engine.loadSession().catch((err: unknown) => {
            console.error(`Warning: ${loadFailureText(err)}`);
            return false;
          });
          if (loaded) {
            await engine.lock();
            printSuccess("Vault locked.");
          } else if ((await createSessionManager(vaultDir).eraseSession()) === "erased") {
            printSuccess(ERASED);
          } else {
            printSuccess("Vault locked. There was no session file.");
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err);
      }
    });
}
