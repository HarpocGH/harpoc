import type { Command } from "commander";
import type { RevokeSecretResult } from "@harpoc/core";
import { resolveVaultDir, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { promptConfirm } from "../../utils/prompt.js";
import { handleError, printSuccess } from "../../utils/output.js";
import { resolveTokenCallerForHandle, TOKEN_OPTION_DESCRIPTION } from "../../utils/token-caller.js";
import { restModeOf, runRestMode } from "../../utils/rest-mode.js";

function printDeleted(handle: string, { classicalRevoked }: RevokeSecretResult): void {
  if (classicalRevoked) {
    console.error(
      "Warning: the classical Harpoc CA (secret://harpoc-ca-classical) is revoked too: it was made beside this Harpoc CA. harpoc proxy ca init makes a new Harpoc CA, and harpoc proxy ca init --classical then a classical one beside it.",
    );
  }
  printSuccess(`Secret deleted (${handle})`);
}

export function registerSecretDeleteCommand(secret: Command): void {
  secret
    .command("delete <handle>")
    .description("Revoke and delete a secret")
    .option("--confirm", "Skip confirmation prompt")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(
      async (handle: string, options: { confirm?: boolean; token?: string }, cmd: Command) => {
        const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
        try {
          const rest = restModeOf(cmd);
          if (rest) {
            await runRestMode(rest, async (client) => {
              if (!options.confirm) {
                const yes = await promptConfirm(`Delete secret ${handle}?`);
                if (!yes) {
                  console.error("Aborted.");
                  return;
                }
              }
              printDeleted(handle, await client.revokeSecret(handle));
            });
            return;
          }
          // Engine first (the set.ts precedent): a sealed vault and scope
          // refusal both precede the confirmation prompt.
          const engine = await loadUnlockedEngine(vaultDir);
          try {
            const resolved = resolveTokenCallerForHandle(
              engine,
              "revoke",
              handle,
              options.token ?? process.env.HARPOC_TOKEN,
              "secret delete",
            );
            if (!options.confirm) {
              const yes = await promptConfirm(`Delete secret ${handle}?`);
              if (!yes) {
                console.error("Aborted.");
                return;
              }
            }
            printDeleted(handle, await engine.revokeSecret(handle, resolved?.caller));
          } finally {
            await engine.destroy();
          }
        } catch (err) {
          handleError(err);
        }
      },
    );
}
