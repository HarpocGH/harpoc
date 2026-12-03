#!/usr/bin/env node
export {
  resolveVaultDir,
  createEngine,
  loadUnlockedEngine,
  resolveSecretId,
} from "./utils/vault-loader.js";
import { failureText } from "@harpoc/shared";
import { buildProgram } from "./program.js";

function lastResort(err: unknown): void {
  process.stderr.write(`Fatal: ${failureText(err, "the process failed unexpectedly")}\n`);
  process.exit(1);
}
process.on("unhandledRejection", lastResort);
process.on("uncaughtException", lastResort);

buildProgram().parse();
