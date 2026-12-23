// The package's library entry (`exports["."]`): `index.ts` is the `harpoc`
// binary, whose import runs the program.
export {
  resolveVaultDir,
  createEngine,
  loadUnlockedEngine,
  resolveSecretId,
} from "./utils/vault-loader.js";
