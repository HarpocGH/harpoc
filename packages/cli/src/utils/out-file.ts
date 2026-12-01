import { lstatSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { VaultError } from "@harpoc/shared";

export function assertNewOutFile(out: string, noun: "token" | "unlock key" | "anchor"): void {
  if (out.trim() === "") throw VaultError.invalidInput("--out: empty path");
  if (out.startsWith("-")) {
    throw VaultError.invalidInput(
      "--out: a flag, not a path (give a path that starts with a dash as ./-name)",
    );
  }
  const parent = dirname(resolve(out));
  let isDirectory = false;
  try {
    isDirectory = statSync(parent).isDirectory();
  } catch {
    // Refused below with the path, never the errno's text.
  }
  if (!isDirectory) throw VaultError.invalidInput(`--out: no such directory: ${parent}`);
  let exists: boolean;
  try {
    exists = lstatSync(out, { throwIfNoEntry: false }) !== undefined;
  } catch {
    throw VaultError.invalidInput(`--out: cannot check ${out} (is its directory searchable?)`);
  }
  if (exists) {
    throw VaultError.invalidInput(
      `--out: ${out} exists; the ${noun} is written to a new file only`,
    );
  }
}
