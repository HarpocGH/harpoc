import { sshPrivateKeyDescriptor } from "@harpoc/core";
import { keyAlgorithmLabel, keyClassOf } from "@harpoc/shared";

/** The import flags of `secret set` and `secret rotate`, as Commander hands them. */
interface ImportFlags {
  fromFile?: string;
  decrypt?: boolean;
}

/**
 * One line on standard error, `Key: <label> (<class>)`, where the value read from a file is a private
 * key the SSH key loader takes; the class refuses none. Nothing under `--no-decrypt`, which judges no
 * key. The line holds words of the vault's table alone, never one of the file's.
 */
export function printKeyLine(value: Buffer, { fromFile, decrypt }: ImportFlags): void {
  if (!fromFile || decrypt === false || !value.includes("-----BEGIN")) return;
  const key = sshPrivateKeyDescriptor(value.toString("utf8"));
  if (key !== null) console.error(`Key: ${keyAlgorithmLabel(key)} (${keyClassOf(key)})`);
}
