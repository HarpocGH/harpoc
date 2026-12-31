import { readFileSync, statSync } from "node:fs";
import type { Readable } from "node:stream";
import { MAX_PEM_TEXT_BYTES, VaultError } from "@harpoc/shared";
import {
  analyzeKeyMaterial,
  assertOpensshKeyLoads,
  decryptKeyForImport,
  wipeBuffer,
} from "@harpoc/core";
import { promptHidden } from "./prompt.js";

export const MAX_SECRET_FILE_BYTES = 1024 * 1024; // 1 MiB

const OPENSSH_KEY_NOT_LOADED =
  "The OpenSSH private key is not stored: the vault cannot load it (malformed or truncated, or of a kind the vault does not take), so no SSH use of it would work.";
const OPENSSH_KEY_OVER_CAP = `The OpenSSH private key is not stored: its text is over ${MAX_PEM_TEXT_BYTES} bytes (white space and other blocks counted), the most the vault loads, so no SSH use of it would work.`;
const STORE_AS_IT_IS = " --no-decrypt stores it as it is.";
const GIVE_THE_FILE = " The prompt reads one line: give the key's file with --from-file.";

type PromptInput = Readable & {
  isRaw?: boolean;
  setRawMode?: (mode: boolean) => unknown;
};

export interface ResolveSecretValueOptions {
  /** Read the value from this file instead of prompting. */
  fromFile?: string;
  /** Store private-key material verbatim: no decrypt at import, no check that an OpenSSH key loads. */
  noDecrypt?: boolean;
  /**
   * The command has `--from-file` and `--no-decrypt`, so the refusal of an OpenSSH key that does
   * not load names the one that helps: `--no-decrypt` for a file, `--from-file` at the prompt,
   * where `--no-decrypt` would store the one line the prompt read. Neither helps a text over the
   * loader's cap, whose refusal names none.
   */
  hasImportFlags?: boolean;
  /** Prompt shown when reading the value from stdin (default "Secret value: "). */
  promptMessage?: string;
  input?: PromptInput;
  output?: NodeJS.WritableStream;
}

export function readSecretValueFromFile(path: string): Buffer {
  let size: number;
  try {
    const stat = statSync(path);
    if (!stat.isFile()) throw new Error("not a file");
    size = stat.size;
  } catch {
    throw VaultError.invalidInput(`Cannot read file: ${path}`);
  }
  if (size > MAX_SECRET_FILE_BYTES) {
    throw VaultError.invalidInput(`File exceeds the 1 MiB secret-value limit: ${path}`);
  }
  let value: Buffer;
  try {
    value = readFileSync(path);
  } catch {
    throw VaultError.invalidInput(`Cannot read file: ${path}`);
  }
  if (value.length === 0) {
    throw VaultError.invalidInput("Secret value cannot be empty.");
  }
  return value;
}

/**
 * Obtain a secret value (file or hidden prompt) and, unless opted out, decrypt
 * encrypted private-key material in memory (thesis §4.5.7, decrypt-at-import):
 * encrypted PKCS#8 / legacy PEM prompt once for the passphrase and store the
 * decrypted key under the vault's own encryption; encrypted OpenSSH-format
 * keys are refused before any prompt with the ssh-keygen conversion pointer,
 * and an unencrypted one the use-time loader refuses is refused in the
 * import's own words, since it would fail at its first SSH use.
 * The passphrase is never persisted. The returned buffer is the caller's to
 * wipe after the engine handoff.
 */
export async function resolveSecretValue(options: ResolveSecretValueOptions): Promise<Buffer> {
  let value: Buffer;
  if (options.fromFile) {
    value = readSecretValueFromFile(options.fromFile);
  } else {
    const typed = await promptHidden(
      options.promptMessage ?? "Secret value: ",
      options.input,
      options.output,
    );
    if (!typed) {
      throw VaultError.invalidInput("Secret value cannot be empty.");
    }
    value = Buffer.from(typed, "utf8");
  }

  if (options.noDecrypt) {
    return value;
  }

  const text = value.includes("-----BEGIN") ? value.toString("utf8") : undefined;
  const kind = text === undefined ? "not-a-key" : analyzeKeyMaterial(text);
  if (kind === "encrypted-openssh") {
    wipeBuffer(value);
    throw VaultError.encryptedKeyUnsupported();
  }
  if (kind === "encrypted-key-bundle") {
    // Refused before the passphrase prompt: decrypting would store only the
    // key and silently drop the certificate blocks.
    wipeBuffer(value);
    throw VaultError.keyBundleUnsupported();
  }
  if (kind === "encrypted-pkcs8" || kind === "encrypted-legacy-pem") {
    const passphrase = await promptHidden("Key passphrase: ", options.input, options.output);
    if (!passphrase) {
      wipeBuffer(value);
      throw VaultError.invalidInput("Key passphrase cannot be empty.");
    }
    try {
      return decryptKeyForImport(value.toString("utf8"), passphrase);
    } finally {
      wipeBuffer(value);
    }
  }

  if (text !== undefined) {
    try {
      assertOpensshKeyLoads(text);
    } catch {
      wipeBuffer(value);
      // The cap is the loader's first check, so a text over it was refused for its length alone.
      if (Buffer.byteLength(text, "utf8") > MAX_PEM_TEXT_BYTES) {
        throw VaultError.invalidInput(OPENSSH_KEY_OVER_CAP);
      }
      const remedy = options.fromFile ? STORE_AS_IT_IS : GIVE_THE_FILE;
      throw VaultError.invalidInput(
        options.hasImportFlags ? `${OPENSSH_KEY_NOT_LOADED}${remedy}` : OPENSSH_KEY_NOT_LOADED,
      );
    }
  }

  return value;
}
