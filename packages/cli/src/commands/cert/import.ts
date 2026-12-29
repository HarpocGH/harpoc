import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import type { Command } from "commander";
import { VaultError } from "@harpoc/shared";
import { wipeBuffer } from "@harpoc/core";
import { CertManager } from "@harpoc/cert-manager";
import { resolveVaultDir, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { handleError, printJson, printRecord } from "../../utils/output.js";
import { parseIntOption } from "../../utils/options.js";
import {
  MAX_RENEW_BEFORE_DAYS,
  MIN_RENEW_BEFORE_DAYS,
  RENEW_BEFORE_DAYS_DESCRIPTION,
} from "../../utils/option-bounds.js";
import { MAX_SECRET_FILE_BYTES, resolveSecretValue } from "../../utils/secret-value.js";
import { resolveTokenCaller, TOKEN_OPTION_DESCRIPTION } from "../../utils/token-caller.js";
import { restModeOf, runRestMode } from "../../utils/rest-mode.js";

const OPENSSH_ARMOR = "-----BEGIN OPENSSH PRIVATE KEY-----";

interface CertImportOptions {
  key: string;
  cert: string;
  chain?: string;
  project?: string;
  renewBeforeDays: string;
  json?: boolean;
  token?: string;
}

/**
 * Read public certificate material. Unlike the private key this is not secret,
 * so it takes the plain read path — but it is read *first*, so a mistyped
 * certificate path fails before an encrypted key can prompt for its passphrase.
 */
export function readPemFile(path: string, label: string): string {
  let size: number;
  try {
    const stat = statSync(path);
    if (!stat.isFile()) throw new Error("not a file");
    size = stat.size;
  } catch {
    throw VaultError.invalidInput(`Cannot read ${label} file: ${path}`);
  }
  if (size > MAX_SECRET_FILE_BYTES) {
    throw VaultError.invalidInput(`The ${label} file exceeds the 1 MiB limit: ${path}`);
  }
  let pem: string;
  try {
    pem = readFileSync(path, "utf8");
  } catch {
    throw VaultError.invalidInput(`Cannot read ${label} file: ${path}`);
  }
  if (pem.trim() === "") throw VaultError.invalidInput(`The ${label} file is empty: ${path}`);
  return pem;
}

/**
 * False too for a file that cannot be read or is over the import's cap: a
 * sealed vault and a token's refusal come before what the import says of it.
 */
function holdsOpensshKey(path: string): boolean {
  try {
    const stat = statSync(path);
    if (!stat.isFile() || stat.size > MAX_SECRET_FILE_BYTES) return false;
    const fd = openSync(path, "r");
    const bytes = Buffer.alloc(stat.size);
    try {
      // Read from position 0, which moves no offset the import's own read
      // relies on, whether or not an open of /dev/stdin shares the open file's
      // (on macOS it does by fd(4), read and not run).
      readSync(fd, bytes, 0, bytes.length, 0);
      return bytes.includes(OPENSSH_ARMOR);
    } finally {
      wipeBuffer(bytes);
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

function assertNoOpensshKeyFile(path: string): void {
  if (holdsOpensshKey(path)) {
    throw VaultError.invalidInput(
      "cert import --key: the file holds an OpenSSH private key; give the certificate's key as PEM (PKCS#8, PKCS#1 or SEC1)",
    );
  }
}

export function registerCertImportCommand(cert: Command): void {
  cert
    .command("import <name>")
    .description("Import a certificate and private key from PEM files")
    .requiredOption(
      "--key <path>",
      "Private key PEM file (encrypted keys prompt for the passphrase)",
    )
    .requiredOption("--cert <path>", "Certificate PEM file (may contain the chain)")
    .option("--chain <path>", "Separate chain PEM file")
    .option("--project <project>", "Project scope")
    .option("--renew-before-days <n>", RENEW_BEFORE_DAYS_DESCRIPTION, "30")
    .option("--json", "Output as JSON")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(async (name: string, options: CertImportOptions, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        // `--key ""` must not fall through to the interactive hidden prompt:
        // resolveSecretValue treats an empty `fromFile` as "no file given", so
        // a scripted import with an unset path variable would silently stop
        // and wait for a human to type the key.
        if (options.key.trim() === "") {
          throw VaultError.invalidInput("--key requires a path to a private key PEM file.");
        }
        if (options.cert.trim() === "") {
          throw VaultError.invalidInput("--cert requires a path to a certificate PEM file.");
        }
        if (options.chain !== undefined && options.chain.trim() === "") {
          throw VaultError.invalidInput(
            "--chain requires a path to a chain PEM file, or omit it entirely.",
          );
        }

        // Range-checked before the vault opens: an operator typo must not
        // reach a key file or a passphrase prompt (the `secret set` lesson).
        const renewBeforeDays = parseIntOption(
          options.renewBeforeDays,
          "renew-before-days",
          MIN_RENEW_BEFORE_DAYS,
          MAX_RENEW_BEFORE_DAYS,
        );
        assertNoOpensshKeyFile(options.key);

        // The key is decrypted here as on the local path and sent as PEM in the import body:
        // the route refuses an encrypted key, and the operator holding it runs this CLI.
        const rest = restModeOf(cmd);
        if (rest) {
          await runRestMode(rest, async (client) => {
            const certificatePem = readPemFile(options.cert, "certificate");
            const chainPem =
              options.chain === undefined ? undefined : readPemFile(options.chain, "chain");
            const keyBuffer = await resolveSecretValue({ fromFile: options.key });
            try {
              const { handle } = await client.importCertificate(name, {
                private_key_pem: keyBuffer.toString("utf8"),
                certificate_pem: certificatePem,
                chain_pem: chainPem,
                project: options.project,
                renew_before_days: renewBeforeDays,
              });
              if (options.json) {
                printJson({ handle });
              } else {
                printRecord({ Handle: handle, Status: "imported" });
              }
            } finally {
              wipeBuffer(keyBuffer);
            }
          });
          return;
        }

        const engine = await loadUnlockedEngine(vaultDir);
        try {
          // Creation is governed by token scope alone (`create` is not
          // grantable per secret), but the resolved caller still rides along as
          // attribution so the secret.create and cert.issue rows name the
          // principal — a token-bearing import must not look like the trusted
          // local path in the trail (parity with `secret set`).
          const resolved = resolveTokenCaller(
            engine,
            { permission: "create", project: options.project, name },
            options.token ?? process.env.HARPOC_TOKEN,
            "cert import",
          );

          const certificatePem = readPemFile(options.cert, "certificate");
          const chainPem =
            options.chain === undefined ? undefined : readPemFile(options.chain, "chain");

          const keyBuffer = await resolveSecretValue({ fromFile: options.key });
          try {
            const manager = new CertManager(engine);
            const { handle } = await manager.importCertificate(name, {
              privateKeyPem: keyBuffer.toString("utf8"),
              certificatePem,
              chainPem,
              project: options.project,
              renewBeforeDays,
              caller: resolved?.caller,
            });

            if (options.json) {
              printJson({ handle });
            } else {
              printRecord({ Handle: handle, Status: "imported" });
            }
          } finally {
            // Wiped on the failure path too: a refused import must not leave
            // the key sitting in a live buffer.
            wipeBuffer(keyBuffer);
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });
}
