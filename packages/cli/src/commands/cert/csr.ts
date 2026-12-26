import type { Command } from "commander";
import { CertManager } from "@harpoc/cert-manager";
import { CERT_KEY_ALGORITHMS, DEFAULT_CERT_KEY, VaultError } from "@harpoc/shared";
import { resolveVaultDir, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { handleError, printJson, printSuccess } from "../../utils/output.js";
import { resolveTokenCaller, TOKEN_OPTION_DESCRIPTION } from "../../utils/token-caller.js";
import { restModeOf, runRestMode } from "../../utils/rest-mode.js";
import {
  BITS_OPTION,
  CURVE_OPTION,
  keyChoice,
  PARAMETER_SET_OPTION,
  warnFlaggedKey,
} from "./key-algorithm-options.js";

interface CertCsrOptions {
  subject: string;
  sans?: string;
  algorithm: string;
  bits?: string;
  curve?: string;
  parameterSet?: string;
  project?: string;
  json?: boolean;
  token?: string;
}

/**
 * Parsed before the vault opens, as `parseDomains` is (the `secret set`
 * lesson): an empty entry is an operator typo, and an IPv6 zone id has no place
 * in a certificate — the builder refuses it too.
 */
function parseSans(value: string | undefined): string[] | undefined {
  if (value === undefined) return undefined;
  const sans = value.split(",").map((s) => s.trim());
  if (sans.some((san) => san === "")) {
    throw VaultError.invalidInput(
      "--sans requires a comma-separated list of non-empty subject alternative names.",
    );
  }
  const zoned = sans.find((san) => san.includes("%"));
  if (zoned !== undefined) {
    throw VaultError.invalidInput(
      `--sans entry "${zoned}" carries an IPv6 zone id, which has no place in a certificate.`,
    );
  }
  return sans;
}

export function registerCertCsrCommand(cert: Command): void {
  cert
    .command("csr <name>")
    .description("Generate a private key and a PKCS#10 certificate signing request")
    .requiredOption("--subject <cn>", "Common name for the certificate (a bare CN, not a DN)")
    .option("--sans <list>", "Comma-separated subject alternative names (DNS names or IPs)")
    .option(
      `--algorithm <${CERT_KEY_ALGORITHMS.join("|")}>`,
      "Key algorithm",
      DEFAULT_CERT_KEY.algorithm,
    )
    .option(...BITS_OPTION)
    .option(...CURVE_OPTION)
    .option(...PARAMETER_SET_OPTION)
    .option("--project <project>", "Project scope")
    .option("--json", "Output as JSON")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(async (name: string, options: CertCsrOptions, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        const key = keyChoice(options);
        const sans = parseSans(options.sans);
        warnFlaggedKey(key);

        const rest = restModeOf(cmd);
        if (rest) {
          await runRestMode(rest, async (client) => {
            const { handle, csrPem } = await client.generateCsr(name, {
              subject: options.subject,
              sans,
              algorithm: key.algorithm,
              bits: key.modulusLength,
              curve: key.namedCurve,
              parameter_set: key.parameterSet,
              project: options.project,
            });
            if (options.json) {
              printJson({ handle, csrPem });
            } else {
              process.stdout.write(csrPem);
              printSuccess(`CSR generated: ${handle} (PENDING — awaiting the issued certificate)`);
            }
          });
          return;
        }

        const engine = await loadUnlockedEngine(vaultDir);
        try {
          // Creation is governed by token scope alone (`create` is not
          // grantable per secret), but the resolved caller still rides along
          // as attribution so the secret.create row names the principal — the
          // same parity `cert import` applies.
          const resolved = resolveTokenCaller(
            engine,
            { permission: "create", project: options.project, name },
            options.token ?? process.env.HARPOC_TOKEN,
            "cert csr",
          );

          const manager = new CertManager(engine);
          const { handle, csrPem } = await manager.generateCsr(name, {
            commonName: options.subject,
            sans,
            ...key,
            project: options.project,
            caller: resolved?.caller,
          });

          if (options.json) {
            printJson({ handle, csrPem });
          } else {
            // The CSR PEM is the command's payload — it goes to stdout
            // verbatim (no added newline: the PEM already ends in one) so it
            // can be piped straight into another tool. Everything else is
            // guidance and belongs on stderr.
            process.stdout.write(csrPem);
            printSuccess(`CSR generated: ${handle} (PENDING — awaiting the issued certificate)`);
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });
}
