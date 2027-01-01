import { Option, type Command } from "commander";
import { CertManager } from "@harpoc/cert-manager";
import { VaultError } from "@harpoc/shared";
import { resolveVaultDir, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { handleError, printJson, printRecord, formatTimestamp } from "../../utils/output.js";
import { parseIntOption } from "../../utils/options.js";
import {
  MAX_PORT,
  MAX_RENEW_BEFORE_DAYS,
  MIN_PORT,
  MIN_RENEW_BEFORE_DAYS,
  RENEW_BEFORE_DAYS_DESCRIPTION,
} from "../../utils/option-bounds.js";
import { promptHidden } from "../../utils/prompt.js";
import { resolveTokenCaller, TOKEN_OPTION_DESCRIPTION } from "../../utils/token-caller.js";
import {
  ACCOUNT_KEY_OPTION,
  BITS_OPTION,
  CURVE_OPTION,
  ISSUABLE_ALGORITHM_OPTION,
  issuableKeyChoice,
  PARAMETER_SET_OPTION,
  parseAccountKey,
  warnAccountKey,
  warnFlaggedKey,
} from "./key-algorithm-options.js";

interface CertIssueOptions {
  domains: string;
  email: string;
  staging?: boolean;
  httpPort?: string;
  dns?: boolean;
  algorithm: string;
  bits?: string;
  curve?: string;
  parameterSet?: string;
  accountKey: string;
  autoRenew?: boolean;
  renewBeforeDays: string;
  pqKeyExchange?: boolean;
  project?: string;
  json?: boolean;
  token?: string;
}

/**
 * An empty entry is refused rather than dropped: `--domains example.com,` is an
 * operator typo, and silently issuing for a shorter list than was asked for is
 * exactly the kind of quiet divergence the `secret set` lesson rules out.
 */
function parseDomains(value: string): string[] {
  const domains = value.split(",").map((domain) => domain.trim());
  if (domains.some((domain) => domain === "")) {
    throw VaultError.invalidInput(
      "--domains requires a comma-separated list of non-empty domain names.",
    );
  }
  return domains;
}

/**
 * The dns-01 solver. The record goes to stderr so a `--json` run keeps stdout
 * machine-readable, and the wait uses the same single-line reader every other
 * CLI prompt uses. A non-interactive run never reaches it: `--dns` is refused
 * on a non-TTY stdin before any ACME request, because a piped or
 * closed stdin would answer the prompt at once and burn a validation.
 */
export async function publishDnsRecord(domain: string, txtValue: string): Promise<void> {
  console.error(`_acme-challenge.${domain} TXT ${txtValue}`);
  await promptHidden("Press Enter once the record is published and visible: ");
}

/** The checks of `--dns` that must come before the vault opens. */
export function assertDnsOption(options: { dns?: boolean; httpPort?: string }): void {
  if (options.dns !== true) return;
  // dns-01 never starts the http-01 responder, so a port supplied
  // alongside --dns would be dead configuration. Refused rather than
  // silently dropped — the same rule `cert csr` applies to a --bits that
  // doesn't pair with the resolved algorithm.
  if (options.httpPort !== undefined) {
    throw VaultError.invalidInput(
      "--http-port only applies to the http-01 challenge; it has no effect with --dns.",
    );
  }
  if (process.stdin.isTTY !== true) {
    throw VaultError.invalidInput(
      "--dns needs an interactive terminal: the dns-01 challenge waits for you to publish the TXT record, and a piped or closed stdin would answer that prompt at once and burn a validation against the CA's rate limit",
    );
  }
}

export function parseContactEmail(value: string): string {
  const email = value.trim();
  if (email === "") {
    throw VaultError.invalidInput("--email requires a contact email address for the ACME account.");
  }
  return email;
}

export function registerCertIssueCommand(cert: Command): void {
  cert
    .command("issue <name>")
    .description("Issue a certificate over ACME (Let's Encrypt) and store it in the vault")
    .requiredOption("--domains <list>", "Comma-separated domain names (the first is the CN)")
    .requiredOption("--email <email>", "Contact email for the ACME account")
    .option("--staging", "Use the Let's Encrypt staging directory")
    .option("--http-port <port>", "Port for the http-01 challenge responder (default: 80)")
    .option("--dns", "Solve dns-01 interactively instead of http-01")
    .option(...ISSUABLE_ALGORITHM_OPTION)
    .option(...BITS_OPTION)
    .option(...CURVE_OPTION)
    // Taken so that a `cert csr` line typed for `cert issue` meets the refusal of ml-dsa below, not
    // Commander's unknown option.
    .addOption(new Option(...PARAMETER_SET_OPTION).hideHelp())
    .option(...ACCOUNT_KEY_OPTION)
    .option(
      "--auto-renew",
      "Renew automatically under `harpoc server start --cert-renew`, inside the renew-before window",
    )
    .option("--renew-before-days <n>", RENEW_BEFORE_DAYS_DESCRIPTION, "30")
    .option(
      "--pq-key-exchange",
      "Require a post-quantum key exchange at every connection the vault opens to the CA, and store that in the secret's policy, which holds each renewal and re-key to it",
    )
    .option("--project <project>", "Project scope")
    .option("--json", "Output as JSON")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(async (name: string, options: CertIssueOptions, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        // Everything below is range-checked before the vault opens (the
        // `secret set` lesson, as in `cert import`/`cert csr`): an operator
        // typo must not cost a key-pair generation, an ACME account or a
        // rate-limited order. The name and the project the open vault judges,
        // ahead of all three too, since it alone knows a taken one.
        const domains = parseDomains(options.domains);
        const email = parseContactEmail(options.email);
        assertDnsOption(options);
        // The manager range-checks the port too; parsing here only turns a
        // non-numeric argument into a message naming the option.
        const httpPort =
          options.httpPort === undefined
            ? undefined
            : parseIntOption(options.httpPort, "http-port", MIN_PORT, MAX_PORT);
        const renewBeforeDays = parseIntOption(
          options.renewBeforeDays,
          "renew-before-days",
          MIN_RENEW_BEFORE_DAYS,
          MAX_RENEW_BEFORE_DAYS,
        );
        const key = issuableKeyChoice("cert issue", options);
        const accountKey = parseAccountKey(options.accountKey);
        warnFlaggedKey(key);

        const engine = await loadUnlockedEngine(vaultDir);
        try {
          // Creation is governed by token scope alone (`create` is not
          // grantable per secret), but the resolved caller still rides along as
          // attribution so the secret.create and cert.issue rows name the
          // principal — the same parity `cert import`/`cert csr` apply.
          const resolved = resolveTokenCaller(
            engine,
            { permission: "create", project: options.project, name },
            options.token ?? process.env.HARPOC_TOKEN,
            "cert issue",
          );

          const manager = new CertManager(engine);
          const issued = await manager.issueWithAcme(name, {
            domains,
            email,
            staging: options.staging ?? false,
            httpPort,
            dns01: options.dns === true ? publishDnsRecord : undefined,
            algorithm: key.algorithm,
            modulusLength: key.modulusLength,
            namedCurve: key.namedCurve,
            accountKey,
            project: options.project,
            autoRenew: options.autoRenew ?? false,
            renewBeforeDays,
            pqKeyExchange: options.pqKeyExchange ?? false,
            caller: resolved?.caller,
          });
          warnAccountKey(accountKey, issued.accountKeyAlgorithm);

          if (options.json) {
            printJson(issued);
          } else {
            printRecord({
              Handle: issued.handle,
              Subject: issued.status.subject,
              "Not after": formatTimestamp(issued.status.not_after),
              "Renewal status": issued.status.renewal_status,
            });
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });
}
