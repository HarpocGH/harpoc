import type { Command } from "commander";
import { CertManager } from "@harpoc/cert-manager";
import type { AccountKeyChoice, KeyPairOptions } from "@harpoc/cert-manager";
import { AuditEventType, VaultError } from "@harpoc/shared";
import type { CertificateStatus } from "@harpoc/shared";
import { resolveVaultDir, loadUnlockedEngine, resolveSecretId } from "../../utils/vault-loader.js";
import { handleError, printJson, printRecord, formatTimestamp } from "../../utils/output.js";
import { parseIntOption } from "../../utils/options.js";
import { MAX_PORT, MIN_PORT } from "../../utils/option-bounds.js";
import { resolveTokenCallerForHandle, TOKEN_OPTION_DESCRIPTION } from "../../utils/token-caller.js";
import { restModeOf, restModeUnsupported, runRestMode } from "../../utils/rest-mode.js";
import { assertDnsOption, parseContactEmail, publishDnsRecord } from "./issue.js";
import {
  ACCOUNT_KEY_OPTION,
  BITS_OPTION,
  CURVE_OPTION,
  ISSUABLE_ALGORITHM_OPTION,
  issuableKeyChoice,
  parseAccountKey,
  warnAccountKey,
  warnFlaggedKey,
} from "./key-algorithm-options.js";

interface CertRenewOptions {
  httpPort?: string;
  rekey?: boolean;
  email?: string;
  dns?: boolean;
  algorithm?: string;
  bits?: string;
  curve?: string;
  accountKey?: string;
  json?: boolean;
  token?: string;
}

interface Rekey {
  email: string;
  key: KeyPairOptions & { algorithm: "rsa" | "ec" };
  accountKey: AccountKeyChoice;
}

const REKEY_OPTIONS = [
  ["email", "--email"],
  ["dns", "--dns"],
  ["algorithm", "--algorithm"],
  ["bits", "--bits"],
  ["curve", "--curve"],
  ["accountKey", "--account-key"],
] as const satisfies readonly (readonly [keyof CertRenewOptions, string])[];

/**
 * An option of a re-key, its default told in words: Commander would set a declared one, and
 * `cert renew` could not tell it from one that was typed.
 */
function rekeyOption([flags, description, byDefault]: readonly [string, string, string?]): [
  string,
  string,
] {
  const told = byDefault === undefined ? "" : ` (default: ${byDefault})`;
  return [flags, `With --rekey: ${description}${told}`];
}

/** The choices of a re-key, judged before the vault opens; `undefined` for a plain renewal. */
function parseRekey(options: CertRenewOptions): Rekey | undefined {
  if (options.rekey !== true) {
    const stray = REKEY_OPTIONS.find(([name]) => options[name] !== undefined);
    if (stray !== undefined) {
      throw VaultError.invalidInput(`${stray[1]} only applies with --rekey.`);
    }
    return undefined;
  }
  if (options.email === undefined) {
    throw VaultError.invalidInput(
      "--rekey requires --email: it registers a new ACME account, which takes a contact address.",
    );
  }
  const email = parseContactEmail(options.email);
  assertDnsOption(options);
  const { algorithm = ISSUABLE_ALGORITHM_OPTION[2], accountKey = ACCOUNT_KEY_OPTION[2] } = options;
  return {
    email,
    key: issuableKeyChoice("cert renew --rekey", { ...options, algorithm }),
    accountKey: parseAccountKey(accountKey),
  };
}

export function registerCertRenewCommand(cert: Command): void {
  cert
    .command("renew <handle>")
    .description("Renew an ACME-issued certificate now against its stored account")
    .option("--http-port <port>", "Port for the http-01 challenge responder (default: 80)")
    .option(
      "--rekey",
      "Renew on a new key, with a new request and a new ACME account, in place of the stored ones",
    )
    .option(...rekeyOption(["--email <email>", "Contact email for the ACME account"]))
    .option(...rekeyOption(["--dns", "Solve dns-01 interactively instead of http-01"]))
    .option(...rekeyOption(ISSUABLE_ALGORITHM_OPTION))
    .option(...rekeyOption(BITS_OPTION))
    .option(...rekeyOption(CURVE_OPTION))
    .option(...rekeyOption(ACCOUNT_KEY_OPTION))
    .option("--json", "Output as JSON")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(async (handle: string, options: CertRenewOptions, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        const rest = restModeOf(cmd);
        // POST /certificates/:handle/renew reads no body: a re-key is made on the vault host.
        if (rest && options.rekey === true) throw restModeUnsupported("cert renew --rekey");
        const rekey = parseRekey(options);
        // The manager range-checks the port too; parsing here only turns a
        // non-numeric argument into a message naming the option, before the
        // vault opens.
        const httpPort =
          options.httpPort === undefined
            ? undefined
            : parseIntOption(options.httpPort, "http-port", MIN_PORT, MAX_PORT);

        if (rest) {
          // POST /certificates/:handle/renew takes no port: the server's CertManager answers
          // the http-01 challenge on its default port 80.
          if (httpPort !== undefined) throw restModeUnsupported("cert renew --http-port");
          await runRestMode(rest, async (client) => {
            const status = await client.renewCertificate(handle);
            if (options.json) {
              printJson(status);
            } else {
              printRecord({
                Handle: handle,
                Subject: status.subject,
                "Not after": formatTimestamp(status.not_after),
                "Renewal status": status.renewal_status,
              });
            }
          });
          return;
        }

        if (rekey !== undefined) warnFlaggedKey(rekey.key);

        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const resolved = resolveTokenCallerForHandle(
            engine,
            "rotate",
            handle,
            options.token ?? process.env.HARPOC_TOKEN,
            "cert renew",
          );
          const secretId = await resolveSecretId(
            engine,
            handle,
            resolved?.caller,
            AuditEventType.CERT_RENEW,
          );

          const manager = new CertManager(engine);
          // The caller threads into every engine call, so per-secret access
          // policies bind a token-bearing renewal ahead of its first request to
          // the CA; omitting it is the trusted local path the scheduler uses.
          const renewal = { httpPort, caller: resolved?.caller, handle };
          let status: CertificateStatus;
          let answer: unknown;
          if (rekey === undefined) {
            status = await manager.renewCertificate(secretId, renewal);
            answer = status;
          } else {
            const rekeyed = await manager.rekeyCertificate(secretId, {
              ...renewal,
              email: rekey.email,
              dns01: options.dns === true ? publishDnsRecord : undefined,
              algorithm: rekey.key.algorithm,
              modulusLength: rekey.key.modulusLength,
              namedCurve: rekey.key.namedCurve,
              accountKey: rekey.accountKey,
            });
            warnAccountKey(rekey.accountKey, rekeyed.accountKeyAlgorithm);
            status = rekeyed.status;
            answer = rekeyed;
          }

          if (options.json) {
            printJson(answer);
          } else {
            printRecord({
              Handle: handle,
              Subject: status.subject,
              "Not after": formatTimestamp(status.not_after),
              "Renewal status": status.renewal_status,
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
