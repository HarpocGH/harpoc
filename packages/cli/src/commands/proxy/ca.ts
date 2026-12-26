import { lstatSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type { Command } from "commander";
import { createCa, normalizeHost } from "@harpoc/cert-manager";
import type { ProxyCaCreated, ProxyCaStatus, VaultEngine } from "@harpoc/core";
import { VaultError } from "@harpoc/shared";
import { loadUnlockedEngine, resolveVaultDir } from "../../utils/vault-loader.js";
import { handleError, printJson, printRecord, printSuccess } from "../../utils/output.js";
import { parseIntOption } from "../../utils/options.js";
import {
  DEFAULT_CA_DAYS,
  DEFAULT_CLASSICAL_CA_DAYS,
  DEFAULT_UNCONSTRAINED_CA_DAYS,
  MAX_CA_DAYS,
  MAX_UNCONSTRAINED_CA_DAYS,
  MIN_CA_DAYS,
} from "../../utils/option-bounds.js";
import { EXPORTED_CA_FILE_MODE, writeCaFile } from "../../utils/proxy-ca.js";

function collect(value: string, acc: string[]): string[] {
  return [...acc, value];
}

interface ProxyCaInitOptions {
  nameConstraints: string[];
  unconstrained?: boolean;
  classical?: boolean;
  days?: string;
  force?: boolean;
  json?: boolean;
}

interface CaPlan {
  hosts: string[];
  unconstrained: boolean;
  days: number;
  latest?: Date;
}

interface ProxyCaExportOptions {
  out?: string;
  classical?: boolean;
  json?: boolean;
}

const iso = (ms: number): string => new Date(ms).toISOString();

/** A classical CA's hosts, constraint mode and latest end are the primary's, which only the open vault can tell. */
export type ProxyCaInitPlan =
  (CaPlan & { classical: false }) | { classical: true; days: number | undefined };

/**
 * `proxy ca init`'s options, every refusal before the vault opens: at least
 * one `--name-constraints` in both modes — the host list bounds the proxy's CONNECT set whether
 * or not the certificates carry the extension; each host through cert-manager's `normalizeHost`
 * (the issuer's own grammar), its refusal prefixed with the flag and the value, duplicates
 * dropped after normalizing; `--days` decimal digits within the mode's cap, never clamped.
 */
export function parseProxyCaInitOptions(options: ProxyCaInitOptions): ProxyCaInitPlan {
  if (options.classical === true) {
    if (options.nameConstraints.length > 0) {
      throw VaultError.invalidInput(
        "--classical takes no --name-constraints: the classical Harpoc CA has the hosts of secret://harpoc-ca",
      );
    }
    if (options.unconstrained === true) {
      throw VaultError.invalidInput(
        "--classical takes no --unconstrained: the classical Harpoc CA is constrained or not as secret://harpoc-ca is",
      );
    }
    const days =
      options.days === undefined
        ? undefined
        : parseIntOption(options.days, "--days", MIN_CA_DAYS, MAX_CA_DAYS);
    return { classical: true, days };
  }
  if (options.nameConstraints.length === 0) {
    throw VaultError.invalidInput(
      "proxy ca init needs --name-constraints <host> (repeatable): the hosts the proxy serves CONNECT for, with --unconstrained too",
    );
  }
  const unconstrained = options.unconstrained === true;
  const max = unconstrained ? MAX_UNCONSTRAINED_CA_DAYS : MAX_CA_DAYS;
  const days =
    options.days === undefined
      ? unconstrained
        ? DEFAULT_UNCONSTRAINED_CA_DAYS
        : DEFAULT_CA_DAYS
      : parseIntOption(options.days, "--days", MIN_CA_DAYS, max);
  const hosts = options.nameConstraints.map((entry) => {
    try {
      return normalizeHost(entry);
    } catch (err) {
      const reason = err instanceof VaultError ? err.message : "not a DNS name or an IP literal";
      throw VaultError.invalidInput(`--name-constraints ${JSON.stringify(entry)}: ${reason}`);
    }
  });
  return { classical: false, hosts: [...new Set(hosts)], unconstrained, days };
}

async function classicalCaPlan(engine: VaultEngine, days: number | undefined): Promise<CaPlan> {
  const { hosts, unconstrained, primaryNotAfter } = await engine.planClassicalProxyCa({ days });
  const byDefault = unconstrained ? MAX_UNCONSTRAINED_CA_DAYS : DEFAULT_CLASSICAL_CA_DAYS;
  return { hosts, unconstrained, days: days ?? byDefault, latest: new Date(primaryNotAfter) };
}

const PRIMARY_CREATED =
  "Harpoc CA created. Restart server start --proxy to serve CONNECT with it: it writes the root as <consumer>/ca.pem into every consumer directory, and harpoc proxy ca export prints it for any other consumer.";
const PRIMARY_REPLACED =
  "Harpoc CA replaced: the previous one is revoked. Restart server start --proxy (it rewrites <consumer>/ca.pem) and re-export the root for every consumer outside the runtime directory (harpoc proxy ca export).";
const CLASSICAL_CREATED =
  "Classical Harpoc CA created beside secret://harpoc-ca, which is unchanged. Restart server start --proxy with --proxy-classical agent=<name> for each agent whose client cannot validate the ML-DSA-65 chain: it writes this root as that agent's <consumer>/ca.pem, and harpoc proxy ca export --classical prints it for a consumer outside the runtime directory.";
const CLASSICAL_REPLACED =
  "Classical Harpoc CA replaced: the previous one is revoked, secret://harpoc-ca is unchanged. Restart server start --proxy (it rewrites the <consumer>/ca.pem of each --proxy-classical agent) and re-export the root for every such consumer outside the runtime directory (harpoc proxy ca export --classical).";

const nameConstraintsOf = ({ unconstrained }: { unconstrained: boolean }): string =>
  unconstrained ? "none (unconstrained certificates)" : "the hosts, in both certificates";

function printCreated(created: ProxyCaCreated, classical: boolean): void {
  printRecord({
    Handle: created.handle,
    Hosts: created.hosts.join(", "),
    "Name constraints": nameConstraintsOf(created),
    Algorithm: created.keyAlgorithm,
    Class: created.keyClass,
    "Root not after": iso(created.rootNotAfter),
    "Root SHA-256": created.rootFingerprint256,
    "CA not after": iso(created.notAfter),
    "CA SHA-256": created.fingerprint256,
  });
  if (created.unconstrained) {
    console.error(
      `Warning: the ${classical ? "classical " : ""}Harpoc CA's certificates are unconstrained — a client trusting its root accepts a certificate for any host signed with its key, until ${iso(created.notAfter)}; the proxy itself serves CONNECT for the listed hosts alone.`,
    );
  }
  if (created.classicalRevoked) {
    console.error(
      "Warning: the classical Harpoc CA (secret://harpoc-ca-classical) is revoked too: it was made beside the previous Harpoc CA. harpoc proxy ca init --classical makes a new one.",
    );
  }
  if (classical) printSuccess(created.replaced ? CLASSICAL_REPLACED : CLASSICAL_CREATED);
  else printSuccess(created.replaced ? PRIMARY_REPLACED : PRIMARY_CREATED);
}

async function warnOfUnservedClassicalCa(engine: VaultEngine): Promise<void> {
  for (const { role, state } of await engine.proxyCaStatus()) {
    if (role === "classical" && state !== "live") {
      console.error(
        `Warning: the classical Harpoc CA's state is ${state}: the daemon does not serve this CA.`,
      );
    }
  }
}

function printStatus(ca: ProxyCaStatus): void {
  printRecord({
    Handle: ca.handle,
    Role: ca.role,
    State: ca.state,
    Algorithm: ca.keyAlgorithm,
    Class: ca.keyClass,
    Hosts: ca.hosts.join(", "),
    "Name constraints": nameConstraintsOf(ca),
    "Root not after": iso(ca.rootNotAfter),
    "Root SHA-256": ca.rootFingerprint256,
    "CA not after": iso(ca.notAfter),
    "CA SHA-256": ca.fingerprint256,
  });
  if (ca.keyAlgorithm === "EC P-256") {
    console.log("harpoc proxy ca init --force replaces it with ML-DSA-65");
  }
}

/**
 * `proxy ca export --out`'s checks, before the vault opens: a value Commander took from the next
 * flag, an empty path, a missing directory and an existing entry that is not a regular file are
 * refused `INVALID_INPUT`; an existing regular file is replaced (the certificate is public — the
 * re-export after `init --force` is the documented step, and stdout redirection replaces a file
 * as well).
 */
export function assertExportOut(out: string): void {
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
  let entry: ReturnType<typeof lstatSync> | undefined;
  try {
    entry = lstatSync(out, { throwIfNoEntry: false });
  } catch {
    throw VaultError.invalidInput(`--out: cannot check ${out} (is its directory searchable?)`);
  }
  if (entry !== undefined && !entry.isFile()) {
    throw VaultError.invalidInput(`--out: ${out} exists and is not a regular file`);
  }
}

export function registerProxyCaCommands(proxy: Command): void {
  const ca = proxy
    .command("ca")
    .description(
      "The Harpoc CA of the proxy's CONNECT mode (secret://harpoc-ca), and the classical one beside it (secret://harpoc-ca-classical): created in the vault, shown, the root exported for the consumers' trust",
    );

  ca.command("init")
    .description(
      "Create the Harpoc CA in the vault — an ML-DSA-65 root and the intermediate it signs, name-constrained to the hosts the proxy serves CONNECT for (the root's key discarded) — and print the hosts, the algorithm and its class, both expiries and both fingerprints; never a key",
    )
    .option(
      "--name-constraints <host>",
      "A host the proxy serves CONNECT for and the CA issues for: a DNS name (it and its subdomains) or an IP address (repeatable; required, but refused with --classical)",
      collect,
      [],
    )
    .option(
      "--unconstrained",
      `The fallback for a client that rejects a constrained root: certificates without name constraints (the proxy still serves the listed hosts alone), at most ${String(MAX_UNCONSTRAINED_CA_DAYS)} days`,
    )
    .option(
      "--classical",
      "Create an EC P-384 CA beside the ML-DSA-65 one, for the agents whose clients cannot validate an ML-DSA chain: the same hosts and constraint mode, ending no later",
    )
    .option(
      "--days <n>",
      `The CA's lifetime in days (default ${String(DEFAULT_CA_DAYS)}, at most ${String(MAX_CA_DAYS)}; with --unconstrained default ${String(DEFAULT_UNCONSTRAINED_CA_DAYS)}, at most ${String(MAX_UNCONSTRAINED_CA_DAYS)}; with --classical default ${String(DEFAULT_CLASSICAL_CA_DAYS)}, beside an unconstrained CA default and at most ${String(MAX_UNCONSTRAINED_CA_DAYS)}, a default ending with secret://harpoc-ca at the latest and a value past its end refused)`,
    )
    .option(
      "--force",
      "Replace an existing Harpoc CA (the old one is revoked, and a classical CA with it); with --classical the classical CA alone",
    )
    .option("--json", "Output as JSON")
    .action(async (options: ProxyCaInitOptions, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        const plan = parseProxyCaInitOptions(options);
        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const { classical } = plan;
          const { hosts, unconstrained, days, latest } = plan.classical
            ? await classicalCaPlan(engine, plan.days)
            : plan;
          const material = createCa({
            algorithm: classical ? "p-384" : "ml-dsa-65",
            ...(unconstrained ? { permittedHosts: [], unconstrained } : { permittedHosts: hosts }),
            validityDays: days,
            latest,
          });
          const created = await engine.createProxyCa({
            certPem: material.certPem,
            keyPem: material.keyPem,
            rootPem: material.rootPem,
            hosts,
            unconstrained,
            classical,
            force: options.force === true,
          });
          if (options.json) {
            printJson({
              handle: created.handle,
              hosts: created.hosts,
              unconstrained: created.unconstrained,
              notAfter: created.notAfter,
              fingerprint256: created.fingerprint256,
              rootNotAfter: created.rootNotAfter,
              rootFingerprint256: created.rootFingerprint256,
              keyAlgorithm: created.keyAlgorithm,
              keyClass: created.keyClass,
              replaced: created.replaced,
              classicalRevoked: created.classicalRevoked,
            });
          } else {
            printCreated(created, classical);
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });

  ca.command("status")
    .description(
      "Show each Harpoc CA the vault holds, the classical one too: its state (live, expired or, for a classical CA the daemon does not serve beside the stored Harpoc CA, not-served), algorithm and class, hosts, name constraints, both expiries and both fingerprints; never a key",
    )
    .option("--json", "Output as JSON")
    .action(async (options: { json?: boolean }, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const stored = await engine.proxyCaStatus();
          if (stored.length === 0) throw VaultError.proxyCaNotConfigured();
          if (options.json) {
            printJson(stored);
          } else {
            for (const [index, entry] of stored.entries()) {
              if (index > 0) console.log("");
              printStatus(entry);
            }
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });

  ca.command("export")
    .description(
      "Print the Harpoc CA's root certificate (public — the trust anchor) to stdout, or write it to --out, for a consumer's trust (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO)",
    )
    .option(
      "--out <path>",
      "Write the root certificate to this file (mode 0644; a regular file there is replaced)",
    )
    .option(
      "--classical",
      "The root of the classical CA (secret://harpoc-ca-classical), with a warning where the daemon does not serve that CA",
    )
    .option("--json", "Output as JSON")
    .action(async (options: ProxyCaExportOptions, cmd: Command) => {
      const classical = options.classical === true;
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        if (options.out !== undefined) assertExportOut(options.out);
        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const root = await engine.proxyCaCertificate({ classical });
          if (root === null) {
            throw classical
              ? VaultError.proxyClassicalCaNotConfigured("no-classical")
              : VaultError.proxyCaNotConfigured();
          }
          if (classical) await warnOfUnservedClassicalCa(engine);
          if (options.out !== undefined) {
            writeCaFile(options.out, root.certPem, EXPORTED_CA_FILE_MODE);
            if (options.json) {
              printJson({
                handle: root.handle,
                out: options.out,
                notAfter: root.notAfter,
                fingerprint256: root.fingerprint256,
              });
            } else {
              printSuccess(
                `${classical ? "Classical " : ""}Harpoc CA root written to ${options.out} (SHA-256 ${root.fingerprint256}, until ${iso(root.notAfter)})`,
              );
            }
            return;
          }
          if (options.json) {
            printJson({
              handle: root.handle,
              certPem: root.certPem,
              notAfter: root.notAfter,
              fingerprint256: root.fingerprint256,
            });
          } else {
            process.stdout.write(root.certPem);
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });
}
