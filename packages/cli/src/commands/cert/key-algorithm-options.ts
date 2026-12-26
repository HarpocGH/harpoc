import {
  CERT_EC_CURVES,
  CERT_KEY_ALGORITHMS,
  CERT_ML_DSA_SETS,
  CERT_RSA_BITS,
  DEFAULT_CERT_KEY,
  keyAlgorithmLabel,
  keyClassOf,
  VaultError,
} from "@harpoc/shared";
import type { PublicKeyDescriptor } from "@harpoc/shared";
import type { AccountKeyChoice, KeyPairOptions } from "@harpoc/cert-manager";

type KeyAlgorithm = (typeof CERT_KEY_ALGORITHMS)[number];
type RsaKeySize = (typeof CERT_RSA_BITS)[number];
type EcCurve = (typeof CERT_EC_CURVES)[number];
type MlDsaParameterSet = (typeof CERT_ML_DSA_SETS)[number];

interface KeyOptions {
  algorithm: string;
  bits?: string;
  curve?: string;
  parameterSet?: string;
}

const ISSUABLE_ALGORITHMS = CERT_KEY_ALGORITHMS.filter((algorithm) => algorithm !== "ml-dsa");

export const ISSUABLE_ALGORITHM_OPTION = [
  `--algorithm <${ISSUABLE_ALGORITHMS.join("|")}>`,
  "Certificate key algorithm",
  DEFAULT_CERT_KEY.algorithm,
] as const;
export const BITS_OPTION = [
  `--bits <${CERT_RSA_BITS.join("|")}>`,
  `RSA key size (only with --algorithm rsa; default ${DEFAULT_CERT_KEY.bits})`,
] as const;
export const CURVE_OPTION = [
  `--curve <${CERT_EC_CURVES.join("|")}>`,
  `EC named curve (only with --algorithm ec; default ${DEFAULT_CERT_KEY.curve})`,
] as const;
export const PARAMETER_SET_OPTION = [
  `--parameter-set <${CERT_ML_DSA_SETS.join("|")}>`,
  `ML-DSA parameter set (only with --algorithm ml-dsa; default ${DEFAULT_CERT_KEY.parameterSet})`,
] as const;

const ACCOUNT_KEYS: Readonly<Record<AccountKeyChoice, PublicKeyDescriptor>> = {
  "p-384": { type: "ec", curve: "P-384" },
  "ml-dsa-44": { type: "ml-dsa-44" },
};
const ACCOUNT_KEY_CHOICES = Object.keys(ACCOUNT_KEYS) as AccountKeyChoice[];

export const ACCOUNT_KEY_OPTION = [
  `--account-key <${ACCOUNT_KEY_CHOICES.join("|")}>`,
  "ACME account key; an ml-dsa-44 key is replaced by a p-384 one where the CA answers that it does not take the key",
  "p-384",
] as const;

const PARAMETER_OWNERS = [
  ["modulusLength", "--bits", "rsa"],
  ["namedCurve", "--curve", "ec"],
  ["parameterSet", "--parameter-set", "ml-dsa"],
] as const satisfies readonly (readonly [keyof KeyPairOptions, string, KeyAlgorithm])[];

function notListed(name: string, value: string, listed: readonly unknown[]): VaultError {
  return VaultError.invalidInput(
    `Invalid ${name} "${value}". Must be one of: ${listed.join(", ")}.`,
  );
}

export function parseAlgorithm(
  value: string,
  algorithms: readonly KeyAlgorithm[] = CERT_KEY_ALGORITHMS,
): KeyAlgorithm {
  const algorithm = algorithms.find((listed) => listed === value);
  if (algorithm === undefined) throw notListed("algorithm", value, algorithms);
  return algorithm;
}

export function parseBits(value: string | undefined): RsaKeySize | undefined {
  if (value === undefined) return undefined;
  const bits = CERT_RSA_BITS.find((listed) => String(listed) === value);
  if (bits === undefined) throw notListed("bits", value, CERT_RSA_BITS);
  return bits;
}

export function parseCurve(value: string | undefined): EcCurve | undefined {
  if (value === undefined) return undefined;
  const curve = CERT_EC_CURVES.find((listed) => listed === value);
  if (curve === undefined) throw notListed("curve", value, CERT_EC_CURVES);
  return curve;
}

export function parseParameterSet(value: string | undefined): MlDsaParameterSet | undefined {
  if (value === undefined) return undefined;
  const parameterSet = CERT_ML_DSA_SETS.find((listed) => String(listed) === value);
  if (parameterSet === undefined) throw notListed("parameter set", value, CERT_ML_DSA_SETS);
  return parameterSet;
}

export function parseAccountKey(value: string): AccountKeyChoice {
  const choice = ACCOUNT_KEY_CHOICES.find((listed) => listed === value);
  if (choice === undefined) throw notListed("account key", value, ACCOUNT_KEY_CHOICES);
  return choice;
}

/**
 * Called before the vault opens, so that a mistyped or mismatched option spends no key pair and
 * reaches no engine and no server. A parameter beside an algorithm it does not belong to, the
 * defaulted one included, is refused: an operator's explicit strength request is not dropped
 * without a word.
 */
export function keyChoice(options: KeyOptions): KeyPairOptions;
export function keyChoice<A extends KeyAlgorithm>(
  options: KeyOptions,
  algorithms: readonly A[],
): KeyPairOptions & { algorithm: A };
export function keyChoice(
  options: KeyOptions,
  algorithms: readonly KeyAlgorithm[] = CERT_KEY_ALGORITHMS,
): KeyPairOptions {
  const choice: KeyPairOptions = {
    algorithm: parseAlgorithm(options.algorithm, algorithms),
    modulusLength: parseBits(options.bits),
    namedCurve: parseCurve(options.curve),
    parameterSet: parseParameterSet(options.parameterSet),
  };
  for (const [parameter, flag, owner] of PARAMETER_OWNERS) {
    if (choice[parameter] !== undefined && choice.algorithm !== owner) {
      throw VaultError.invalidInput(`${flag} only applies with --algorithm ${owner}.`);
    }
  }
  return choice;
}

/** {@link keyChoice} for a certificate that a public CA issues; `what` names the command in the refusal. */
export function issuableKeyChoice(
  what: string,
  options: KeyOptions,
): KeyPairOptions & { algorithm: (typeof ISSUABLE_ALGORITHMS)[number] } {
  if (options.algorithm === "ml-dsa" || options.parameterSet !== undefined) {
    throw VaultError.invalidInput(
      `${what} cannot use --algorithm ml-dsa: no public CA certifies such a key (cert csr makes a request for a private CA)`,
    );
  }
  return keyChoice(options, ISSUABLE_ALGORITHMS);
}

function descriptorOf(choice: KeyPairOptions): PublicKeyDescriptor {
  const { algorithm = DEFAULT_CERT_KEY.algorithm } = choice;
  switch (algorithm) {
    case "rsa":
      return { type: "rsa", bits: choice.modulusLength ?? DEFAULT_CERT_KEY.bits };
    case "ec":
      return { type: "ec", curve: choice.namedCurve ?? DEFAULT_CERT_KEY.curve };
    case "ml-dsa":
      return { type: `ml-dsa-${choice.parameterSet ?? DEFAULT_CERT_KEY.parameterSet}` };
  }
}

export function warnFlaggedKey(choice: KeyPairOptions): void {
  const chosen = descriptorOf(choice);
  if (keyClassOf(chosen) !== "flagged") return;
  const byDefault = descriptorOf({ algorithm: choice.algorithm });
  console.error(
    `Warning: ${keyAlgorithmLabel(chosen)} is a flagged key type; the default is ${keyAlgorithmLabel(byDefault)}.`,
  );
}

export function warnAccountKey(asked: AccountKeyChoice, got: string): void {
  const label = keyAlgorithmLabel(ACCOUNT_KEYS[asked]);
  if (got === label) return;
  console.error(`Warning: the CA refused an ${label} account key; the account uses ${got}.`);
}
