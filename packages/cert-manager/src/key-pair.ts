import { generateKeyPairSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import {
  CERT_EC_CURVES,
  CERT_KEY_ALGORITHMS,
  CERT_ML_DSA_SETS,
  CERT_RSA_BITS,
  DEFAULT_CERT_KEY,
  VaultError,
} from "@harpoc/shared";

type CertKeyAlgorithm = (typeof CERT_KEY_ALGORITHMS)[number];
type MlDsaParameterSet = (typeof CERT_ML_DSA_SETS)[number];

/** A parameter is refused beside an algorithm it does not belong to, a defaulted one included. */
export interface KeyPairOptions {
  algorithm?: CertKeyAlgorithm;
  modulusLength?: (typeof CERT_RSA_BITS)[number];
  namedCurve?: (typeof CERT_EC_CURVES)[number];
  parameterSet?: MlDsaParameterSet;
}

const PARAMETERS = {
  modulusLength: { owner: "rsa", listed: CERT_RSA_BITS },
  namedCurve: { owner: "ec", listed: CERT_EC_CURVES },
  parameterSet: { owner: "ml-dsa", listed: CERT_ML_DSA_SETS },
} as const satisfies Record<
  Exclude<keyof KeyPairOptions, "algorithm">,
  { owner: CertKeyAlgorithm; listed: readonly unknown[] }
>;

export function generateCertKeyPair(options: KeyPairOptions = {}): {
  privateKeyPem: string;
  publicKeyPem: string;
} {
  const { algorithm = DEFAULT_CERT_KEY.algorithm } = options;
  assertListed("algorithm", algorithm, CERT_KEY_ALGORITHMS);
  assertParameters(algorithm, options);
  const { privateKey, publicKey } = keyPair(algorithm, options);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function mlDsaKeyPair(parameterSet: MlDsaParameterSet): {
  privateKey: KeyObject;
  publicKey: KeyObject;
} {
  try {
    return generateKeyPairSync(`ml-dsa-${parameterSet}`);
  } catch {
    throw VaultError.certCsrFailed(
      "this Node.js cannot make an ML-DSA key (it needs OpenSSL 3.5 or later)",
    );
  }
}

function keyPair(
  algorithm: CertKeyAlgorithm,
  options: KeyPairOptions,
): { privateKey: KeyObject; publicKey: KeyObject } {
  if (algorithm === "ml-dsa") {
    return mlDsaKeyPair(options.parameterSet ?? DEFAULT_CERT_KEY.parameterSet);
  }
  if (algorithm === "rsa") {
    return generateKeyPairSync("rsa", {
      modulusLength: options.modulusLength ?? DEFAULT_CERT_KEY.bits,
    });
  }
  return generateKeyPairSync("ec", { namedCurve: options.namedCurve ?? DEFAULT_CERT_KEY.curve });
}

function assertParameters(algorithm: CertKeyAlgorithm, options: KeyPairOptions): void {
  for (const [parameter, { owner, listed }] of Object.entries(PARAMETERS)) {
    const value = options[parameter as keyof KeyPairOptions];
    if (value === undefined) continue;
    if (owner !== algorithm) {
      throw VaultError.certCsrFailed(`${parameter} applies only to algorithm "${owner}"`);
    }
    assertListed(parameter, value, listed);
  }
}

function assertListed(field: string, value: unknown, listed: readonly unknown[]): void {
  if (!listed.includes(value)) {
    throw VaultError.certCsrFailed(`${field} must be one of ${listed.join(", ")}`);
  }
}
