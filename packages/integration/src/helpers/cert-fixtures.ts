import { readFileSync } from "node:fs";

/**
 * Canonical certificate fixtures, read from @harpoc/core — a declared
 * dependency of this package, so the read follows the dependency graph.
 * Single source: the inline copies these replace drifted silently before.
 * Test-only cross-package reads are deliberate.
 */
const CORE_CERTS = new URL("../../../core/src/__fixtures__/certs/", import.meta.url);

const read = (dir: URL, name: string): string => readFileSync(new URL(name, dir), "utf8");

export const KEY_PEM = read(CORE_CERTS, "rsa-key.pem");
export const CERT_PEM = read(CORE_CERTS, "rsa-cert.pem");
export const REQUEST_PEM = read(CORE_CERTS, "rsa-request.pem");
export const RENEWED_CERT_PEM = read(CORE_CERTS, "rsa-cert-renewed.pem");
export const OTHER_KEY_PEM = read(CORE_CERTS, "other-key.pem");
export const OTHER_REQUEST_PEM = read(CORE_CERTS, "other-request.pem");
export const EXPIRED_KEY_PEM = read(CORE_CERTS, "expired-key.pem");
export const EXPIRED_CERT_PEM = read(CORE_CERTS, "expired-cert.pem");
export const ML_DSA_KEY_PEM = read(CORE_CERTS, "ml-dsa-65-key-both.pem");
export const ML_DSA_CERT_PEM = read(CORE_CERTS, "ml-dsa-65-cert.pem");
export const ML_DSA_OTHER_KEY_PEM = read(CORE_CERTS, "ml-dsa-65-other-key.pem");
export const SECOND_CA_CERT_PEM = read(CORE_CERTS, "second-ca-cert.pem");
export const SECOND_CA_KEY_PEM = read(CORE_CERTS, "second-ca-key.pem");
