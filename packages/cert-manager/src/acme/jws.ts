import { createHash, createPublicKey, sign, type KeyObject } from "node:crypto";
import { privateKeyFromPem } from "@harpoc/core";
import { VaultError } from "@harpoc/shared";
import { rsaPublicIntegersOf } from "../rsa-public-integers.js";

export interface JwsOptions {
  payload: object | "";
  protectedHeader: Record<string, unknown>;
  privateKeyPem: string;
}

export interface FlattenedJws {
  protected: string;
  payload: string;
  signature: string;
}

/* RFC 7638 §3.2, and RFC 9964 §6 for AKP: the thumbprint covers these members
 * and nothing else — whatever more the JWK carries (a kid, a use, the alg of an
 * EC or RSA key) must be stripped before hashing. */
const CANONICAL_JWK_MEMBERS = new Map<string, readonly string[]>([
  ["AKP", ["alg", "kty", "pub"]],
  ["EC", ["crv", "kty", "x", "y"]],
  ["RSA", ["e", "kty", "n"]],
]);

const EC_ALGORITHMS = new Map<string, JwsAlgorithm>([
  ["P-256", { alg: "ES256", hash: "sha256" }],
  ["P-384", { alg: "ES384", hash: "sha384" }],
  ["P-521", { alg: "ES512", hash: "sha512" }],
]);

const RSA_ALGORITHM: JwsAlgorithm = { alg: "RS256", hash: "sha256" };

const AKP_ALGORITHMS = new Map<string, JwsAlgorithm>([
  ["ML-DSA-44", { alg: "ML-DSA-44", hash: null }],
]);

const SIGNING_KEY_TYPES: ReadonlySet<string> = new Set(["ec", "rsa", "ml-dsa-44"]);

interface JwsAlgorithm {
  alg: string;
  /** `null` where the key signs the bytes themselves. */
  hash: string | null;
}

export function signJws(options: JwsOptions): FlattenedJws {
  const key = loadKey(options.privateKeyPem);
  const { alg, hash } = keyAlgorithm(key);
  const declared = options.protectedHeader["alg"];
  if (declared !== undefined && declared !== alg) {
    throw VaultError.certAcmeFailed(
      `protected header alg does not match the signing key (expected ${alg})`,
    );
  }
  const protectedPart = base64url(serialize(options.protectedHeader, "protected header"));
  const payloadPart =
    options.payload === "" ? "" : base64url(serialize(options.payload, "payload"));
  const signingInput = Buffer.from(`${protectedPart}.${payloadPart}`, "ascii");
  /* JWS carries an ECDSA signature as the raw r||s pair (RFC 7518 §3.4), not as
   * the DER SEQUENCE node emits by default — the opposite of the PKCS#10
   * signature signWith makes in ../signature-algorithms.ts, which must stay DER. */
  let signature: Buffer;
  try {
    signature =
      key.asymmetricKeyType === "ec"
        ? sign(hash, signingInput, { key, dsaEncoding: "ieee-p1363" })
        : sign(hash, signingInput, key);
  } catch {
    throw VaultError.certAcmeFailed("the private key cannot sign");
  }
  return {
    protected: protectedPart,
    payload: payloadPart,
    signature: signature.toString("base64url"),
  };
}

export function publicJwk(privateKeyPem: string): Record<string, string> {
  return canonicalJwk(exportJwk(loadKey(privateKeyPem)));
}

export function jwkThumbprint(jwk: Record<string, string>): string {
  const canonical = JSON.stringify(canonicalJwk(jwk));
  return createHash("sha256").update(canonical).digest("base64url");
}

function canonicalJwk(jwk: Record<string, unknown>): Record<string, string> {
  const kty = ownString(jwk, "kty");
  const members = CANONICAL_JWK_MEMBERS.get(kty ?? "");
  if (!members) {
    throw VaultError.certAcmeFailed(`unsupported JWK key type: ${kty ?? "(absent)"}`);
  }
  const canonical: Record<string, string> = {};
  for (const member of members) {
    const value = ownString(jwk, member);
    if (value === undefined) {
      throw VaultError.certAcmeFailed(`JWK is missing the required member: ${member}`);
    }
    canonical[member] = value;
  }
  return canonical;
}

function ownString(source: Record<string, unknown>, member: string): string | undefined {
  if (!Object.hasOwn(source, member)) return undefined;
  const value = source[member];
  return typeof value === "string" ? value : undefined;
}

function keyAlgorithm(key: KeyObject): JwsAlgorithm {
  const jwk = exportJwk(key);
  const algorithm = jwkAlgorithm(jwk);
  if (!algorithm) {
    throw VaultError.certAcmeFailed(`unsupported EC curve: ${ownString(jwk, "crv") ?? "(absent)"}`);
  }
  return algorithm;
}

function exportJwk(key: KeyObject): Record<string, unknown> {
  if (key.asymmetricKeyType === "rsa") return rsaJwk(key);
  const publicKey = createPublicKey(key);
  try {
    return publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  } catch {
    throw VaultError.certAcmeFailed("unsupported EC curve: it has no JWK name");
  }
}

function rsaJwk(key: KeyObject): Record<string, unknown> {
  const { n, e } = rsaPublicIntegersOf(key);
  return { kty: "RSA", n: n.toString("base64url"), e: e.toString("base64url") };
}

function jwkAlgorithm(jwk: Record<string, unknown>): JwsAlgorithm | undefined {
  const kty = ownString(jwk, "kty");
  if (kty === "RSA") return RSA_ALGORITHM;
  if (kty === "EC") return EC_ALGORITHMS.get(ownString(jwk, "crv") ?? "");
  if (kty === "AKP") return AKP_ALGORITHMS.get(ownString(jwk, "alg") ?? "");
  return undefined;
}

/** The JOSE `alg` of a public JWK, or undefined for one `signJws` cannot sign with — the one table. */
export function jwsAlgOf(jwk: Record<string, string>): string | undefined {
  return jwkAlgorithm(jwk)?.alg;
}

function loadKey(privateKeyPem: string): KeyObject {
  const key = privateKeyFromPem(privateKeyPem);
  if (key === undefined) throw VaultError.certAcmeFailed("private key PEM is not parseable");
  if (!SIGNING_KEY_TYPES.has(key.asymmetricKeyType ?? "")) {
    throw VaultError.certAcmeFailed(`unsupported key type: ${key.asymmetricKeyType ?? "other"}`);
  }
  return key;
}

function serialize(value: unknown, what: string): string {
  const detail = `${what} is not JSON-serializable`;
  let json: unknown;
  try {
    json = JSON.stringify(value);
  } catch {
    throw VaultError.certAcmeFailed(detail);
  }
  if (typeof json !== "string") throw VaultError.certAcmeFailed(detail);
  return json;
}

function base64url(value: string): string {
  return Buffer.from(value, "utf8").toString("base64url");
}
