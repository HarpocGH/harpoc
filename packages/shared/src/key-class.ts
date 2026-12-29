export type KeyClass = "post-quantum" | "classical" | "flagged";

export interface PublicKeyDescriptor {
  type: string;
  curve?: string;
  bits?: number;
}

interface NamedKey {
  label: string;
  keyClass: KeyClass;
}

const MIN_CLASSICAL_RSA_BITS = 3072;

const KEYS_BY_TYPE: ReadonlyMap<string, NamedKey> = new Map([
  ["ml-dsa-44", { label: "ML-DSA-44", keyClass: "post-quantum" }],
  ["ml-dsa-65", { label: "ML-DSA-65", keyClass: "post-quantum" }],
  ["ml-dsa-87", { label: "ML-DSA-87", keyClass: "post-quantum" }],
  ["ssh-mldsa44-ed25519", { label: "ML-DSA-44 + Ed25519", keyClass: "post-quantum" }],
  ["ssh-mldsa87-p384", { label: "ML-DSA-87 + EC P-384", keyClass: "post-quantum" }],
  ["ed25519", { label: "Ed25519", keyClass: "flagged" }],
]);

const P256: NamedKey = { label: "EC P-256", keyClass: "flagged" };
const P384: NamedKey = { label: "EC P-384", keyClass: "classical" };
const P521: NamedKey = { label: "EC P-521", keyClass: "classical" };

const EC_KEYS_BY_CURVE: ReadonlyMap<string, NamedKey> = new Map([
  ["prime256v1", P256],
  ["P-256", P256],
  ["nistp256", P256],
  ["secp384r1", P384],
  ["P-384", P384],
  ["nistp384", P384],
  ["secp521r1", P521],
  ["P-521", P521],
  ["nistp521", P521],
]);

const RSA_LABELS: ReadonlyMap<string, string> = new Map([
  ["rsa", "RSA"],
  ["rsa-pss", "RSA-PSS"],
]);

// A type or a curve can be a foreign file's or a peer's text, so an unlisted one is never repeated.
function namedKey({ type, curve, bits }: PublicKeyDescriptor): NamedKey {
  if (type === "ec") {
    return EC_KEYS_BY_CURVE.get(curve ?? "") ?? { label: "EC", keyClass: "flagged" };
  }
  const rsa = RSA_LABELS.get(type);
  if (rsa !== undefined) {
    if (bits === undefined) return { label: rsa, keyClass: "flagged" };
    return {
      label: `${rsa} ${bits}`,
      keyClass: bits >= MIN_CLASSICAL_RSA_BITS ? "classical" : "flagged",
    };
  }
  return KEYS_BY_TYPE.get(type) ?? { label: "other", keyClass: "flagged" };
}

export function keyClassOf(key: PublicKeyDescriptor): KeyClass {
  return namedKey(key).keyClass;
}

export function keyAlgorithmLabel(key: PublicKeyDescriptor): string {
  return namedKey(key).label;
}

export function publicKeyDescriptorOf(key: {
  asymmetricKeyType?: string;
  asymmetricKeyDetails?: { namedCurve?: string; modulusLength?: number };
}): PublicKeyDescriptor {
  return {
    type: key.asymmetricKeyType ?? "other",
    curve: key.asymmetricKeyDetails?.namedCurve,
    bits: key.asymmetricKeyDetails?.modulusLength,
  };
}
