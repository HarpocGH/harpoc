import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  verify,
} from "node:crypto";
import { privateKeyFromPem } from "@harpoc/core";
import { ErrorCode } from "@harpoc/shared";
import { buildCsr } from "./csr-generator.js";
import { derInteger, derIntegerFromBytes, derSequence } from "./der.js";
import { generateCertKeyPair } from "./key-pair.js";
import type { KeyPairOptions } from "./key-pair.js";
import { signatureAlgorithmFor } from "./signature-algorithms.js";
import {
  expectAbsent,
  expectVaultError,
  longScalarKey,
  rsaKeyThatCannotSign,
  watchKeyDetails,
} from "@harpoc/test-utils";

/*
 * The golden fixtures were produced once with OpenSSL 3.5.3 and are committed:
 *
 *   openssl genrsa -out csr-fixture-key.pem 2048
 *   openssl req -new -key csr-fixture-key.pem -out csr-fixture.pem -utf8 \
 *     -subj "/CN=golden.example.com" \
 *     -addext "subjectAltName=DNS:golden.example.com,DNS:www.golden.example.com,IP:203.0.113.7"
 *
 * (CRLF stripped afterwards so the fixtures match the LF fixtures already in
 * this directory.) `openssl asn1parse -in csr-fixture.pem` shows the subject as
 * UTF8STRING, so the byte-for-byte comparison below holds without any
 * structural fallback. RSA PKCS#1 v1.5 signing is deterministic, which is what
 * makes a whole-CSR byte compare possible.
 */

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (n: string): string => readFileSync(join(FIXTURES, n), "utf8");
const hex = (u: Uint8Array): string => Buffer.from(u).toString("hex");
const csrFailed = expect.objectContaining({ code: ErrorCode.CERT_CSR_FAILED });

function topLevelChildren(der: Uint8Array): Uint8Array[] {
  const children: Uint8Array[] = [];
  const outerLen = der[1] as number;
  let i = 1 + (outerLen < 0x80 ? 1 : 1 + (outerLen & 0x7f));
  while (i < der.length) {
    const start = i;
    const lb = der[start + 1] as number;
    const hl = lb < 0x80 ? 2 : 2 + (lb & 0x7f);
    const cl =
      lb < 0x80
        ? lb
        : Number(
            Buffer.from(der.slice(start + 2, start + 2 + (lb & 0x7f))).readUIntBE(0, lb & 0x7f),
          );
    children.push(der.slice(start, start + hl + cl));
    i = start + hl + cl;
  }
  return children;
}

/** An RSA key that is sound but for its public exponent, a random one of `length` bytes. */
function rsaKeyOfLongExponent(length: number): string {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = privateKey.export({ format: "jwk" });
  const exponent = randomBytes(length);
  exponent[0] = 0x40;
  exponent[length - 1] = 0x01;
  const member = (name: "n" | "d" | "p" | "q" | "dp" | "dq" | "qi"): Uint8Array =>
    derIntegerFromBytes(Buffer.from(jwk[name] as string, "base64url"));
  const der = derSequence([
    derInteger(0),
    member("n"),
    derIntegerFromBytes(exponent),
    ...(["d", "p", "q", "dp", "dq", "qi"] as const).map(member),
  ]);
  return createPrivateKey({ key: Buffer.from(der), format: "der", type: "pkcs1" })
    .export({ type: "pkcs1", format: "pem" })
    .toString();
}

const PEM_ENCODINGS = {
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
} as const;

function signatureBytes(der: Uint8Array): Uint8Array {
  const bitString = topLevelChildren(der)[2] as Uint8Array;
  const lb = bitString[1] as number;
  const hl = lb < 0x80 ? 2 : 2 + (lb & 0x7f);
  return bitString.slice(hl + 1);
}

function expectSignedAs(
  pair: { privateKeyPem: string; publicKeyPem: string },
  identifier: string,
  hash: string | null,
): void {
  const { der } = buildCsr({ privateKeyPem: pair.privateKeyPem, commonName: "sig.example.com" });
  const [tbs, algorithm] = topLevelChildren(der) as [Uint8Array, Uint8Array];
  expect(hex(algorithm)).toBe(identifier);
  expect(verify(hash, tbs, pair.publicKeyPem, signatureBytes(der))).toBe(true);
}

describe("buildCsr", () => {
  it("byte-matches the openssl golden CSR for the fixed RSA key (utf8 subject)", () => {
    const { der, pem } = buildCsr({
      privateKeyPem: fx("csr-fixture-key.pem"),
      commonName: "golden.example.com",
      sans: ["golden.example.com", "www.golden.example.com", "203.0.113.7"],
    });
    const goldenB64 = fx("csr-fixture.pem").replace(/-----[^-]+-----|\s/g, "");
    expect(Buffer.from(der).toString("base64")).toBe(goldenB64);
    expect(pem).toContain("BEGIN CERTIFICATE REQUEST");
    expect(pem.replace(/\r\n/g, "\n")).toBe(fx("csr-fixture.pem").replace(/\r\n/g, "\n"));
  });

  it("embeds the key's exact SPKI", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({ algorithm: "ec" });
    const { der } = buildCsr({ privateKeyPem, commonName: "spki.example.com" });
    const spki = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
    expect(Buffer.from(der).includes(spki)).toBe(true);
  });

  it.each<{ key: string; options: KeyPairOptions; identifier: string; hash: string | null }>([
    {
      key: "RSA 2048",
      options: { algorithm: "rsa", modulusLength: 2048 },
      identifier: "300d06092a864886f70d01010b0500",
      hash: "sha256",
    },
    {
      key: "RSA 3072",
      options: { algorithm: "rsa", modulusLength: 3072 },
      identifier: "300d06092a864886f70d01010c0500",
      hash: "sha384",
    },
    {
      key: "RSA 4096",
      options: { algorithm: "rsa", modulusLength: 4096 },
      identifier: "300d06092a864886f70d01010c0500",
      hash: "sha384",
    },
    {
      key: "P-256",
      options: { algorithm: "ec", namedCurve: "P-256" },
      identifier: "300a06082a8648ce3d040302",
      hash: "sha256",
    },
    {
      key: "P-384",
      options: { algorithm: "ec", namedCurve: "P-384" },
      identifier: "300a06082a8648ce3d040303",
      hash: "sha384",
    },
    {
      key: "ML-DSA-44",
      options: { algorithm: "ml-dsa", parameterSet: 44 },
      identifier: "300b0609608648016503040311",
      hash: null,
    },
    {
      key: "ML-DSA-65",
      options: { algorithm: "ml-dsa", parameterSet: 65 },
      identifier: "300b0609608648016503040312",
      hash: null,
    },
    {
      key: "ML-DSA-87",
      options: { algorithm: "ml-dsa", parameterSet: 87 },
      identifier: "300b0609608648016503040313",
      hash: null,
    },
  ])("the request's algorithm follows its key: $key", ({ options, identifier, hash }) => {
    expectSignedAs(generateCertKeyPair(options), identifier, hash);
  });

  it.each([
    {
      key: "P-521",
      pair: () => generateKeyPairSync("ec", { namedCurve: "P-521", ...PEM_ENCODINGS }),
      identifier: "300a06082a8648ce3d040304",
      hash: "sha512",
    },
    {
      key: "RSA 2560",
      pair: () => generateKeyPairSync("rsa", { modulusLength: 2560, ...PEM_ENCODINGS }),
      identifier: "300d06092a864886f70d01010c0500",
      hash: "sha384",
    },
  ])("a key only a caller can hand over follows the same table: $key", (row) => {
    const { privateKey, publicKey } = row.pair();
    expectSignedAs(
      { privateKeyPem: privateKey, publicKeyPem: publicKey },
      row.identifier,
      row.hash,
    );
  });

  it("a curve without a pairing is refused", async () => {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "secp256k1",
      ...PEM_ENCODINGS,
    });
    const err = await expectVaultError(
      () => buildCsr({ privateKeyPem: privateKey, commonName: "x.example.com" }),
      ErrorCode.CERT_CSR_FAILED,
    );
    expect(err.message).toBe("CSR generation failed: an EC key must be on P-256, P-384 or P-521");
  });

  it.each([
    { bits: 2048, hash: "sha256" },
    { bits: 2050, hash: "sha384" },
  ])("an RSA key of $bits bits signs on $hash, and node is asked for no details of it", (row) => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: row.bits });
    const details = watchKeyDetails();
    try {
      expect(signatureAlgorithmFor(privateKey)?.hash).toBe(row.hash);
      expect(details).toHaveBeenCalledTimes(0);
    } finally {
      details.mockRestore();
    }
  });

  it.each([
    { what: "a DNS name of non-ASCII", san: "schön.example.com" },
    { what: "an address with a zone id", san: "fe80::1%eth0" },
  ])(
    "$what refused for an RSA key with an exponent of 8192 bytes leaves the next key, a sound one, to be read",
    async ({ san }) => {
      const sound = generateCertKeyPair({ algorithm: "ec" }).privateKeyPem;
      const privateKeyPem = rsaKeyOfLongExponent(8192);

      await expectVaultError(
        () => buildCsr({ privateKeyPem, commonName: "x.example.com", sans: [san] }),
        ErrorCode.CERT_CSR_FAILED,
      );

      expect(privateKeyFromPem(sound)?.asymmetricKeyType).toBe("ec");
    },
  );

  it("encodes IPv6 SANs as 16-byte iPAddress entries, compressed forms included", () => {
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec" });
    const { der } = buildCsr({
      privateKeyPem,
      commonName: "v6.example.com",
      sans: ["::1", "2001:db8::7", "fe80::", "::ffff:192.0.2.1"],
    });
    const body = hex(der);
    expect(body).toContain("871000000000000000000000000000000001");
    expect(body).toContain("871020010db8000000000000000000000007");
    expect(body).toContain("8710fe800000000000000000000000000000");
    expect(body).toContain("871000000000000000000000ffffc0000201");
  });

  it("refuses an IPv6 SAN carrying a zone id instead of dropping the zone", () => {
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec" });
    for (const san of ["fe80::1%eth0", "::1%1", "fe80::%eth0"]) {
      expect(() => buildCsr({ privateKeyPem, commonName: "v6.example.com", sans: [san] })).toThrow(
        csrFailed,
      );
    }
  });

  it("omits the extensionRequest attribute entirely when no SANs are given", () => {
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec" });
    const { der } = buildCsr({ privateKeyPem, commonName: "bare.example.com" });
    const tbs = hex(topLevelChildren(der)[0] as Uint8Array);
    expect(tbs).not.toContain("06092a864886f70d01090e");
    expect(tbs.endsWith("a000")).toBe(true);
  });

  it("rejects an unparseable private key, an unsupported key type and a non-ASCII SAN", () => {
    expect(() => buildCsr({ privateKeyPem: "not a pem", commonName: "x.example.com" })).toThrow(
      csrFailed,
    );
    const { privateKey } = generateKeyPairSync("ed25519", PEM_ENCODINGS);
    expect(() => buildCsr({ privateKeyPem: privateKey, commonName: "x.example.com" })).toThrow(
      csrFailed,
    );
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec" });
    expect(() =>
      buildCsr({ privateKeyPem, commonName: "x.example.com", sans: ["schön.example.com"] }),
    ).toThrow(csrFailed);
  });

  it.each(["P-256", "P-384", "P-521"])(
    "a key whose scalar is longer than its curve is refused as one that does not parse: %s",
    async (namedCurve) => {
      const { privateKey } = generateKeyPairSync("ec", { namedCurve, ...PEM_ENCODINGS });
      const err = await expectVaultError(
        () => buildCsr({ privateKeyPem: longScalarKey(privateKey), commonName: "x.example.com" }),
        ErrorCode.CERT_CSR_FAILED,
      );
      expect(err.message).toContain("private key PEM is not parseable");
    },
  );

  it("a key that node reads and that cannot sign is refused in a fixed text, node's error dropped", async () => {
    const err = await expectVaultError(
      () => buildCsr({ privateKeyPem: rsaKeyThatCannotSign(), commonName: "x.example.com" }),
      ErrorCode.CERT_CSR_FAILED,
    );
    expect(err.message).toBe("CSR generation failed: the private key cannot sign");
    expect([err.cause, err.details]).toEqual([undefined, undefined]);
  });

  it("keeps an unparseable private key out of the refusal", async () => {
    const marker = "MARKER-9e4b2f7a0c6d1835";
    const privateKeyPem = `-----BEGIN PRIVATE KEY-----\n${marker}\n-----END PRIVATE KEY-----\n`;

    const err = await expectVaultError(
      () => buildCsr({ privateKeyPem, commonName: "x.example.com" }),
      ErrorCode.CERT_CSR_FAILED,
    );
    expectAbsent(err.message, marker, "the message");
    expectAbsent(String(err), marker, "String(err)");
    expectAbsent(JSON.stringify(err.details ?? {}), marker, "the details");
    expect(err.message).toContain("private key PEM is not parseable");
  });
});
