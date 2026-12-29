import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  verify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { generateCertKeyPair } from "../key-pair.js";
import { jwkThumbprint, jwsAlgOf, publicJwk, signJws } from "./jws.js";
import {
  expectAbsent,
  expectVaultError,
  longScalarKey,
  rsaKeyThatCannotSign,
} from "@harpoc/test-utils";

/*
 * RFC 7638 §3.1 verbatim: the example JWK (alg and kid included, both of which
 * the thumbprint must ignore) and the octet-string thumbprint it produces.
 */
const RFC7638_JWK = {
  kty: "RSA",
  n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
  e: "AQAB",
  alg: "RS256",
  kid: "2011-04-29",
};
const RFC7638_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
/** The private part that RFC 7517 Appendix A.2 publishes for that key. */
const RFC7517_PRIVATE_PART = {
  d: "X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q",
  p: "83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPVnwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqVWlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs",
  q: "3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyumqjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgxkIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk",
  dp: "G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oimYwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_NmtuYZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0",
  dq: "s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUUvMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk",
  qi: "GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzgUIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rxyR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU",
};

/*
 * RFC 9964 Appendix A.1: the ML-DSA-44 example's private seed, 32 zero octets,
 * here in the seed form of a PKCS#8 file (RFC 9881 section 6), and its `kid`,
 * which is the key's thumbprint (RFC 9964 section 6).
 */
const RFC9964_SEED_PKCS8 = Buffer.from(
  `3034020100300b060960864801650304031104228020${"00".repeat(32)}`,
  "hex",
);
const RFC9964_THUMBPRINT = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o";

const P256_GENERATOR_X = Buffer.from(
  "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
  "hex",
);

/** An EC key whose explicit parameters are no named curve's: P-256 with another generator. */
function unnamedCurveKey(): string {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
    paramEncoding: "explicit",
  });
  const { x = "", y = "" } = publicKey.export({ format: "jwk" });
  const der = privateKey.export({ type: "pkcs8", format: "der" });
  const point = Buffer.concat([Buffer.from(x, "base64url"), Buffer.from(y, "base64url")]);
  point.copy(der, der.indexOf(P256_GENERATOR_X));
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  return key.export({ type: "pkcs8", format: "pem" }).toString();
}

const acmeFailed = expect.objectContaining({ code: ErrorCode.CERT_ACME_FAILED });

const signingInput = (jws: { protected: string; payload: string }): Buffer =>
  Buffer.from(`${jws.protected}.${jws.payload}`, "ascii");

const sha256url = (text: string): string => createHash("sha256").update(text).digest("base64url");

const decode = (part: string): unknown => JSON.parse(Buffer.from(part, "base64url").toString());

describe("signJws", () => {
  it("signs ES256 as a raw 64-byte r||s pair, not as a DER SEQUENCE", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "ec",
      namedCurve: "P-256",
    });
    const jws = signJws({
      payload: { termsOfServiceAgreed: true },
      protectedHeader: { alg: "ES256", nonce: "n1", url: "https://acme.example.com/new-acct" },
      privateKeyPem,
    });
    const signature = Buffer.from(jws.signature, "base64url");
    expect(signature.length).toBe(64);
    expect(
      verify(
        "sha256",
        signingInput(jws),
        { key: publicKeyPem, dsaEncoding: "ieee-p1363" },
        signature,
      ),
    ).toBe(true);
    expect(verify("sha256", signingInput(jws), publicKeyPem, signature)).toBe(false);
  });

  it("signs RS256 with plain PKCS#1 v1.5 over the same signing input", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "rsa",
      modulusLength: 2048,
    });
    const jws = signJws({
      payload: { contact: ["mailto:ops@example.com"] },
      protectedHeader: { alg: "RS256", nonce: "n2" },
      privateKeyPem,
    });
    const signature = Buffer.from(jws.signature, "base64url");
    expect(signature.length).toBe(256);
    expect(verify("sha256", signingInput(jws), publicKeyPem, signature)).toBe(true);
  });

  it("emits flattened base64url members that decode back to the header and payload", () => {
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" });
    const protectedHeader = { alg: "ES256", jwk: { kty: "EC" }, nonce: "n3" };
    const payload = { identifiers: [{ type: "dns", value: "a.example.com" }] };
    const jws = signJws({ payload, protectedHeader, privateKeyPem });
    expect(Object.keys(jws).sort()).toEqual(["payload", "protected", "signature"]);
    expect(decode(jws.protected)).toEqual(protectedHeader);
    expect(decode(jws.payload)).toEqual(payload);
    for (const part of [jws.protected, jws.payload, jws.signature]) {
      expect(part).toMatch(/^[A-Za-z0-9_-]+$/);
    }
  });

  it("leaves the payload empty for POST-as-GET rather than encoding a JSON string", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "ec",
      namedCurve: "P-256",
    });
    const jws = signJws({ payload: "", protectedHeader: { alg: "ES256" }, privateKeyPem });
    expect(jws.payload).toBe("");
    expect(jws.payload).not.toBe(Buffer.from('""').toString("base64url"));
    expect(signingInput(jws).toString()).toBe(`${jws.protected}.`);
    expect(
      verify(
        "sha256",
        signingInput(jws),
        { key: publicKeyPem, dsaEncoding: "ieee-p1363" },
        Buffer.from(jws.signature, "base64url"),
      ),
    ).toBe(true);
  });

  it("rejects an unparseable key and an unsupported key type", () => {
    expect(() =>
      signJws({ payload: "", protectedHeader: { alg: "ES256" }, privateKeyPem: "not a pem" }),
    ).toThrow(acmeFailed);
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    expect(() =>
      signJws({ payload: "", protectedHeader: { alg: "EdDSA" }, privateKeyPem: privateKey }),
    ).toThrow(acmeFailed);
  });

  it("keeps an unparseable private key out of the refusal", async () => {
    const marker = "MARKER-2d7c4a9e1f0b8635";
    const privateKeyPem = `-----BEGIN PRIVATE KEY-----\n${marker}\n-----END PRIVATE KEY-----\n`;

    const err = await expectVaultError(
      () => signJws({ payload: "", protectedHeader: { alg: "ES256" }, privateKeyPem }),
      ErrorCode.CERT_ACME_FAILED,
    );
    expectAbsent(err.message, marker, "the message");
    expectAbsent(String(err), marker, "String(err)");
    expectAbsent(JSON.stringify(err.details ?? {}), marker, "the details");
    expect(err.message).toContain("private key PEM is not parseable");
  });

  it.each(["P-256", "P-384", "P-521"])(
    "a key whose scalar is longer than its curve is refused as one that does not parse, by signJws and publicJwk: %s",
    async (namedCurve) => {
      const { privateKey } = generateKeyPairSync("ec", {
        namedCurve,
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      const privateKeyPem = longScalarKey(privateKey);
      for (const read of [
        () => signJws({ payload: "", protectedHeader: {}, privateKeyPem }),
        () => publicJwk(privateKeyPem),
      ]) {
        const err = await expectVaultError(read, ErrorCode.CERT_ACME_FAILED);
        expect(err.message).toBe("ACME operation failed: private key PEM is not parseable");
      }
    },
  );

  it("a key that node reads and that cannot sign is refused in a fixed text, node's error dropped", async () => {
    const err = await expectVaultError(
      () =>
        signJws({
          payload: "",
          protectedHeader: { alg: "RS256" },
          privateKeyPem: rsaKeyThatCannotSign(),
        }),
      ErrorCode.CERT_ACME_FAILED,
    );
    expect(err.message).toBe("ACME operation failed: the private key cannot sign");
    expect([err.cause, err.details]).toEqual([undefined, undefined]);
  });

  it("refuses a protected header whose alg disagrees with the signing key", () => {
    const ec = generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" }).privateKeyPem;
    const rsa = generateCertKeyPair({ algorithm: "rsa" }).privateKeyPem;
    const p384 = generateCertKeyPair({ algorithm: "ec", namedCurve: "P-384" }).privateKeyPem;
    const mismatches: [string, string][] = [
      [ec, "RS256"],
      [ec, "ES384"],
      [rsa, "ES256"],
      [p384, "ES256"],
    ];
    for (const [privateKeyPem, alg] of mismatches) {
      expect(() => signJws({ payload: "", protectedHeader: { alg }, privateKeyPem })).toThrow(
        acmeFailed,
      );
    }
  });

  it("signs each supported curve under its own alg and hash", () => {
    const cases = [
      { namedCurve: "P-256", alg: "ES256", hash: "sha256", length: 64 },
      { namedCurve: "P-384", alg: "ES384", hash: "sha384", length: 96 },
      { namedCurve: "P-521", alg: "ES512", hash: "sha512", length: 132 },
    ];
    for (const { namedCurve, alg, hash, length } of cases) {
      const { privateKey, publicKey } = generateKeyPairSync("ec", {
        namedCurve,
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      const jws = signJws({ payload: {}, protectedHeader: { alg }, privateKeyPem: privateKey });
      const signature = Buffer.from(jws.signature, "base64url");
      expect(signature.length).toBe(length);
      expect(
        verify(hash, signingInput(jws), { key: publicKey, dsaEncoding: "ieee-p1363" }, signature),
      ).toBe(true);
    }
  });

  it("signs with the key's own algorithm when the header declares no alg", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "ec",
      namedCurve: "P-256",
    });
    const jws = signJws({ payload: "", protectedHeader: { nonce: "n4" }, privateKeyPem });
    expect(
      verify(
        "sha256",
        signingInput(jws),
        { key: publicKeyPem, dsaEncoding: "ieee-p1363" },
        Buffer.from(jws.signature, "base64url"),
      ),
    ).toBe(true);
  });

  it("refuses an EC curve that has no JOSE algorithm", () => {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "secp256k1",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    expect(() => signJws({ payload: "", protectedHeader: {}, privateKeyPem: privateKey })).toThrow(
      acmeFailed,
    );
  });

  it("refuses an EC key whose curve has no JWK name, in words of its own, as publicJwk does", async () => {
    const { privateKey: brainpool } = generateKeyPairSync("ec", {
      namedCurve: "brainpoolP256r1",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    await expectBothRefuse(brainpool, "unsupported EC curve: it has no JWK name");
  });

  it("refuses an EC key whose curve's parameters stand in full as one that does not parse, a named curve's or none's, as publicJwk does", async () => {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      paramEncoding: "explicit",
    });
    const own = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    for (const privateKeyPem of [own, unnamedCurveKey()]) {
      await expectBothRefuse(privateKeyPem, "private key PEM is not parseable");
    }
  });

  async function expectBothRefuse(privateKeyPem: string, reason: string): Promise<void> {
    const calls = [
      () => publicJwk(privateKeyPem),
      () => signJws({ payload: "", protectedHeader: {}, privateKeyPem }),
    ];
    for (const call of calls) {
      const err = await expectVaultError(call, ErrorCode.CERT_ACME_FAILED);
      expect(err.message).toBe(`ACME operation failed: ${reason}`);
      expect(err.cause).toBeUndefined();
    }
  }

  it("names the JOSE alg of each supported key and none for an unlisted one", () => {
    expect(jwsAlgOf({ kty: "EC", crv: "P-256" })).toBe("ES256");
    expect(jwsAlgOf({ kty: "EC", crv: "P-384" })).toBe("ES384");
    expect(jwsAlgOf({ kty: "EC", crv: "P-521" })).toBe("ES512");
    expect(jwsAlgOf({ kty: "RSA" })).toBe("RS256");
    expect(jwsAlgOf({ kty: "AKP", alg: "ML-DSA-44" })).toBe("ML-DSA-44");
    expect(jwsAlgOf({ kty: "EC", crv: "secp256k1" })).toBeUndefined();
    expect(jwsAlgOf({ kty: "AKP", alg: "ML-DSA-65" })).toBeUndefined();
    expect(jwsAlgOf({ kty: "OKP", crv: "Ed25519" })).toBeUndefined();
    expect(jwsAlgOf({})).toBeUndefined();
  });

  it("refuses a header or payload that will not serialize", () => {
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" });
    const circular: Record<string, unknown> = {};
    circular["self"] = circular;
    expect(() =>
      signJws({ payload: circular, protectedHeader: { alg: "ES256" }, privateKeyPem }),
    ).toThrow(acmeFailed);
    expect(() =>
      signJws({ payload: {}, protectedHeader: { alg: "ES256", bad: 1n }, privateKeyPem }),
    ).toThrow(acmeFailed);
    expect(() =>
      signJws({
        payload: { toJSON: () => undefined },
        protectedHeader: { alg: "ES256" },
        privateKeyPem,
      }),
    ).toThrow(acmeFailed);
  });
});

describe("ML-DSA account keys", () => {
  it("an ML-DSA-44 key's JWK, its thumbprint and its signature", () => {
    const { privateKeyPem, publicKeyPem } = generateCertKeyPair({
      algorithm: "ml-dsa",
      parameterSet: 44,
    });
    const jwk = publicJwk(privateKeyPem);
    expect(jwk).toEqual({
      alg: "ML-DSA-44",
      kty: "AKP",
      pub: expect.stringMatching(/^[A-Za-z0-9_-]{1750}$/),
    });
    expect(jwkThumbprint(jwk)).toBe(
      sha256url(`{"alg":"ML-DSA-44","kty":"AKP","pub":"${jwk["pub"] ?? ""}"}`),
    );
    const jws = signJws({
      payload: { termsOfServiceAgreed: true },
      protectedHeader: { alg: "ML-DSA-44", jwk, nonce: "n5" },
      privateKeyPem,
    });
    const signature = Buffer.from(jws.signature, "base64url");
    expect(signature.length).toBe(2420);
    expect(verify(null, signingInput(jws), publicKeyPem, signature)).toBe(true);
  });

  it("ML-DSA-65 and -87 are refused CERT_ACME_FAILED", async () => {
    for (const parameterSet of [65, 87] as const) {
      const { privateKeyPem } = generateCertKeyPair({ algorithm: "ml-dsa", parameterSet });
      const calls = [
        () => publicJwk(privateKeyPem),
        () => signJws({ payload: "", protectedHeader: {}, privateKeyPem }),
      ];
      for (const call of calls) {
        const err = await expectVaultError(call, ErrorCode.CERT_ACME_FAILED);
        expect(err.message).toBe(
          `ACME operation failed: unsupported key type: ml-dsa-${parameterSet}`,
        );
      }
    }
  });
});

describe("publicJwk", () => {
  it("orders EC members crv,kty,x,y and RSA members e,kty,n", () => {
    const ec = publicJwk(
      generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" }).privateKeyPem,
    );
    const rsa = publicJwk(generateCertKeyPair({ algorithm: "rsa" }).privateKeyPem);
    expect(Object.keys(ec)).toEqual(["crv", "kty", "x", "y"]);
    expect(Object.keys(rsa)).toEqual(["e", "kty", "n"]);
    expect(JSON.stringify(ec)).toBe(
      `{"crv":"P-256","kty":"EC","x":"${ec["x"] ?? ""}","y":"${ec["y"] ?? ""}"}`,
    );
    expect(JSON.stringify(rsa)).toBe(`{"e":"AQAB","kty":"RSA","n":"${rsa["n"] ?? ""}"}`);
  });

  it("carries the curve of a P-384 key", () => {
    const jwk = publicJwk(
      generateCertKeyPair({ algorithm: "ec", namedCurve: "P-384" }).privateKeyPem,
    );
    expect(jwk["crv"]).toBe("P-384");
  });

  it("rejects an unparseable key and an unsupported key type", () => {
    expect(() => publicJwk("not a pem")).toThrow(acmeFailed);
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    expect(() => publicJwk(privateKey)).toThrow(acmeFailed);
  });

  it("an SM2 key, which node gives no type name, is refused as another type", async () => {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "SM2",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });

    const err = await expectVaultError(() => publicJwk(privateKey), ErrorCode.CERT_ACME_FAILED);

    expect(err.message).toBe("ACME operation failed: unsupported key type: other");
  });
});

describe("an RSA key's public members", () => {
  const pemOf = (key: KeyObject): string => key.export({ type: "pkcs8", format: "pem" }) as string;

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each(
    [1024, 2048, 3072, 4096].flatMap((modulusLength) =>
      [3, 65537].map((publicExponent) => ({ modulusLength, publicExponent })),
    ),
  )(
    "are those of node's own JWK: $modulusLength bits, exponent $publicExponent",
    ({ modulusLength, publicExponent }) => {
      const { privateKey } = generateKeyPairSync("rsa", { modulusLength, publicExponent });
      const { e, kty, n } = createPublicKey(privateKey).export({ format: "jwk" });

      expect(publicJwk(pemOf(privateKey))).toEqual({ e, kty, n });
    },
  );

  it("are read with no JWK asked of node, by publicJwk and signJws", () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const privateKeyPem = pemOf(privateKey);
    const exports = [privateKey, publicKey].map((key) =>
      vi.spyOn(Object.getPrototypeOf(key) as KeyObject, "export"),
    );

    publicJwk(privateKeyPem);
    signJws({ payload: "", protectedHeader: { alg: "RS256" }, privateKeyPem });

    const formats = exports.flatMap((spy) => spy.mock.calls.map(([options]) => options?.format));
    expect(formats.length).toBeGreaterThan(0);
    expect(formats.filter((format) => format === "jwk")).toEqual([]);
  });

  it("give the thumbprint of RFC 7638 §3.1 from the private key RFC 7517 publishes for it", () => {
    const key = createPrivateKey({
      key: { ...RFC7638_JWK, ...RFC7517_PRIVATE_PART },
      format: "jwk",
    });

    expect(jwkThumbprint(publicJwk(pemOf(key)))).toBe(RFC7638_THUMBPRINT);
  });
});

describe("jwkThumbprint", () => {
  it("matches the RFC 7638 §3.1 RSA vector", () => {
    expect(jwkThumbprint(RFC7638_JWK)).toBe(RFC7638_THUMBPRINT);
  });

  it("matches the RFC 9964 Appendix A.1 ML-DSA-44 vector, from the private seed", () => {
    const key = createPrivateKey({ key: RFC9964_SEED_PKCS8, format: "der", type: "pkcs8" });
    const jwk = publicJwk(key.export({ type: "pkcs8", format: "pem" }).toString());
    expect(jwkThumbprint(jwk)).toBe(RFC9964_THUMBPRINT);
    expect(jwkThumbprint({ ...jwk, kid: "k1", use: "sig" })).toBe(RFC9964_THUMBPRINT);
  });

  it("hashes the required members only, whatever else the JWK carries", () => {
    const ec = publicJwk(generateCertKeyPair({ algorithm: "ec" }).privateKeyPem);
    const canonical = JSON.stringify({
      crv: ec["crv"],
      kty: ec["kty"],
      x: ec["x"],
      y: ec["y"],
    });
    expect(jwkThumbprint(ec)).toBe(createHash("sha256").update(canonical).digest("base64url"));
    expect(jwkThumbprint({ ...ec, alg: "ES256", kid: "k1", use: "sig" })).toBe(jwkThumbprint(ec));
  });

  it("is insensitive to the member order of the input JWK", () => {
    const { n, kty, e } = RFC7638_JWK;
    expect(jwkThumbprint({ n, e, kty })).toBe(RFC7638_THUMBPRINT);
  });

  it("rejects an unsupported kty and a JWK missing a required member", () => {
    expect(() => jwkThumbprint({ kty: "OKP", crv: "Ed25519", x: "abc" })).toThrow(acmeFailed);
    expect(() => jwkThumbprint({ x: "abc" })).toThrow(acmeFailed);
    expect(() => jwkThumbprint({ kty: "RSA", e: "AQAB" })).toThrow(acmeFailed);
    expect(() => jwkThumbprint({ kty: "constructor" })).toThrow(acmeFailed);
  });

  it("reads own members only, never through the prototype chain", () => {
    const inherited = Object.create({
      kty: "RSA",
      e: "AQAB",
      n: RFC7638_JWK.n,
    }) as Record<string, string>;
    expect(() => jwkThumbprint(inherited)).toThrow(acmeFailed);
    const partial = Object.create({ n: RFC7638_JWK.n }) as Record<string, string>;
    partial["kty"] = "RSA";
    partial["e"] = "AQAB";
    expect(() => jwkThumbprint(partial)).toThrow(acmeFailed);
  });
});
