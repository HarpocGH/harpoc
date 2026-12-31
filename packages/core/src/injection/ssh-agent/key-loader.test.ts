import {
  createECDH,
  createPrivateKey,
  ECDH,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ErrorCode, MAX_PEM_TEXT_BYTES, recordOf } from "@harpoc/shared";
import type { VaultError } from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { handedOut, resetHandedOut } from "../../__fixtures__/plaintext-recorder.js";
import {
  armor,
  compositeContainer,
  compositeParts,
  container,
  containerFramed,
  containerWithPublic,
  countedPadding,
  CURVES,
  ecdsaContainer,
  ecdsaParts,
  longerThan,
  NISTP256_POINT,
  numberOf,
  rsaContainer,
  rsaExponentsModulus,
  rsaParts,
  rsaPartsOfExponent,
  rsaPartsOfOnePrimeTwice,
} from "../__fixtures__/openssh-containers.js";
import type {
  CompositeSwap,
  EcdsaParts,
  EcdsaSwap,
  Framing,
  RsaParts,
  RsaSwap,
} from "../__fixtures__/openssh-containers.js";
import {
  blocksOfManyPieces,
  ECDSA_PEM_FORMS,
  ECDSA_PKCS8_LABELS,
  ecdsaPemWithOuterPart,
  ED25519_FORMS_WITH_PART,
  ED25519_FORMS_WITHOUT_PART,
  EC_PARAMETERS_PEM,
  ecKeyDer,
  ecParametersOf,
  ed25519Parts,
  ED25519_LONG_FORMS,
  ed25519PemOfEmptyAttributes,
  ed25519PemOfLength,
  ed25519PemOfLongVersionTag,
  ed25519PemOfPartInPieces,
  EXPLICIT_EC_FORMS,
  EXPLICIT_PARAMETERS_PEM,
  pem as pemOfBytes,
  pkcs1Pem,
  pkcs8OfLength,
  LEVELS_AROUND_THE_VALUE,
  mlDsaPemOfNoKey,
  olderDsaKey,
  openAlgorithmWithoutKey,
  openEcPkcs8,
  RSA_FORMS_AT_THE_READERS_LIMIT,
  RSA_PEM_FORMS,
  RSA_PKCS8_LABELS,
  rsa16384Parts,
  rsaKeysOverTheirModulus,
  rsaKeysWithinTheirModulus,
  rsaNumbersAsLongAsTheirModulus,
  rsaPartsOfTopBit,
  rsaPemWithOuterPart,
  shortOrderParameters,
  unlistedPkcs8Keys,
  UNREAD_KEY_PEM,
  withIdentifier,
  withOpenOuterLength,
  x942DhPkcs8,
} from "../__fixtures__/pem-keys.js";
import type { Ed25519Parts, RsaNumbers } from "../__fixtures__/pem-keys.js";
import { compositePublicKeyBlob, verifyComposite } from "./composite-key.js";
import { loadPrivateKey, opensshKeyCipher } from "./key-loader.js";
import type { LoadedKey } from "./key-loader.js";
import { KEY_LABELS } from "../../crypto/pem-blocks.js";
import {
  SshReader,
  ecdsaPublicKeyBlob,
  ed25519PublicKeyBlob,
  rsaPublicKeyBlob,
  writeMpint,
  writeString,
} from "./ssh-wire.js";

vi.mock("../../crypto/plaintext.js", async (importOriginal) =>
  (await import("../../__fixtures__/plaintext-recorder.js")).plaintextRecorder(importOriginal),
);

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return {
    ...actual,
    createPrivateKey: vi.fn(actual.createPrivateKey),
    sign: vi.fn(actual.sign),
  };
});

afterEach(() => {
  resetHandedOut();
});

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "ssh");
const readFixture = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");
const pubBlob = (name: string): Buffer =>
  Buffer.from(readFixture(`${name}.pub`).trim().split(/\s+/)[1] as string, "base64");

/** Decode an SSH signature blob into its format id and inner bytes. */
function splitSig(sig: Buffer): { format: string; inner: Buffer } {
  const r = new SshReader(sig);
  return { format: r.readCString(), inner: r.readString() };
}

/** Rebuild a fixed-width ieee-p1363 r‖s buffer from the SSH ecdsa inner blob. */
function ecInnerToP1363(inner: Buffer, size: number): Buffer {
  const reader = new SshReader(inner);
  const pad = (b: Buffer): Buffer => Buffer.concat([Buffer.alloc(size - b.length), b]);
  return Buffer.concat([pad(reader.readMpint()), pad(reader.readMpint())]);
}

const CHALLENGE = Buffer.from("harpoc agent challenge bytes");
/** What the reader puts in front of the text it hands node; a literal of this file's own. */
const NO_KEY_BLOCK = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
const STORED_PASSPHRASE = "some-passphrase";

describe("loadPrivateKey — OpenSSH container format", () => {
  it("loads ed25519, derives the public blob, and signs verifiably", () => {
    const key = loadPrivateKey(readFixture("ed25519_openssh"));
    expect(key.publicKeyBlob).toEqual(pubBlob("ed25519_openssh"));

    const sig = key.sign(CHALLENGE, 0);
    const { format, inner } = splitSig(sig);
    expect(format).toBe("ssh-ed25519");
    const pubPem = pubKeyObjectFromBlob(pubBlob("ed25519_openssh"));
    expect(cryptoVerify(null, CHALLENGE, pubPem, inner)).toBe(true);
  });

  it("loads rsa, honors the SHA-2 sign flags, and signs verifiably", () => {
    const key = loadPrivateKey(readFixture("rsa_openssh"));
    expect(key.publicKeyBlob).toEqual(pubBlob("rsa_openssh"));
    const pub = pubKeyObjectFromBlob(pubBlob("rsa_openssh"));

    const sig256 = splitSig(key.sign(CHALLENGE, 2));
    expect(sig256.format).toBe("rsa-sha2-256");
    expect(cryptoVerify("sha256", CHALLENGE, pub, sig256.inner)).toBe(true);

    const sig512 = splitSig(key.sign(CHALLENGE, 4));
    expect(sig512.format).toBe("rsa-sha2-512");
    expect(cryptoVerify("sha512", CHALLENGE, pub, sig512.inner)).toBe(true);

    // No flag → defaults to sha256, never legacy SHA-1.
    expect(splitSig(key.sign(CHALLENGE, 0)).format).toBe("rsa-sha2-256");
  });

  it.each([
    ["ecdsa256_openssh", "ecdsa-sha2-nistp256", "sha256", 32],
    ["ecdsa384_openssh", "ecdsa-sha2-nistp384", "sha384", 48],
    ["ecdsa521_openssh", "ecdsa-sha2-nistp521", "sha512", 66],
  ])("loads %s, derives the blob, and signs verifiably", (name, format, hash, size) => {
    const key = loadPrivateKey(readFixture(name));
    expect(key.publicKeyBlob).toEqual(pubBlob(name));

    const sig = splitSig(key.sign(CHALLENGE, 0));
    expect(sig.format).toBe(format);
    const p1363 = ecInnerToP1363(sig.inner, size as number);
    const pub = { key: pubKeyObjectFromBlob(pubBlob(name)), dsaEncoding: "ieee-p1363" as const };
    expect(cryptoVerify(hash, CHALLENGE, pub, p1363)).toBe(true);
  });

  it("loads the hybrid ssh-mldsa44-ed25519 key of OpenSSH 10.6p2, serves its .pub's blob, and signs verifiably", () => {
    const key = loadPrivateKey(readFixture("mldsa44_ed25519_openssh"));
    expect(key.publicKeyBlob).toEqual(pubBlob("mldsa44_ed25519_openssh"));

    const { format, inner } = splitSig(key.sign(CHALLENGE, 0));
    expect(format).toBe("ssh-mldsa44-ed25519");
    expect(inner).toHaveLength(2484);
    const { format: type, inner: publicPart } = splitSig(pubBlob("mldsa44_ed25519_openssh"));
    expect(type).toBe("ssh-mldsa44-ed25519");
    expect(verifyComposite(publicPart, inner, CHALLENGE)).toBe(true);
  });
});

describe("loadPrivateKey — traditional PEM format", () => {
  it("loads a PKCS#1 RSA PEM and matches its .pub blob", () => {
    const key = loadPrivateKey(readFixture("rsa_pem"));
    expect(key.publicKeyBlob).toEqual(pubBlob("rsa_pem"));
    const sig = splitSig(key.sign(CHALLENGE, 2));
    expect(
      cryptoVerify("sha256", CHALLENGE, pubKeyObjectFromBlob(pubBlob("rsa_pem")), sig.inner),
    ).toBe(true);
  });

  it("loads a SEC1 EC PEM and matches its .pub blob", () => {
    const key = loadPrivateKey(readFixture("ecdsa256_pem"));
    expect(key.publicKeyBlob).toEqual(pubBlob("ecdsa256_pem"));
  });

  it("loads a PKCS#8 ed25519 PEM generated at runtime", () => {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const key = loadPrivateKey(privateKey as string);
    const sig = splitSig(key.sign(CHALLENGE, 0));
    expect(sig.format).toBe("ssh-ed25519");
  });
});

describe("loadPrivateKey — rejections (no secret material in messages)", () => {
  it("rejects an encrypted OpenSSH key pointing at the PKCS#8 conversion", async () => {
    const err = await expectVaultError(
      () => loadPrivateKey(readFixture("ed25519_enc")),
      ErrorCode.SSH_AGENT_FAILED,
    );
    expect(err.message).toBe(
      "Ephemeral ssh-agent failed: encrypted private keys are not supported; on a copy of the key file, " +
        "convert with `ssh-keygen -p -m PKCS8 -f <copy>` (RSA, ECDSA, and Ed25519 with OpenSSH 10.3 or later; " +
        "give the passphrase again as the new one) or, where an Ed25519 key stays in OpenSSH's format and for ssh-mldsa44-ed25519, " +
        "strip the passphrase with `ssh-keygen -p -f <copy>` and an empty new one at its prompt, which leaves the key in clear in the copy, " +
        "then re-import the copy via `harpoc secret set --from-file` and delete it — the vault stores the key under its own encryption",
    );
  });

  it("rejects a stored encrypted PKCS#8 key pointing at re-import", async () => {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: {
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: "some-passphrase",
      },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const err = await expectVaultError(
      () => loadPrivateKey(privateKey as string),
      ErrorCode.SSH_AGENT_FAILED,
    );
    expectAbsent(err.message, STORED_PASSPHRASE);
    expect(err.message).toContain("stored key is encrypted");
    expect(err.message).toContain("secret set --from-file");
  });

  it("rejects garbage input", async () => {
    await expectVaultError(() => loadPrivateKey("not a key"), ErrorCode.SSH_AGENT_FAILED);
  });

  it("a key node cannot read names no reader's error", async () => {
    const err = await expectVaultError(
      () => loadPrivateKey("not a key"),
      ErrorCode.SSH_AGENT_FAILED,
    );

    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported or malformed private key");
    expect(recordOf(err)).toBeDefined();
  });

  it("a truncated container is a malformed key", async () => {
    const truncated = armor(Buffer.from("openssh-key-v1\0", "binary"));

    const err = await expectVaultError(() => loadPrivateKey(truncated), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
    expect(recordOf(err)).toBeDefined();
  });

  it("the reader's message is not passed through", async () => {
    const one = Buffer.from([1]);
    const pem = container(
      writeString("ssh-rsa"),
      writeMpint(Buffer.from("c3a1", "hex")),
      writeMpint(Buffer.from("010001", "hex")),
      writeMpint(Buffer.from("5b", "hex")),
      writeMpint(one),
      writeMpint(one),
      writeMpint(Buffer.from("0b", "hex")),
    );

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).not.toContain("Division");
    expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
    expect(recordOf(err)).toBeDefined();
  });
});

describe("loadPrivateKey — the cap of a key's text", () => {
  const OVER_THE_CAP = "Ephemeral ssh-agent failed: private key text is over 262144 bytes";

  it.each(["ecdsa256_pem", "ed25519_openssh"])(
    "a text of 262144 bytes, white space behind a sound key or in front of it, loads, and one of a byte more is refused in words that name the limit alone, the text not read: %s",
    async (name) => {
      const own = readFixture(name);
      const pads = [
        (bytes: number): string => own.padEnd(bytes),
        (bytes: number): string => own.padStart(bytes),
      ];
      for (const pad of pads) {
        expect(loadPrivateKey(pad(MAX_PEM_TEXT_BYTES)).publicKeyBlob).toEqual(pubBlob(name));
        vi.mocked(createPrivateKey).mockClear();
        resetHandedOut();

        const err = await expectVaultError(
          () => loadPrivateKey(pad(MAX_PEM_TEXT_BYTES + 1)),
          ErrorCode.SSH_AGENT_FAILED,
        );

        expect(err.message).toBe(OVER_THE_CAP);
        expect(recordOf(err)).toBeDefined();
        expect(handedOut()).toHaveLength(0);
        expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
      }
    },
  );

  it("counts the bytes of the text in UTF-8, not its characters", async () => {
    const own = readFixture("ed25519_openssh");
    const even = own.padEnd(own.length + (own.length % 2));
    const atCap = even + "é".repeat((MAX_PEM_TEXT_BYTES - even.length) / 2);
    expect(atCap.length).toBeLessThan(MAX_PEM_TEXT_BYTES);

    expect(loadPrivateKey(atCap).publicKeyBlob).toEqual(pubBlob("ed25519_openssh"));
    const err = await expectVaultError(
      () => loadPrivateKey(`${atCap} `),
      ErrorCode.SSH_AGENT_FAILED,
    );

    expect(err.message).toBe(OVER_THE_CAP);
  });
});

const KEY_FIELD_FIXTURE = "harpoc-key-field-c41d";
const CERT_BLOB_FIXTURE = "harpoc-cert-blob-9e27";

const PEM_ENCODING = {
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
} as const;

describe("loadPrivateKey — a type or a curve it does not take is named only from its lists", () => {
  it("a known type the loader does not take is named", async () => {
    const pem = container(
      writeString("ssh-dss"),
      writeMpint(Buffer.from("d1", "hex")),
      writeMpint(Buffer.from("b3", "hex")),
    );

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported key type: ssh-dss");
    expect(recordOf(err)).toBeDefined();
  });

  it.each(["ssh-mldsa87-p384", "ssh-mldsa44-ed25519-cert"])(
    "the other hybrid type and the hybrid key's certificate, which the loader does not take, are named: %s",
    async (type) => {
      const pem = container(writeString(type), writeString(Buffer.alloc(8, 7)));

      const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

      expect(err.message).toBe(`Ephemeral ssh-agent failed: unsupported key type: ${type}`);
      expect(recordOf(err)).toBeDefined();
    },
  );

  it("an unknown type is not named", async () => {
    const pem = container(writeString(KEY_FIELD_FIXTURE));

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expectAbsent(err.message, KEY_FIELD_FIXTURE);
    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported key type");
    expect(recordOf(err)).toBeDefined();
  });

  it("a known curve the loader does not take is named (secp256k1, through node)", async () => {
    const pem = generateKeyPairSync("ec", { namedCurve: "secp256k1", ...PEM_ENCODING }).privateKey;

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported ECDSA curve: secp256k1");
    expect(recordOf(err)).toBeDefined();
  });

  it("an unknown curve is not named", async () => {
    const pem = container(
      writeString("ecdsa-sha2-nistp256"),
      writeString(KEY_FIELD_FIXTURE),
      writeString(NISTP256_POINT),
      writeMpint(Buffer.from("2a", "hex")),
    );

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expectAbsent(err.message, KEY_FIELD_FIXTURE);
    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported ECDSA curve");
    expect(recordOf(err)).toBeDefined();
  });

  it("a certificate's ECDSA key ends without its blob", async () => {
    const certificate = Buffer.concat([
      writeString("ecdsa-sha2-nistp256-cert-v01@openssh.com"),
      writeString(CERT_BLOB_FIXTURE),
      writeString(NISTP256_POINT),
    ]);
    const pem = container(
      writeString("ecdsa-sha2-nistp256-cert-v01@openssh.com"),
      writeString(certificate),
      writeMpint(Buffer.from("2a", "hex")),
    );

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expectAbsent(err.message, CERT_BLOB_FIXTURE);
    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported ECDSA curve");
    expect(recordOf(err)).toBeDefined();
  });

  it.each([
    {
      what: "a type node names that is on the list (ed448)",
      pem: () => generateKeyPairSync("ed448", PEM_ENCODING).privateKey,
      text: "Ephemeral ssh-agent failed: unsupported key type: ed448",
    },
    {
      what: "a listed type that cannot sign (x25519)",
      pem: () => generateKeyPairSync("x25519", PEM_ENCODING).privateKey,
      text: "Ephemeral ssh-agent failed: unsupported key type: x25519",
    },
    {
      what: "a type node reads and cannot export, off the list (dsa)",
      pem: () =>
        generateKeyPairSync("dsa", { modulusLength: 1024, divisorLength: 160, ...PEM_ENCODING })
          .privateKey,
      text: "Ephemeral ssh-agent failed: unsupported key type",
    },
    {
      what: "a curve node reads and cannot export, off the list (brainpoolP256r1)",
      pem: () =>
        generateKeyPairSync("ec", { namedCurve: "brainpoolP256r1", ...PEM_ENCODING }).privateKey,
      text: "Ephemeral ssh-agent failed: unsupported ECDSA curve",
    },
  ])("$what: a fixed text, no raw error", async ({ pem, text }) => {
    const key = pem();

    const err = await expectVaultError(() => loadPrivateKey(key), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe(text);
    expect(recordOf(err)).toBeDefined();
  });
});

// --- test-only helpers: build a node public KeyObject from an SSH blob -------

import { createPublicKey } from "node:crypto";

function pubKeyObjectFromBlob(blob: Buffer) {
  const r = new SshReader(blob);
  const type = r.readCString();
  if (type === "ssh-ed25519") {
    const a = r.readString();
    return createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: a.toString("base64url") },
      format: "jwk",
    });
  }
  if (type === "ssh-rsa") {
    const e = r.readMpint();
    const n = r.readMpint();
    return createPublicKey({
      key: { kty: "RSA", e: e.toString("base64url"), n: n.toString("base64url") },
      format: "jwk",
    });
  }
  // ecdsa: type already read; blob is <type> <curveId> <point>
  const curveId = r.readCString();
  const point = r.readString();
  const sizes: Record<string, [string, number]> = {
    nistp256: ["P-256", 32],
    nistp384: ["P-384", 48],
    nistp521: ["P-521", 66],
  };
  const [crv, size] = sizes[curveId] as [string, number];
  const x = point.subarray(1, 1 + size).toString("base64url");
  const y = point.subarray(1 + size, 1 + 2 * size).toString("base64url");
  return createPublicKey({ key: { kty: "EC", crv, x, y }, format: "jwk" });
}

/** Whether an RSA key's signature holds under the public key it offers. */
function signsVerifiably(key: LoadedKey): boolean {
  const { inner } = splitSig(key.sign(CHALLENGE, 4));
  return cryptoVerify("sha512", CHALLENGE, pubKeyObjectFromBlob(key.publicKeyBlob), inner);
}

/** The bytes of an `openssh-key-v1` container's armored body. */
function containerBytes(pem: string): number {
  const body = pem
    .replace("-----BEGIN OPENSSH PRIVATE KEY-----", "")
    .replace("-----END OPENSSH PRIVATE KEY-----", "")
    .replace(/\s+/g, "");
  return Buffer.byteLength(body, "base64");
}

/** A P-256 key whose private scalar begins with a zero byte, so its mpint is shorter than the curve. */
function shortScalarEcKey(): { pem: string; publicKey: KeyObject } {
  for (;;) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = privateKey.export({ format: "jwk" });
    const d = Buffer.from(jwk.d as string, "base64url");
    if (d[0] !== 0) continue;
    const point = Buffer.concat([
      Buffer.from([0x04]),
      Buffer.from(jwk.x as string, "base64url"),
      Buffer.from(jwk.y as string, "base64url"),
    ]);
    const pem = containerWithPublic(
      ecdsaPublicKeyBlob("nistp256", point),
      writeString("ecdsa-sha2-nistp256"),
      writeString("nistp256"),
      writeString(point),
      writeMpint(d),
    );
    return { pem, publicKey };
  }
}

describe("the key loader zeroes the container it decodes and each private part it copies out", () => {
  beforeEach(() => {
    resetHandedOut();
  });

  it.each([
    { name: "ed25519_openssh", copies: 0 },
    { name: "ecdsa256_openssh", copies: 0 },
    { name: "mldsa44_ed25519_openssh", copies: 0 },
    { name: "rsa_openssh", copies: 3 },
  ])(
    "$name: the container and $copies private copies through `ownBytes`, each zero once the key is loaded",
    ({ name, copies }) => {
      const pem = readFixture(name);

      const key = loadPrivateKey(pem);

      expect(key.publicKeyBlob).toEqual(pubBlob(name));
      const handed = handedOut();
      expect(handed.map((bytes) => bytes.length)[0]).toBe(containerBytes(pem));
      expect(handed).toHaveLength(1 + copies);
      expect(handed.map(allZero)).toEqual(handed.map(() => true));
    },
  );

  it("an ECDSA key whose scalar is shorter than its curve: the padded copy is a buffer of its own, zero once the key is loaded, and the key signs verifiably", () => {
    const { pem, publicKey } = shortScalarEcKey();
    const alloc = vi.spyOn(Buffer, "alloc");
    let key: ReturnType<typeof loadPrivateKey>;
    let padded: Buffer[];
    try {
      key = loadPrivateKey(pem);
      padded = alloc.mock.results
        .map((result) => result.value as Buffer)
        .filter((bytes) => bytes.length === 32);
    } finally {
      alloc.mockRestore();
    }

    expect(padded).toHaveLength(1);
    expect(allZero(padded[0] as Buffer)).toBe(true);
    const sig = splitSig(key.sign(CHALLENGE, 0));
    const p1363 = ecInnerToP1363(sig.inner, 32);
    expect(
      cryptoVerify("sha256", CHALLENGE, { key: publicKey, dsaEncoding: "ieee-p1363" }, p1363),
    ).toBe(true);
    const handed = handedOut();
    expect(handed.map((bytes) => bytes.length)).toEqual([containerBytes(pem)]);
    expect(handed.map(allZero)).toEqual([true]);
  });

  it("a malformed container: zero once the load has thrown", async () => {
    const truncated = armor(Buffer.from("openssh-key-v1\0", "binary"));

    await expectVaultError(() => loadPrivateKey(truncated), ErrorCode.SSH_AGENT_FAILED);

    const handed = handedOut();
    expect(handed.map((bytes) => bytes.length)).toEqual([containerBytes(truncated)]);
    expect(handed.map(allZero)).toEqual([true]);
  });

  it("opensshKeyCipher: the container zero once its cipher name is read", () => {
    const pem = readFixture("ed25519_enc");

    expect(opensshKeyCipher(pem)).toBe("aes256-ctr");

    const handed = handedOut();
    expect(handed.map((bytes) => bytes.length)).toEqual([containerBytes(pem)]);
    expect(handed.map(allZero)).toEqual([true]);
  });
});

const IMPORT_FAILURE = "harpoc-import-failure-5b0e";

/**
 * An ed25519 key made at run time, in an OpenSSH container whose public section and private
 * section's two copies name its public key, `publicSection`, `publicField` (both copies) or
 * `privateHalf` (the private field's alone) in their place where given; the private field is cut
 * to `privateBytes`, or a byte longer at 65.
 */
function ed25519Container(
  options: {
    privateBytes?: number;
    publicSection?: Buffer;
    publicField?: Buffer;
    privateHalf?: Buffer;
    framing?: Framing;
  } = {},
): {
  pem: string;
  seed: Buffer;
  publicKey: Buffer;
} {
  const jwk = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
  const seed = Buffer.from(jwk.d as string, "base64url");
  const publicKey = Buffer.from(jwk.x as string, "base64url");
  const half = options.privateHalf ?? options.publicField ?? publicKey;
  const field = Buffer.concat([seed, half, Buffer.alloc(1)]);
  const pem = containerFramed(
    options.framing ?? {},
    ed25519PublicKeyBlob(options.publicSection ?? publicKey),
    writeString("ssh-ed25519"),
    writeString(options.publicField ?? publicKey),
    writeString(field.subarray(0, options.privateBytes ?? 64)),
  );
  return { pem, seed, publicKey };
}

/** The public key of an ed25519 key pair made at run time: another key's, for a container's public fields. */
function anotherPublicKey(): Buffer {
  const jwk = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  return Buffer.from(jwk.x as string, "base64url");
}

/** Each call of `Buffer.from` during `run`, its arguments and its answer, read before the spy goes. */
function bufferFromCalls(run: () => void): { args: unknown[]; value: unknown }[] {
  const from = vi.spyOn(Buffer, "from");
  try {
    run();
    return from.mock.calls.map((args, at) => ({ args, value: from.mock.results[at]?.value }));
  } finally {
    from.mockRestore();
  }
}

/** Each buffer `Buffer.alloc` answers during `run`, in order: the loader takes its own from nowhere else. */
function allocatedDuring(run: () => void): Buffer[] {
  const alloc = vi.spyOn(Buffer, "alloc");
  try {
    run();
    return alloc.mock.results.map(({ value }) => value as Buffer);
  } finally {
    alloc.mockRestore();
  }
}

/** What the key loader handed `createPrivateKey` since the last clear, each call's input. */
function imports(): { key?: unknown; format?: unknown; type?: unknown }[] {
  return vi.mocked(createPrivateKey).mock.calls.map(([input]) => input as { key?: unknown });
}

describe("the key loader hands node no private key as a string node copies into its shared pool", () => {
  beforeEach(() => {
    vi.mocked(createPrivateKey).mockClear();
    resetHandedOut();
  });

  it("an ed25519 key: no Buffer.from during its load is handed a string that answers its seed", () => {
    const { pem, seed } = ed25519Container();

    const calls = bufferFromCalls(() => loadPrivateKey(pem));

    const seedFromText = calls.filter(
      ({ args, value }) =>
        typeof args[0] === "string" && Buffer.isBuffer(value) && value.includes(seed),
    );
    expect(seedFromText.map(({ args }) => (args[0] as string).length)).toEqual([]);
  });

  it.each([
    { what: "a PKCS#1 RSA PEM", pem: () => readFixture("rsa_pem"), decoded: 1192 },
    { what: "a SEC1 EC PEM", pem: () => readFixture("ecdsa256_pem"), decoded: 121 },
    {
      what: "a PKCS#8 ed25519 PEM",
      pem: () => generateKeyPairSync("ed25519", PEM_ENCODING).privateKey,
      decoded: 48,
    },
  ])(
    "$what: no Buffer.from during its load takes the PEM's text, and node is handed the DER of its block, then once a block of no key with the text behind it, each in a buffer of the loader's own, zero once the key is loaded",
    ({ pem: make, decoded }) => {
      const pem = make();

      let calls: ReturnType<typeof bufferFromCalls> = [];
      const allocated = allocatedDuring(() => {
        calls = bufferFromCalls(() => loadPrivateKey(pem));
      });

      const pemText = calls.filter(
        ({ args }) => typeof args[0] === "string" && args[0].includes("PRIVATE KEY"),
      );
      expect(pemText.map(({ args }) => (args[0] as string).length)).toEqual([]);
      expect(handedOut().map((bytes) => bytes.length)).toEqual([Buffer.byteLength(pem.trim())]);
      expect(allocated.map((bytes) => bytes.length)).toEqual([
        Buffer.byteLength(pem.trim()),
        decoded,
        NO_KEY_BLOCK.length + Buffer.byteLength(pem.trim()),
      ]);
      const backing = allocated.map((bytes) => bytes.buffer);
      expect(
        imports().map((input) => [input.format, backing.indexOf((input.key as Buffer).buffer)]),
      ).toEqual([
        ["der", 1],
        ["pem", 2],
      ]);
      expect(allocated.map(allZero)).toEqual(allocated.map(() => true));
    },
  );

  it.each([
    { outcome: "once the key is loaded", fails: false },
    { outcome: "where the import throws", fails: true },
  ])(
    "an ed25519 key is imported from a PKCS#8 DER buffer of the loader's own, zero $outcome",
    async ({ fails }) => {
      const { pem } = ed25519Container();
      if (fails) {
        vi.mocked(createPrivateKey).mockImplementationOnce(() => {
          throw new Error(IMPORT_FAILURE);
        });
        const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);
        expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
      } else {
        loadPrivateKey(pem);
      }

      const ders = imports()
        .filter((input) => input.format === "der")
        .map((input) => ({ type: input.type, key: input.key as Buffer }));
      expect(
        ders.map(({ type, key }) => [type, key.length, key.byteOffset, key.buffer.byteLength]),
      ).toEqual([["pkcs8", 48, 0, 48]]);
      expect(ders.map(({ key }) => allZero(key))).toEqual([true]);
    },
  );

  it.each([
    { outcome: "once the key is loaded", bytes: [54, 48] },
    {
      outcome: "where node refuses the ML-DSA-44 one, told as a Node.js without ML-DSA-44",
      bytes: [54],
      text: "this Node.js offers no ML-DSA-44",
    },
    {
      outcome: "where node refuses the Ed25519 one",
      bytes: [54, 48],
      text: "malformed OpenSSH private key",
    },
  ])(
    "a hybrid key's two seeds are imported each from a PKCS#8 DER buffer of the loader's own, zero $outcome",
    async ({ bytes, text }) => {
      const pem = compositeContainer(compositeParts());
      const actual = await vi.importActual<typeof import("node:crypto")>("node:crypto");
      if (text === undefined) {
        loadPrivateKey(pem);
      } else {
        for (const call of bytes.keys()) {
          vi.mocked(createPrivateKey).mockImplementationOnce((input) => {
            if (call === bytes.length - 1) throw new Error(IMPORT_FAILURE);
            return actual.createPrivateKey(input);
          });
        }
        const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);
        expect(err.message).toBe(`Ephemeral ssh-agent failed: ${text}`);
        expect(recordOf(err)).toBeDefined();
      }

      const ders = imports().map((input) => ({ ...input, key: input.key as Buffer }));
      expect(
        ders.map(({ format, type, key }) => [format, type, key.byteOffset, key.buffer.byteLength]),
      ).toEqual(bytes.map((length) => ["der", "pkcs8", 0, length]));
      expect(ders.map(({ key }) => [key.length, allZero(key)])).toEqual(
        bytes.map((length) => [length, true]),
      );
      expect(handedOut().map(allZero)).toEqual([true]);
    },
  );

  it("a hybrid key: no copy of either seed is left in what Buffer.from or Buffer.concat answered during its load", () => {
    const own = compositeParts();
    const pem = compositeContainer(own);
    const concat = vi.spyOn(Buffer, "concat");
    let answers: unknown[];
    try {
      answers = bufferFromCalls(() => loadPrivateKey(pem)).map(({ value }) => value);
      answers.push(...concat.mock.results.map(({ value }) => value as unknown));
    } finally {
      concat.mockRestore();
    }

    const holding = [own.seeds.subarray(0, 32), own.seeds.subarray(32)].map(
      (seed) => answers.filter((value) => Buffer.isBuffer(value) && value.includes(seed)).length,
    );
    expect(answers.length).toBeGreaterThan(0);
    expect(holding).toEqual([0, 0]);
  });

  it("an ed25519 private field of 31 bytes is refused in today's words before any import, never read as a padded seed", async () => {
    const { pem } = ed25519Container({ privateBytes: 31 });

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
    expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
    expect(handedOut().map(allZero)).toEqual([true]);
  });

  it("an ed25519 key loads as the JWK route built it: the same public key blob and the same signature, for each of eight keys", () => {
    for (let n = 0; n < 8; n++) {
      const { pem, seed, publicKey } = ed25519Container();
      const reference = createPrivateKey({
        key: {
          kty: "OKP",
          crv: "Ed25519",
          x: publicKey.toString("base64url"),
          d: seed.toString("base64url"),
        },
        format: "jwk",
      });

      const key = loadPrivateKey(pem);

      expect(key.publicKeyBlob).toEqual(ed25519PublicKeyBlob(publicKey));
      expect(splitSig(key.sign(CHALLENGE, 0)).inner).toEqual(
        cryptoSign(null, CHALLENGE, reference),
      );
    }
  });
});

describe("an OpenSSH ed25519 key whose container names another public key than its seed's", () => {
  beforeEach(() => {
    vi.mocked(createPrivateKey).mockClear();
    resetHandedOut();
  });

  it.each([
    { where: "the private section's public field", options: { publicField: anotherPublicKey() } },
    { where: "the public section", options: { publicSection: anotherPublicKey() } },
  ])(
    "another key's in $where is refused malformed OpenSSH private key, the DER buffer zero",
    async ({ options }) => {
      const { pem } = ed25519Container(options);

      const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

      expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
      expect(recordOf(err)).toBeDefined();
      const ders = imports()
        .filter((input) => input.format === "der")
        .map((input) => input.key as Buffer);
      expect(ders.map((key) => [key.length, allZero(key)])).toEqual([[48, true]]);
      expect(handedOut().map(allZero)).toEqual([true]);
    },
  );

  it("one whose public section and private section name its seed's public key loads and serves that key", () => {
    const { pem, publicKey } = ed25519Container();

    const key = loadPrivateKey(pem);

    expect(key.publicKeyBlob).toEqual(ed25519PublicKeyBlob(publicKey));
  });
});

const FOREIGN_COMPOSITE_PARTS = [
  { what: "another key", of: (_own: Buffer, other: Buffer): Buffer => other },
  {
    what: "another key's ML-DSA-44 half",
    of: (own: Buffer, other: Buffer): Buffer =>
      Buffer.concat([other.subarray(0, 1312), own.subarray(1312)]),
  },
  {
    what: "another key's Ed25519 half",
    of: (own: Buffer, other: Buffer): Buffer =>
      Buffer.concat([own.subarray(0, 1312), other.subarray(1312)]),
  },
];

const COMPOSITE_COPIES = [
  {
    where: "its public section alone",
    swap: (part: Buffer): CompositeSwap => ({ publicSection: part }),
  },
  {
    where: "its private section alone",
    swap: (part: Buffer): CompositeSwap => ({ publicField: part }),
  },
  {
    where: "both, the two copies equal, which OpenSSH takes",
    swap: (part: Buffer): CompositeSwap => ({ publicSection: part, publicField: part }),
  },
];

describe("an OpenSSH hybrid key whose container names another public key than its two seeds'", () => {
  beforeEach(() => {
    vi.mocked(createPrivateKey).mockClear();
    resetHandedOut();
  });

  /** The load of `pem` refused once node has made both halves, each DER buffer and the container zero. */
  async function expectRefusedForItsCopies(pem: string): Promise<void> {
    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
    expect(recordOf(err)).toBeDefined();
    const ders = imports().map((input) => input.key as Buffer);
    expect(ders.map((key) => [key.length, allZero(key)])).toEqual([
      [54, true],
      [48, true],
    ]);
    expect(handedOut().map(allZero)).toEqual([true]);
  }

  it.each(
    COMPOSITE_COPIES.flatMap((copies) =>
      FOREIGN_COMPOSITE_PARTS.map((foreign) => ({ ...copies, ...foreign })),
    ),
  )(
    "one that names $what in $where is refused malformed OpenSSH private key, each DER buffer and the container zero",
    async ({ swap, of }) => {
      const own = compositeParts();

      await expectRefusedForItsCopies(
        compositeContainer(own, swap(of(own.publicPart, compositeParts().publicPart))),
      );
    },
  );

  it.each([
    {
      what: "an ed25519 key's, its own Ed25519 half",
      section: (part: Buffer) => ed25519PublicKeyBlob(part.subarray(1312)),
    },
    {
      what: "another type's name in front of its own public part",
      section: (part: Buffer) =>
        Buffer.concat([writeString("ssh-mldsa87-p384"), writeString(part)]),
    },
  ])(
    "one whose public section is $what is refused malformed OpenSSH private key, each DER buffer and the container zero",
    async ({ section }) => {
      const own = compositeParts();

      await expectRefusedForItsCopies(
        containerWithPublic(
          section(own.publicPart),
          writeString("ssh-mldsa44-ed25519"),
          writeString(own.publicPart),
          writeString(own.seeds),
        ),
      );
    },
  );

  it("one whose private section's type ends in a NUL is refused as an unsupported key type, not named, node asked nothing", async () => {
    const own = compositeParts();
    const pem = containerWithPublic(
      compositePublicKeyBlob(own.publicPart),
      writeString("ssh-mldsa44-ed25519\0"),
      writeString(own.publicPart),
      writeString(own.seeds),
    );

    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: unsupported key type");
    expect(recordOf(err)).toBeDefined();
    expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
    expect(handedOut().map(allZero)).toEqual([true]);
  });

  it("one whose public section and private section name its seeds' public key loads and serves that key", () => {
    const own = compositeParts();

    const key = loadPrivateKey(compositeContainer(own));

    expect(key.publicKeyBlob).toEqual(compositePublicKeyBlob(own.publicPart));
    const { inner } = splitSig(key.sign(CHALLENGE, 0));
    expect(verifyComposite(own.publicPart, inner, CHALLENGE)).toBe(true);
  });
});

const ANOTHER_EXPONENT = Buffer.from([3]);
const UNENCRYPTED_FIXTURES = readdirSync(FIXTURES)
  .filter((name) => !name.endsWith(".pub") && name !== "ed25519_enc")
  .sort();

type RsaPublicPart = { n: Buffer } | { e: Buffer };

const RSA_FOREIGN_PARTS = [
  { what: "the modulus of another key", part: (): RsaPublicPart => ({ n: rsaParts().n }) },
  { what: "another exponent", part: (): RsaPublicPart => ({ e: ANOTHER_EXPONENT }) },
];

const RSA_COPIES = [
  {
    where: "its public section alone",
    swap: (part: RsaPublicPart): RsaSwap => ({ publicSection: part }),
  },
  { where: "its private section alone", swap: (part: RsaPublicPart): RsaSwap => part },
  {
    where: "both, the two copies equal",
    swap: (part: RsaPublicPart): RsaSwap => ({ publicSection: part, ...part }),
  },
];

/** `exponent` and `prime − 1` added: it inverts modulo `prime − 1` what `exponent` inverts there. */
function exponentPlusPrimeLessOne(exponent: Buffer, prime: Buffer): Buffer {
  const sum = BigInt(`0x${exponent.toString("hex")}`) + BigInt(`0x${prime.toString("hex")}`) - 1n;
  const hex = sum.toString(16);
  return Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex");
}

/** `own` in a container whose public section is `section` as given, where {@link rsaContainer} writes each integer at its shortest. */
function rsaContainerWithSection(own: RsaParts, section: Buffer): string {
  return containerWithPublic(
    section,
    writeString("ssh-rsa"),
    writeMpint(own.n),
    writeMpint(own.e),
    writeMpint(own.d),
    writeMpint(own.iqmp),
    writeMpint(own.p),
    writeMpint(own.q),
  );
}

const CURVE_FACTS = {
  nistp256: {
    node: "prime256v1",
    bytes: 32,
    halfTheOrdersBits: 128n,
    order: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  },
  nistp384: {
    node: "secp384r1",
    bytes: 48,
    halfTheOrdersBits: 192n,
    order:
      0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  },
  nistp521: {
    node: "secp521r1",
    bytes: 66,
    halfTheOrdersBits: 260n,
    order:
      0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
  },
} as const;

function atLength(value: bigint, bytes: number): Buffer {
  return Buffer.from(value.toString(16).padStart(bytes * 2, "0"), "hex");
}

/** The ECDSA key of `scalar`, its scalar at the curve's length. */
function keyOfScalar(curve: (typeof CURVES)[number], scalar: bigint): EcdsaParts {
  const { node, bytes } = CURVE_FACTS[curve];
  const ecdh = createECDH(node);
  ecdh.setPrivateKey(atLength(scalar, bytes));
  return { curve, point: ecdh.getPublicKey(), d: atLength(scalar, bytes) };
}

function compressedPoint({ curve, point }: EcdsaParts): Buffer {
  const { node } = CURVE_FACTS[curve];
  return ECDH.convertKey(point, node, undefined, undefined, "compressed") as Buffer;
}

/** Both ends of the range in which OpenSSH takes a private scalar, a scalar on each side of each. */
const SCALAR_RANGE_ENDS = CURVES.flatMap((curve) => {
  const { halfTheOrdersBits, order } = CURVE_FACTS[curve];
  return [
    {
      curve,
      end: "half the order's bits",
      outside: (1n << halfTheOrdersBits) - 1n,
      inside: 1n << halfTheOrdersBits,
    },
    { curve, end: "the order less one", outside: order - 1n, inside: order - 2n },
  ];
});

/** An ECDSA key of a scalar no longer than 17 bytes, its scalar written with the curve's order added: still at the curve's length, and of the same point. */
function scalarPlusOrderKey(curve: (typeof CURVES)[number]): EcdsaParts {
  const { bytes, order } = CURVE_FACTS[curve];
  const scalar = BigInt(`0x${randomBytes(16).toString("hex")}`) + 1n;
  return { ...keyOfScalar(curve, scalar), d: atLength(scalar + order, bytes) };
}

const ECDSA_COPIES = [
  {
    where: "its public section alone",
    swap: (point: Buffer): EcdsaSwap => ({ publicSection: point }),
  },
  { where: "its private section alone", swap: (point: Buffer): EcdsaSwap => ({ point }) },
  {
    where: "both, the two copies equal",
    swap: (point: Buffer): EcdsaSwap => ({ publicSection: point, point }),
  },
];

const MISFRAMED: { what: string; framing: Framing }[] = [
  { what: "without its padding", framing: { padding: () => Buffer.alloc(0) } },
  { what: "padded with zeros", framing: { padding: (missing) => Buffer.alloc(missing) } },
  {
    what: "whose last padding byte is wrong",
    framing: {
      padding: (missing) => Buffer.concat([countedPadding(missing + 7), Buffer.from([0xff])]),
    },
  },
  { what: "with a byte behind its private section", framing: { tail: Buffer.from([1]) } },
  { what: "that names a key derivation", framing: { kdf: "bcrypt" } },
  { what: "with a NUL inside its comment", framing: { comment: "a\0b" } },
];

const WELL_FRAMED: { what: string; framing: Framing }[] = [
  { what: "without a comment", framing: { comment: "" } },
  { what: "with a comment of text", framing: { comment: "someone@a-host" } },
  { what: "with a NUL at its comment's end", framing: { comment: "someone\0" } },
  { what: "whose key derivation, none, ends in a NUL", framing: { kdf: "none\0" } },
  {
    what: "padded by a block more than it needs",
    framing: { padding: (missing) => countedPadding(missing + 8) },
  },
];

const FRAMED_KEYS = [
  { type: "ed25519", pemOf: (framing: Framing): string => ed25519Container({ framing }).pem },
  { type: "RSA", pemOf: (framing: Framing): string => rsaContainer(rsaParts(), {}, framing) },
  {
    type: "ECDSA",
    pemOf: (framing: Framing): string => ecdsaContainer(ecdsaParts("nistp256"), {}, framing),
  },
  {
    type: "ssh-mldsa44-ed25519",
    pemOf: (framing: Framing): string => compositeContainer(compositeParts(), {}, framing),
  },
];

const urlSafe = (line: string): string => line.replace(/\+/g, "-").replace(/\//g, "_");

const hasTopBit = (magnitude: Buffer): boolean => ((magnitude[0] as number) & 0x80) !== 0;

/** A key made at run time in two containers, its private integer of a set top bit written with the zero byte in front and without. */
interface TopBitKey {
  positive: string;
  negative: string;
}

/** `own` in a container whose d is written as the bytes of `d` as they are. */
function rsaContainerWithD(own: RsaParts, d: Buffer): string {
  return containerWithPublic(
    rsaPublicKeyBlob(own.e, own.n),
    writeString("ssh-rsa"),
    writeMpint(own.n),
    writeMpint(own.e),
    writeString(d),
    writeMpint(own.iqmp),
    writeMpint(own.p),
    writeMpint(own.q),
  );
}

function rsaKeyOfTopBit(): TopBitKey {
  const own = rsaPartsOfTopBit();
  return {
    positive: rsaContainerWithD(own, Buffer.concat([Buffer.alloc(1), own.d])),
    negative: rsaContainerWithD(own, own.d),
  };
}

function ecdsaKeyOfTopBit(): TopBitKey {
  let own = ecdsaParts("nistp256");
  while (!hasTopBit(own.d)) own = ecdsaParts("nistp256");
  const written = (d: Buffer): string =>
    containerWithPublic(
      ecdsaPublicKeyBlob("nistp256", own.point),
      writeString("ecdsa-sha2-nistp256"),
      writeString("nistp256"),
      writeString(own.point),
      d,
    );
  return { positive: written(writeMpint(own.d)), negative: written(writeString(own.d)) };
}

describe("an OpenSSH RSA or ECDSA key whose container names another public part than its private part gives", () => {
  beforeEach(() => {
    vi.mocked(createPrivateKey).mockClear();
    resetHandedOut();
  });

  /** The load of `pem` refused in the one text before node is handed any key, each of the `buffers` the loader was handed zero. */
  async function expectRefusedBeforeImport(pem: string, buffers: number): Promise<void> {
    const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

    expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
    expect(recordOf(err)).toBeDefined();
    expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
    const handed = handedOut();
    expect(handed.map((bytes) => bytes.length)[0]).toBe(containerBytes(pem));
    expect(handed).toHaveLength(buffers);
    expect(handed.map(allZero)).toEqual(handed.map(() => true));
  }

  it.each(
    RSA_FOREIGN_PARTS.flatMap((foreign) => RSA_COPIES.map((copies) => ({ ...foreign, ...copies }))),
  )(
    "an RSA key that names $what in $where is refused malformed OpenSSH private key before any import, the container and its two private copies zero",
    async ({ part, swap }) => {
      const pem = rsaContainer(rsaParts(), swap(part()));

      await expectRefusedBeforeImport(pem, 3);
    },
  );

  it.each([
    { holds: "p − 1", fails: "q − 1", prime: (own: RsaParts): Buffer => own.p },
    { holds: "q − 1", fails: "p − 1", prime: (own: RsaParts): Buffer => own.q },
  ])(
    "an RSA key that names in both copies an exponent that inverts its d modulo $holds and not modulo $fails is refused malformed OpenSSH private key before any import, the container and its two private copies zero",
    async ({ prime }) => {
      const own = rsaParts();
      const e = exponentPlusPrimeLessOne(own.e, prime(own));
      const pem = rsaContainer(own, { publicSection: { e }, e });

      await expectRefusedBeforeImport(pem, 3);
    },
  );

  it.each([
    {
      what: "its modulus with a zero byte more",
      section: (own: RsaParts): Buffer =>
        Buffer.concat([
          writeString("ssh-rsa"),
          writeMpint(own.e),
          writeString(Buffer.concat([Buffer.alloc(2), own.n])),
        ]),
    },
    {
      what: "a byte behind its own blob",
      section: (own: RsaParts): Buffer =>
        Buffer.concat([rsaPublicKeyBlob(own.e, own.n), Buffer.alloc(1)]),
    },
  ])(
    "an RSA key whose public section holds $what is refused malformed OpenSSH private key before any import, the container and its two private copies zero",
    async ({ section }) => {
      const own = rsaParts();
      const pem = rsaContainerWithSection(own, section(own));

      await expectRefusedBeforeImport(pem, 3);
    },
  );

  it.each(CURVES.flatMap((curve) => ECDSA_COPIES.map((copies) => ({ curve, ...copies }))))(
    "an ECDSA $curve key that names another key's point in $where is refused malformed OpenSSH private key before any import, the container zero",
    async ({ curve, swap }) => {
      const pem = ecdsaContainer(ecdsaParts(curve), swap(ecdsaParts(curve).point));

      await expectRefusedBeforeImport(pem, 1);
    },
  );

  it.each(
    CURVES.flatMap((curve) => ECDSA_COPIES.slice(0, 2).map((copies) => ({ curve, ...copies }))),
  )(
    "an ECDSA $curve key that names its own point with a byte behind it in $where is refused malformed OpenSSH private key before any import, the container zero",
    async ({ curve, swap }) => {
      const own = ecdsaParts(curve);
      const pem = ecdsaContainer(own, swap(Buffer.concat([own.point, Buffer.alloc(1)])));

      await expectRefusedBeforeImport(pem, 1);
    },
  );

  it.each(
    CURVES.flatMap((curve) => [
      { curve, scalar: "zero", fill: 0x00 },
      { curve, scalar: "all ones at its length, above the order of its curve", fill: 0xff },
    ]),
  )(
    "an ECDSA $curve key whose scalar is $scalar is refused malformed OpenSSH private key before any import, not in node's words, the container zero",
    async ({ curve, fill }) => {
      const own = ecdsaParts(curve);
      const pem = ecdsaContainer({ ...own, d: Buffer.alloc(own.d.length, fill) });

      await expectRefusedBeforeImport(pem, 1);
    },
  );

  it.each(CURVES)(
    "an ECDSA %s key whose scalar is its point's with the curve's order added, at the curve's length, is refused malformed OpenSSH private key before any import, the container zero",
    async (curve) => {
      const pem = ecdsaContainer(scalarPlusOrderKey(curve));

      await expectRefusedBeforeImport(pem, 1);
    },
  );

  it.each(CURVES)(
    "an ECDSA %s key whose scalar has a byte in front of its curve's length is refused malformed OpenSSH private key before any import, the container zero",
    async (curve) => {
      const own = ecdsaParts(curve);
      const pem = ecdsaContainer({ ...own, d: Buffer.concat([Buffer.from([0x01]), own.d]) });

      await expectRefusedBeforeImport(pem, 1);
    },
  );

  it.each(CURVES)(
    "an ECDSA %s key whose scalar has zero bytes in front of its curve's length loads and serves its key",
    (curve) => {
      const own = ecdsaParts(curve);
      const pem = containerWithPublic(
        ecdsaPublicKeyBlob(curve, own.point),
        writeString(`ecdsa-sha2-${curve}`),
        writeString(curve),
        writeString(own.point),
        writeString(Buffer.concat([Buffer.alloc(3), own.d])),
      );

      expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ecdsaPublicKeyBlob(curve, own.point));
    },
  );

  it.each(SCALAR_RANGE_ENDS)(
    "an ECDSA $curve key whose scalar stands on OpenSSH's bound, $end, is refused malformed OpenSSH private key before any import, the container zero",
    async ({ curve, outside }) => {
      await expectRefusedBeforeImport(ecdsaContainer(keyOfScalar(curve, outside)), 1);
    },
  );

  it.each(SCALAR_RANGE_ENDS)(
    "an ECDSA $curve key whose scalar is the first inside OpenSSH's bound, $end, loads and serves its key",
    ({ curve, inside }) => {
      const own = keyOfScalar(curve, inside);

      const key = loadPrivateKey(ecdsaContainer(own));

      expect(key.publicKeyBlob).toEqual(ecdsaPublicKeyBlob(curve, own.point));
    },
  );

  it.each(MISFRAMED.flatMap((wrong) => FRAMED_KEYS.map((key) => ({ ...wrong, ...key }))))(
    "$type: a container $what is refused malformed OpenSSH private key before any import, the container zero",
    async ({ framing, pemOf }) => {
      await expectRefusedBeforeImport(pemOf(framing), 1);
    },
  );

  it.each(WELL_FRAMED.flatMap((right) => FRAMED_KEYS.map((key) => ({ ...right, ...key }))))(
    "$type: a container $what loads",
    ({ framing, pemOf }) => {
      expect(loadPrivateKey(pemOf(framing)).publicKeyBlob.length).toBeGreaterThan(0);
    },
  );

  it.each(FRAMED_KEYS)(
    "$type: a container with text or another container behind its END line loads and serves its own key, its base64 without padding, at which decoding would stop by itself",
    ({ pemOf }) => {
      let blocks = 0;
      let pem = pemOf({});
      while (containerBytes(pem) % 3 !== 0) {
        blocks += 1;
        pem = pemOf({ padding: (missing) => countedPadding(missing + 8 * blocks) });
      }
      const { publicKeyBlob } = loadPrivateKey(pem);

      for (const behind of ["\ntext behind it\n", `\n${pemOf({})}`]) {
        expect(loadPrivateKey(pem + behind).publicKeyBlob).toEqual(publicKeyBlob);
      }
    },
  );

  it.each([
    { armor: "CRLF line ends", as: (pem: string) => pem.replace(/\n/g, "\r\n") },
    { armor: "no line feed at its end", as: (pem: string) => pem.trimEnd() },
    { armor: "blank lines in front", as: (pem: string) => `\n\n${pem}` },
    { armor: "no END line", as: (pem: string) => pem.replace(/-----END.*\n/, "") },
    { armor: "a stray character", as: (pem: string) => pem.replace(/\n(.{9})/, "\n$1*") },
    {
      armor: "url-safe base64",
      as: (pem: string) => pem.replace(/^(?!-).*$/gm, urlSafe),
    },
  ])(
    "a container whose armor has $armor loads and serves the key of its .pub, though OpenSSH refuses it",
    ({ as }) => {
      const pem = readFixture("rsa_openssh");
      const written = as(pem);
      expect(Object.is(written, pem)).toBe(false);

      expect(loadPrivateKey(written).publicKeyBlob).toEqual(pubBlob("rsa_openssh"));
    },
  );

  it("an RSA key whose d has zero bytes in front loads up to 2049 bytes, and is refused malformed OpenSSH private key before any import with one more", async () => {
    const own = rsaParts();
    const written = (bytes: number): string =>
      rsaContainerWithD(own, Buffer.concat([Buffer.alloc(bytes - own.d.length), own.d]));

    expect(loadPrivateKey(written(2049)).publicKeyBlob).toEqual(rsaPublicKeyBlob(own.e, own.n));
    vi.mocked(createPrivateKey).mockClear();
    resetHandedOut();
    await expectRefusedBeforeImport(written(2050), 1);
  });

  it.each([
    { what: "another curve", type: "ecdsa-sha2-nistp384" },
    { what: "no curve", type: "ecdsa-sha2-" },
    { what: "a certificate", type: "ecdsa-sha2-nistp256-cert-v01@openssh.com" },
  ])(
    "an ECDSA key on nistp256 whose type names $what is refused malformed OpenSSH private key before any import, the container zero",
    async ({ type }) => {
      const own = ecdsaParts("nistp256");
      const pem = containerWithPublic(
        ecdsaPublicKeyBlob("nistp256", own.point),
        writeString(type),
        writeString("nistp256"),
        writeString(own.point),
        writeMpint(own.d),
      );

      await expectRefusedBeforeImport(pem, 1);
    },
  );

  it("an ECDSA key whose private section's type ends in a NUL loads and serves its key, as OpenSSH takes it", () => {
    const own = ecdsaParts("nistp256");
    const pem = containerWithPublic(
      ecdsaPublicKeyBlob("nistp256", own.point),
      writeString("ecdsa-sha2-nistp256\0"),
      writeString("nistp256"),
      writeString(own.point),
      writeMpint(own.d),
    );

    expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ecdsaPublicKeyBlob("nistp256", own.point));
  });

  it.each([
    { what: "of 32 bytes, its seed alone", privateBytes: 32 },
    { what: "of 63 bytes", privateBytes: 63 },
    { what: "of 65 bytes", privateBytes: 65 },
  ])(
    "an ed25519 key with a private field $what is refused malformed OpenSSH private key before any import, the container zero",
    async ({ privateBytes }) => {
      await expectRefusedBeforeImport(ed25519Container({ privateBytes }).pem, 1);
    },
  );

  it.each([
    { what: "of 0 bytes", seeds: () => Buffer.alloc(0) },
    { what: "of 32 bytes, its first seed alone", seeds: (own: Buffer) => own.subarray(0, 32) },
    { what: "of 63 bytes", seeds: (own: Buffer) => own.subarray(0, 63) },
    { what: "of 65 bytes", seeds: (own: Buffer) => Buffer.concat([own, Buffer.alloc(1)]) },
  ])(
    "a hybrid key with a private field $what is refused malformed OpenSSH private key before any import, the container zero",
    async ({ seeds }) => {
      const own = compositeParts();

      await expectRefusedBeforeImport(compositeContainer(own, { seeds: seeds(own.seeds) }), 1);
    },
  );

  it("an ed25519 key whose private field ends in another key's public key is refused malformed OpenSSH private key before any import, the container zero", async () => {
    const { pem } = ed25519Container({ privateHalf: anotherPublicKey() });

    await expectRefusedBeforeImport(pem, 1);
  });

  it.each([
    { what: "an RSA key whose d", topBitKey: rsaKeyOfTopBit },
    { what: "an ECDSA key whose scalar", topBitKey: ecdsaKeyOfTopBit },
  ])(
    "$what has its top bit set is refused malformed OpenSSH private key before any import where no zero byte says that it is positive, the container zero, and loads with one",
    async ({ topBitKey }) => {
      const { positive, negative } = topBitKey();

      expect(loadPrivateKey(positive).publicKeyBlob.length).toBeGreaterThan(0);
      vi.mocked(createPrivateKey).mockClear();
      resetHandedOut();
      await expectRefusedBeforeImport(negative, 1);
    },
  );

  it.each(CURVES)(
    "an ECDSA %s key whose private section holds its point compressed is refused unsupported ECDSA point encoding as before, in front of the checks of its copies",
    async (curve) => {
      const own = ecdsaParts(curve);
      const compressed = Buffer.concat([
        Buffer.from([0x02]),
        own.point.subarray(1, 1 + (own.point.length - 1) / 2),
      ]);
      const pem = ecdsaContainer(own, { point: compressed });

      const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);

      expect(err.message).toBe(
        "Ephemeral ssh-agent failed: unsupported ECDSA point encoding (not uncompressed)",
      );
      expect(recordOf(err)).toBeDefined();
      expect(handedOut().map(allZero)).toEqual([true]);
    },
  );

  it.each([
    { what: "a byte more than", bits: (n: Buffer) => 8 * n.length },
    {
      what: "a bit more, and as many bytes as,",
      bits: (n: Buffer) => numberOf(n).toString(2).length,
    },
  ])(
    "an RSA key whose d has $what its modulus, right all the same, is refused malformed OpenSSH private key before any import, the container and its two private copies zero",
    async ({ bits }) => {
      const own = rsaParts(1026);
      const d = longerThan(bits(own.n), own.d, rsaExponentsModulus(own));

      await expectRefusedBeforeImport(rsaContainer({ ...own, d }), 3);
    },
  );

  it("an RSA key whose public section and private section name its primes' modulus and its exponent loads and serves that key", () => {
    const own = rsaParts();

    const key = loadPrivateKey(rsaContainer(own));

    expect(key.publicKeyBlob).toEqual(rsaPublicKeyBlob(own.e, own.n));
  });

  it.each(CURVES)(
    "an ECDSA %s key whose public section and private section name its scalar's point loads and serves that key",
    (curve) => {
      const own = ecdsaParts(curve);

      const key = loadPrivateKey(ecdsaContainer(own));

      expect(key.publicKeyBlob).toEqual(ecdsaPublicKeyBlob(curve, own.point));
    },
  );

  it("every ssh-keygen fixture that is not encrypted, eight of them, loads and serves the key of its .pub", () => {
    expect(UNENCRYPTED_FIXTURES).toHaveLength(8);
    for (const name of UNENCRYPTED_FIXTURES) {
      expect(loadPrivateKey(readFixture(name)).publicKeyBlob, name).toEqual(pubBlob(name));
    }
  });
});

const ECDSA_PEMS = CURVES.flatMap((curve) =>
  Object.entries(ECDSA_PEM_FORMS).map(([form, pemOf]) => ({ curve, form, pemOf })),
);
const ED25519_PEMS_WITH_PART = Object.entries(ED25519_FORMS_WITH_PART).map(([form, pemOf]) => ({
  form,
  pemOf,
}));
const ED25519_PEMS_WITHOUT_PART = Object.entries(ED25519_FORMS_WITHOUT_PART).map(
  ([form, pemOf]) => ({ form, pemOf }),
);

/** A key of each type and form that a label of OpenSSL's table can stand over. */
const LABELED_KEYS = (() => {
  const der = { type: "pkcs8", format: "der" } as const;
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey;
  const dsaPair = generateKeyPairSync("dsa", { modulusLength: 1024, divisorLength: 160 });
  const dsa = dsaPair.privateKey;
  const pairOfGroup = generateKeyPairSync as unknown as (
    type: string,
    options: { group: string },
  ) => { privateKey: KeyObject };
  const dh = pairOfGroup("dh", { group: "modp14" }).privateKey;
  const sm2 = generateKeyPairSync("ec", { namedCurve: "SM2" }).privateKey;
  return [
    { form: "ed25519", der: generateKeyPairSync("ed25519").privateKey.export(der) },
    { form: "x25519", der: generateKeyPairSync("x25519").privateKey.export(der) },
    { form: "EC, PKCS#8", der: ec.export(der) },
    { form: "EC, SEC1", der: ec.export({ type: "sec1", format: "der" }) },
    { form: "RSA, PKCS#8", der: rsa.export(der) },
    { form: "RSA, PKCS#1", der: rsa.export({ type: "pkcs1", format: "der" }) },
    { form: "DSA", der: dsa.export(der) },
    {
      form: "DSA, older",
      der: olderDsaKey(dsa.export(der), dsaPair.publicKey.export({ type: "spki", format: "der" })),
    },
    { form: "DH", der: dh.export(der) },
    { form: "DH, X9.42", der: x942DhPkcs8(dsa.export(der)) },
    { form: "SM2, PKCS#8", der: sm2.export(der) },
    { form: "SM2, SEC1", der: sm2.export({ type: "sec1", format: "der" }) },
  ];
})();

const SLH_DSA_TYPES = ["sha2", "shake"].flatMap((hash) =>
  ["128", "192", "256"].flatMap((bits) => [`slh-dsa-${hash}-${bits}s`, `slh-dsa-${hash}-${bits}f`]),
);

/** The types node makes keys of that the loader serves none of, beside DSA and Diffie-Hellman, and its words for each. */
const UNSERVED_TYPES: { type: string; options?: object; says: string }[] = [
  { type: "rsa-pss", options: { modulusLength: 1024 }, says: "unsupported key type" },
  ...["ed448", "x25519", "x448", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"].map((type) => ({
    type,
    says: `unsupported key type: ${type}`,
  })),
  ...["ml-kem-512", "ml-kem-768", "ml-kem-1024", ...SLH_DSA_TYPES].map((type) => ({
    type,
    says: "unsupported key type",
  })),
];

/** The labels of OpenSSL's table (`pem_name_map`, decode_pem2der.c), and two that end as a key's do. */
const PEM_LABELS = [
  "ENCRYPTED PRIVATE KEY",
  "PRIVATE KEY",
  "PUBLIC KEY",
  "DH PARAMETERS",
  "X9.42 DH PARAMETERS",
  "DSA PRIVATE KEY",
  "DSA PUBLIC KEY",
  "DSA PARAMETERS",
  "EC PRIVATE KEY",
  "EC PARAMETERS",
  "SM2 PRIVATE KEY",
  "SM2 PARAMETERS",
  "RSA PRIVATE KEY",
  "RSA PUBLIC KEY",
  "CERTIFICATE",
  "TRUSTED CERTIFICATE",
  "X509 CERTIFICATE",
  "X509 CRL",
  "ANY PRIVATE KEY",
  "OLD PRIVATE KEY",
];

const CERTIFICATE = join(FIXTURES, "..", "..", "..", "__fixtures__", "certs", "ml-dsa-65-cert.pem");

function rsaPublicHalf(): string {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 1024 });
  return publicKey.export({ type: "pkcs1", format: "pem" }) as string;
}

/** The next modulus length that node makes a key of: asked for 3073 bits it makes one of 3072. */
const OVER_3072_BITS = 3074;
/** The primes on either side of 2^64: a public exponent of 64 bits, and one of 65. */
const EXPONENT_OF_64_BITS = 2n ** 64n - 59n;
const EXPONENT_OF_65_BITS = 2n ** 64n + 13n;

const PRIVATE_KEY_CLASS = Object.getPrototypeOf(
  generateKeyPairSync("ed25519").privateKey,
) as KeyObject;
const PUBLIC_KEY_CLASS = Object.getPrototypeOf(
  generateKeyPairSync("ed25519").publicKey,
) as KeyObject;

describe("a key stored as PEM is held against OpenSSH's bounds and the public parts it names", () => {
  let privateExports: MockInstance<KeyObject["export"]>;
  let publicExports: MockInstance<KeyObject["export"]>;

  beforeEach(() => {
    resetHandedOut();
    privateExports = vi.spyOn(PRIVATE_KEY_CLASS, "export");
    publicExports = vi.spyOn(PUBLIC_KEY_CLASS, "export");
  });

  afterEach(() => {
    privateExports.mockRestore();
    publicExports.mockRestore();
  });

  const exportedPrivateKeys = (): Buffer[] =>
    privateExports.mock.results
      .filter(({ type }) => type === "return")
      .map(({ value }) => value as unknown as Buffer);

  /** Each buffer the loader was handed or had node write a private key into is zero. */
  function expectWiped(pem: string): void {
    const handed = handedOut();
    expect(handed.map((bytes) => bytes.length)[0]).toBe(Buffer.byteLength(pem.trim()));
    expect(handed.map(allZero)).toEqual(handed.map(() => true));
    expect(exportedPrivateKeys().map(allZero)).toEqual(exportedPrivateKeys().map(() => true));
  }

  async function expectRefused(pem: string, reason: string): Promise<void> {
    privateExports.mockClear();
    const alloc = vi.spyOn(Buffer, "alloc");
    let allocated: Buffer[];
    let err: VaultError;
    try {
      err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);
      allocated = alloc.mock.results.map(({ value }) => value as Buffer);
    } finally {
      alloc.mockRestore();
    }
    expect(allocated.map(allZero)).toEqual(allocated.map(() => true));

    expect(err.message).toBe(`Ephemeral ssh-agent failed: ${reason}`);
    expect(recordOf(err)).toBeDefined();
    expectWiped(pem);
  }

  const ANOTHER_KEYS_PART = "malformed private key: its public part is another key's";
  const MALFORMED = "unsupported or malformed private key";
  const UNDER_THE_MINIMUM = "unsupported RSA key: its modulus is under 1024 bits";
  const EXPONENT_TOO_LONG =
    "unsupported RSA key: its public exponent is over 64 bits on a modulus over 3072 bits";

  it.each(ECDSA_PEMS)(
    "a $form ECDSA $curve key that names another key's point is refused",
    async ({ curve, pemOf }) => {
      await expectRefused(pemOf(ecdsaParts(curve), ecdsaParts(curve).point), ANOTHER_KEYS_PART);
    },
  );

  it.each(ECDSA_PEMS)(
    "a $form ECDSA $curve key that names its own point, and one that names none, load and serve that point",
    ({ curve, pemOf }) => {
      const own = ecdsaParts(curve);
      const blob = ecdsaPublicKeyBlob(curve, own.point);

      expect(loadPrivateKey(pemOf(own)).publicKeyBlob).toEqual(blob);
      expect(loadPrivateKey(pemOf(own, null)).publicKeyBlob).toEqual(blob);
    },
  );

  it.each(ECDSA_PEMS)(
    "a $form ECDSA $curve key whose scalar is longer than its curve is refused, and node is asked for neither its details nor a JWK",
    async ({ curve, pemOf }) => {
      const own = ecdsaParts(curve);
      const longer = { ...own, d: Buffer.concat([Buffer.from([0x01]), own.d]) };
      const details = vi.spyOn(
        Object.getPrototypeOf(PRIVATE_KEY_CLASS) as KeyObject,
        "asymmetricKeyDetails",
        "get",
      );
      try {
        for (const pem of [pemOf(longer), pemOf(longer, null)]) {
          resetHandedOut();
          await expectRefused(pem, MALFORMED);
          expect(privateExports.mock.calls).toEqual([[{ type: "pkcs8", format: "der" }]]);
        }
        expect(details).toHaveBeenCalledTimes(0);
        expect(publicExports).toHaveBeenCalledTimes(0);
      } finally {
        details.mockRestore();
      }
    },
  );

  it.each(ECDSA_PEMS)(
    "a $form ECDSA $curve key whose scalar has zero bytes in front of its curve's length loads and serves its key",
    ({ curve, pemOf }) => {
      const own = ecdsaParts(curve);
      const pem = pemOf({ ...own, d: Buffer.concat([Buffer.alloc(3), own.d]) });

      expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ecdsaPublicKeyBlob(curve, own.point));
    },
  );

  it.each(SCALAR_RANGE_ENDS)(
    "an ECDSA $curve key whose scalar stands on OpenSSH's bound, $end, is refused, the DER node wrote of it zero",
    async ({ curve, outside }) => {
      await expectRefused(ECDSA_PEM_FORMS.SEC1(keyOfScalar(curve, outside)), MALFORMED);

      expect(exportedPrivateKeys()).toHaveLength(1);
    },
  );

  it.each(SCALAR_RANGE_ENDS)(
    "an ECDSA $curve key whose scalar is the first inside OpenSSH's bound, $end, loads and serves its key",
    ({ curve, inside }) => {
      const own = keyOfScalar(curve, inside);

      expect(loadPrivateKey(ECDSA_PEM_FORMS.SEC1(own)).publicKeyBlob).toEqual(
        ecdsaPublicKeyBlob(curve, own.point),
      );
    },
  );

  it.each(CURVES)(
    "an ECDSA %s key whose scalar is its point's with the curve's order added is refused",
    async (curve) => {
      await expectRefused(ECDSA_PEM_FORMS.SEC1(scalarPlusOrderKey(curve)), MALFORMED);
    },
  );

  it.each(CURVES.flatMap((curve) => ECDSA_PKCS8_LABELS.map((label) => ({ curve, label }))))(
    "a PKCS#8 ECDSA $curve key under the label $label that names another key's point behind the key is refused",
    async ({ curve, label }) => {
      const pem = ecdsaPemWithOuterPart(ecdsaParts(curve), ecdsaParts(curve).point, label);

      await expectRefused(pem, ANOTHER_KEYS_PART);
    },
  );

  it.each(CURVES.flatMap((curve) => ECDSA_PKCS8_LABELS.map((label) => ({ curve, label }))))(
    "a PKCS#8 ECDSA $curve key under the label $label that names its own point behind the key, compressed or not, loads and serves it",
    ({ curve, label }) => {
      const own = ecdsaParts(curve);

      for (const point of [own.point, compressedPoint(own)]) {
        expect(loadPrivateKey(ecdsaPemWithOuterPart(own, point, label)).publicKeyBlob).toEqual(
          ecdsaPublicKeyBlob(curve, own.point),
        );
      }
    },
  );

  it.each(RSA_FOREIGN_PARTS)("a PKCS#1 RSA key that names $what is refused", async ({ part }) => {
    await expectRefused(pkcs1Pem(rsaParts(), part()), ANOTHER_KEYS_PART);
  });

  it("a PKCS#1 RSA key that names its own modulus and exponent loads and serves them", () => {
    const own = rsaParts();

    expect(loadPrivateKey(pkcs1Pem(own)).publicKeyBlob).toEqual(rsaPublicKeyBlob(own.e, own.n));
  });

  it.each(RSA_PKCS8_LABELS)(
    "a PKCS#8 RSA key under the label %s that names another key's modulus behind the key is refused, and one that names its own loads and serves it",
    async (label) => {
      const own = rsaParts();

      expect(loadPrivateKey(rsaPemWithOuterPart(own, own, label)).publicKeyBlob).toEqual(
        rsaPublicKeyBlob(own.e, own.n),
      );
      resetHandedOut();
      await expectRefused(rsaPemWithOuterPart(own, rsaParts(), label), ANOTHER_KEYS_PART);
    },
  );

  it("a PKCS#1 RSA key that names a shorter key's modulus, which node reads and cannot sign with, is refused in a fixed text, not in node's words", async () => {
    await expectRefused(pkcs1Pem(rsaParts(), { n: rsaParts(1024).n }), MALFORMED);
  });

  it("an RSA key of 1023 bits is refused by OpenSSH's minimum, stored as PEM or in a container, and one of 1024 bits loads and serves its key", async () => {
    const under = rsaParts(1023);
    const least = rsaParts(1024);

    await expectRefused(pkcs1Pem(under), UNDER_THE_MINIMUM);
    const err = await expectVaultError(
      () => loadPrivateKey(rsaContainer(under)),
      ErrorCode.SSH_AGENT_FAILED,
    );
    expect(err.message).toBe(`Ephemeral ssh-agent failed: ${UNDER_THE_MINIMUM}`);
    expect(handedOut().map(allZero)).toEqual(handedOut().map(() => true));
    for (const text of [pkcs1Pem(least), rsaContainer(least)]) {
      expect(loadPrivateKey(text).publicKeyBlob).toEqual(rsaPublicKeyBlob(least.e, least.n));
    }
  });

  it("an RSA key of 16384 bits, the longest key served, loads and serves its key with its public part behind it, and is refused with another's; one of 16385 bits is refused", async () => {
    const longest = rsa16384Parts();
    const longer = { ...rsaParts(), n: Buffer.concat([Buffer.from([1]), longest.n]) };

    expect(loadPrivateKey(rsaPemWithOuterPart(longest, longest)).publicKeyBlob).toEqual(
      rsaPublicKeyBlob(longest.e, longest.n),
    );
    resetHandedOut();
    await expectRefused(rsaPemWithOuterPart(longest, rsaParts()), ANOTHER_KEYS_PART);
    resetHandedOut();
    await expectRefused(pkcs1Pem(longer), "unsupported RSA key: its modulus is over 16384 bits");
  });

  it("behind an RSA key of over 16384 bits, refused, the next key loads: nothing asked of the first leaves node an error", async () => {
    const own = ed25519Parts();
    const longer = Buffer.concat([Buffer.from([1]), Buffer.alloc(2048, 0xff)]);

    await expectRefused(
      pkcs1Pem({ ...rsaParts(), n: longer }),
      "unsupported RSA key: its modulus is over 16384 bits",
    );

    const next = ED25519_FORMS_WITHOUT_PART["as node writes it"](own);
    expect(loadPrivateKey(next).publicKeyBlob).toEqual(ed25519PublicKeyBlob(own.publicKey));
  });

  it("an RSA key is asked for its public part as DER alone, never for a JWK, whether it is served or refused", async () => {
    const own = rsaParts();
    const pem = pkcs1Pem(own);

    expect(loadPrivateKey(pem).publicKeyBlob).toEqual(rsaPublicKeyBlob(own.e, own.n));
    resetHandedOut();
    await expectRefused(pkcs1Pem(own, { e: ANOTHER_EXPONENT }), ANOTHER_KEYS_PART);

    const asked = publicExports.mock.calls.map(
      ([options]) => (options as { format: string }).format,
    );
    expect(new Set(asked)).toEqual(new Set(["der"]));
    expect(privateExports).toHaveBeenCalledTimes(0);
  });

  it("an RSA key whose public exponent is not below its modulus is refused, no signature made and its details not asked", async () => {
    const own = rsaParts();
    const details = vi.spyOn(
      Object.getPrototypeOf(PRIVATE_KEY_CLASS) as KeyObject,
      "asymmetricKeyDetails",
      "get",
    );
    try {
      for (const e of [own.n, Buffer.concat([own.n, Buffer.from([1])])]) {
        const pem = pkcs1Pem(own, { e });
        vi.mocked(cryptoSign).mockClear();
        resetHandedOut();

        await expectRefused(pem, MALFORMED);

        expect(vi.mocked(cryptoSign)).toHaveBeenCalledTimes(0);
      }
      expect(details).toHaveBeenCalledTimes(0);
    } finally {
      details.mockRestore();
    }
  });

  it("an RSA key of 3074 bits whose public exponent has 65, its own or another's, is refused in words of its own, no signature made", async () => {
    const own = rsaPartsOfExponent(OVER_3072_BITS, EXPONENT_OF_65_BITS);
    const foreign = pkcs1Pem(rsaParts(OVER_3072_BITS), { e: own.e });
    vi.mocked(cryptoSign).mockClear();

    await expectRefused(pkcs1Pem(own), EXPONENT_TOO_LONG);
    resetHandedOut();
    await expectRefused(foreign, EXPONENT_TOO_LONG);

    expect(vi.mocked(cryptoSign)).toHaveBeenCalledTimes(0);
  });

  it.each([
    { what: "3072 bits whose public exponent has 65", bits: 3072, exponent: EXPONENT_OF_65_BITS },
    {
      what: "3074 bits whose public exponent has 64",
      bits: OVER_3072_BITS,
      exponent: EXPONENT_OF_64_BITS,
    },
  ])(
    "an RSA key of $what loads and serves its key, and one that names it as another's is refused",
    async ({ bits, exponent }) => {
      const own = rsaPartsOfExponent(bits, exponent);

      expect(loadPrivateKey(pkcs1Pem(own)).publicKeyBlob).toEqual(rsaPublicKeyBlob(own.e, own.n));
      resetHandedOut();
      await expectRefused(pkcs1Pem(rsaParts(bits), { e: own.e }), ANOTHER_KEYS_PART);
    },
  );

  it("this node's OpenSSL signs with an RSA key of 3074 bits whose public exponent has 65 and verifies no signature of it: where it comes to verify one, the refusal of such a key has lost its ground", () => {
    const { n, e, ...own } = rsaPartsOfExponent(OVER_3072_BITS, EXPONENT_OF_65_BITS);
    const key = createPrivateKey(pkcs1Pem({ n, e, ...own }));

    const signature = cryptoSign("sha256", CHALLENGE, key);

    expect(signature).toHaveLength(n.length);
    expect(cryptoVerify("sha256", CHALLENGE, createPublicKey(key), signature)).toBe(false);
  });

  it.each(ED25519_PEMS_WITH_PART)(
    "a PKCS#8 ed25519 key with a public part, $form, that names another key's is refused",
    async ({ pemOf }) => {
      await expectRefused(pemOf(ed25519Parts(), anotherPublicKey()), ANOTHER_KEYS_PART);
    },
  );

  it.each(ED25519_PEMS_WITH_PART)(
    "a PKCS#8 ed25519 key with a public part, $form, that names its seed's loads and serves it",
    ({ pemOf }) => {
      const own = ed25519Parts();

      expect(loadPrivateKey(pemOf(own)).publicKeyBlob).toEqual(ed25519PublicKeyBlob(own.publicKey));
    },
  );

  it.each(ED25519_PEMS_WITHOUT_PART)(
    "a PKCS#8 ed25519 key without a public part, $form, loads and serves its seed's",
    ({ pemOf }) => {
      const own = ed25519Parts();

      expect(loadPrivateKey(pemOf(own)).publicKeyBlob).toEqual(ed25519PublicKeyBlob(own.publicKey));
    },
  );

  it.each([
    { label: "OLD PRIVATE KEY", what: "a label put out of use" },
    { label: "CERTIFICATE", what: "a certificate's label" },
    { label: "PUBLIC KEY", what: "a public key's label" },
  ])(
    "a key under $what, $label, in front of a real one is passed over, node not asked about it, and the real one served",
    ({ label }) => {
      const [renamed, real] = [ed25519Parts(), ed25519Parts()];
      const pemOf = ED25519_FORMS_WITHOUT_PART["as node writes it"];
      const pem = pemOf(renamed).replace(/PRIVATE KEY/g, label) + pemOf(real);

      expect(askedOf(pem)).toEqual({ loads: true, ders: [48], texts: 1 });
      expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ed25519PublicKeyBlob(real.publicKey));
    },
  );

  it("a key of another type than its label's is none, as for node: alone it is refused, and a real key behind it is served", async () => {
    const real = ed25519Parts();
    const realPem = ED25519_FORMS_WITHOUT_PART["as node writes it"](real);
    const relabeled = (pem: string, label: string): string => pem.replace(/PRIVATE KEY/g, label);
    const rsa = generateKeyPairSync("rsa", { modulusLength: 1024, ...PEM_ENCODING }).privateKey;
    const ec = ECDSA_PEM_FORMS["PKCS#8"](ecdsaParts("nistp256"));
    const ed25519 = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

    for (const wrong of [
      relabeled(rsa, "EC PRIVATE KEY"),
      relabeled(ec, "RSA PRIVATE KEY"),
      relabeled(ed25519, "EC PARAMETERS"),
      relabeled(ed25519, "RSA PUBLIC KEY"),
    ]) {
      expect(() => createPrivateKey({ key: Buffer.from(wrong), format: "pem" })).toThrow();
      resetHandedOut();
      await expectRefused(wrong, MALFORMED);
      expect(loadPrivateKey(wrong + realPem).publicKeyBlob).toEqual(
        ed25519PublicKeyBlob(real.publicKey),
      );
    }
  });

  it("under every label the loader takes a key where this node takes it, and goes on to the next one where this node does", () => {
    const real = ed25519Parts();
    const realPem = ED25519_FORMS_WITHOUT_PART["as node writes it"](real);
    const next = createPrivateKey(realPem);
    const nodeGoesOn = (text: string): boolean => {
      const read = createPrivateKey({ key: Buffer.from(text), format: "pem" });
      return read.asymmetricKeyType === "ed25519" && read.equals(next);
    };
    const loaderGoesOn = (text: string): boolean => {
      try {
        return loadPrivateKey(text).publicKeyBlob.equals(ed25519PublicKeyBlob(real.publicKey));
      } catch (err) {
        expect((err as Error).message).toMatch(/unsupported key type/);
        return false;
      }
    };
    // Of an encrypted key's label the loader reads no further than its text.
    const cases = PEM_LABELS.filter((label) => label !== "ENCRYPTED PRIVATE KEY")
      .flatMap((label) => LABELED_KEYS.map(({ form, der }) => ({ label, form, der })))
      .map(({ label, form, der }) => {
        const text = pemOfBytes(label, der) + realPem;
        return { label, form, node: nodeGoesOn(text), loader: loaderGoesOn(text) };
      });

    expect(cases.filter(({ node, loader }) => node !== loader)).toEqual([]);
    expect(new Set(cases.filter(({ node }) => !node).map(({ label }) => label))).toEqual(
      new Set(KEY_LABELS.filter((label) => label !== "ENCRYPTED PRIVATE KEY")),
    );
  });

  it("of two keys the first, of a form node reads from the text and not as DER, is node's and none to the loader's reader: it ends the text, and neither is served", async () => {
    const own = ed25519Parts();
    const pem =
      ed25519PemOfLongVersionTag(own) +
      ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const read = createPublicKey(createPrivateKey({ key: Buffer.from(pem), format: "pem" }));
    expect(read.export({ format: "jwk" }).x).toBe(own.publicKey.toString("base64url"));

    expect(askedOf(pem)).toEqual({ loads: false, ders: [49], texts: 0 });
    resetHandedOut();
    await expectRefused(pem, MALFORMED);
  });

  it.each(["CERTIFICATE", "EC PARAMETERS", "PRIVATE KEY"])(
    "a block of the label %s with a header of more than ten characters ends the text, node asked nothing, a key behind it; one behind the key does not",
    async (label) => {
      const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const headed = pemOfBytes(label, Buffer.alloc(48, 1), "Comment: a block\n\n");

      expect(askedOf(headed + own)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(headed + own, MALFORMED);
      expect(askedOf(own + headed)).toEqual({ loads: true, ders: [48], texts: 1 });
    },
  );

  it("a key encrypted the older way is refused as an encrypted one, node asked nothing, a key behind it too", async () => {
    const encrypted = generateKeyPairSync("rsa", {
      modulusLength: 1024,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: {
        type: "pkcs1",
        format: "pem",
        cipher: "aes-128-cbc",
        passphrase: STORED_PASSPHRASE,
      },
    }).privateKey;
    expect(encrypted).toContain("Proc-Type: 4,ENCRYPTED");

    for (const pem of [
      encrypted,
      encrypted + ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts()),
    ]) {
      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);
      expect(err.message).toContain("stored key is encrypted; re-import it with");
    }
  });

  it.each([
    ...["\0:\n", "\0: x\n", "-:\n", "-----x: y\n"].map((line) => ({
      what: `a line ${JSON.stringify(line)} ahead of its END line`,
      first: (own: Ed25519Parts) =>
        ED25519_FORMS_WITHOUT_PART["as node writes it"](own).replace("-----END", `${line}-----END`),
      read: false,
    })),
    ...Object.entries(ED25519_LONG_FORMS).map(([what, first]) => ({
      what: `${what} in the long form`,
      first,
      read: true,
    })),
  ])(
    "a key with $what: the loader reads it where node does ($read), and the key behind it where not",
    async ({ first, read }) => {
      const [own, behind] = [ed25519Parts(), ed25519Parts()];
      const text = first(own);
      const both = text + ED25519_FORMS_WITHOUT_PART["as node writes it"](behind);
      const node = createPublicKey(createPrivateKey({ key: Buffer.from(both), format: "pem" }));
      const expected = (read ? own : behind).publicKey;
      expect(node.export({ format: "jwk" }).x).toBe(expected.toString("base64url"));

      expect(loadPrivateKey(both).publicKeyBlob).toEqual(ed25519PublicKeyBlob(expected));
      resetHandedOut();
      if (read) expect(loadPrivateKey(text).publicKeyBlob).toEqual(ed25519PublicKeyBlob(expected));
      else await expectRefused(text, MALFORMED);
    },
  );

  it.each([
    { type: "ed25519", pem: () => ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts()) },
    { type: "RSA", pem: () => pkcs1Pem(rsaParts()) },
    { type: "ECDSA", pem: () => ECDSA_PEM_FORMS.SEC1(ecdsaParts("nistp256")) },
  ])(
    "an $type key signs with the key made of its block's DER, never with node's of the text",
    ({ pem }) => {
      vi.mocked(createPrivateKey).mockClear();
      vi.mocked(cryptoSign).mockClear();

      loadPrivateKey(pem()).sign(CHALLENGE, 0);

      const made = vi.mocked(createPrivateKey).mock.results.map(({ value }) => value as unknown);
      expect(imports().map(({ format }) => format)).toEqual(["der", "pem"]);
      const signedWith = vi
        .mocked(cryptoSign)
        .mock.calls.map(([, , key]) => made.indexOf((key as { key?: unknown }).key ?? key));
      expect(new Set(signedWith)).toEqual(new Set([0]));
    },
  );

  it("of two keys the first is served, and node is asked about no second block", () => {
    const first = ed25519Parts();
    const second = ed25519Parts();
    const withPart = ED25519_FORMS_WITH_PART["as RFC 8410 writes it"];
    const firstPem = ED25519_FORMS_WITHOUT_PART["as node writes it"](first);

    for (const behind of [withPart(second), withPart(second, first.publicKey)]) {
      expect(askedOf(firstPem + behind)).toEqual({ loads: true, ders: [48], texts: 1 });
      expect(loadPrivateKey(firstPem + behind).publicKeyBlob).toEqual(
        ed25519PublicKeyBlob(first.publicKey),
      );
    }
  });

  it.each([
    { what: "a curve's name", front: () => EC_PARAMETERS_PEM },
    { what: "explicit parameters", front: () => EXPLICIT_PARAMETERS_PEM },
    { what: "a certificate", front: () => readFileSync(CERTIFICATE, "utf8") },
    { what: "a public key", front: () => generateKeyPairSync("ed25519", PEM_ENCODING).publicKey },
    { what: "an RSA key's public half", front: rsaPublicHalf },
  ])(
    "$what in front of a key is passed over, node not asked about it, and the key loads",
    ({ front }) => {
      const own = ecdsaParts("nistp256");
      const pem = `${front()}\n${ECDSA_PEM_FORMS.SEC1(own)}`;

      expect(askedOf(pem)).toEqual({ loads: true, ders: [121], texts: 1 });
      expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ecdsaPublicKeyBlob("nistp256", own.point));
    },
  );

  it.each(
    CURVES.flatMap((curve) =>
      (Object.keys(EXPLICIT_EC_FORMS) as (keyof typeof EXPLICIT_EC_FORMS)[]).map((form) => ({
        curve,
        form,
      })),
    ),
  )(
    "an ECDSA key whose parameters stand in full is refused and node asked nothing, a sound key behind it or not: $curve, $form",
    async ({ curve, form }) => {
      const pem = EXPLICIT_EC_FORMS[form](ecdsaParts(curve));
      const behind = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

      for (const text of [pem, pem + behind]) {
        expect(askedOf(text)).toEqual({ loads: false, ders: [], texts: 0 });
        resetHandedOut();
        await expectRefused(text, MALFORMED);
      }
    },
  );

  it("a block whose outer length is left open is refused and node asked nothing, seven of it in front of a sound key, or as many as the text's cap takes: two that node would read header by header, and three sound keys", async () => {
    const behind = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const [ec, rsa] = [ecdsaParts("nistp256"), rsaParts()];
    const sound = [
      ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts()),
      ECDSA_PEM_FORMS.SEC1(ec),
      pkcs1Pem(rsa),
    ].map((pem) => {
      const [, label = "", base64 = ""] = /BEGIN ([^-]+)-----([^-]+)/.exec(pem) ?? [];
      return { label, der: Buffer.from(base64, "base64") };
    });

    for (const { label, der } of [...blocksOfManyPieces(ec, rsa), ...sound]) {
      const block = pemOfBytes(label, withOpenOuterLength(der));
      const most = Math.floor((MAX_PEM_TEXT_BYTES - behind.length) / block.length);
      expect(most).toBeGreaterThan(1);
      for (const pem of [block, block.repeat(Math.min(7, most)) + behind]) {
        expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
        resetHandedOut();
        await expectRefused(pem, MALFORMED);
      }
    }
  });

  it("a sound key loads whose attributes nest 64 lengths without end, and one of a length more is refused, the text not asked about, a sound key behind it or not", async () => {
    const own = ecdsaParts("nistp256");
    const { named } = ecParametersOf("nistp256");
    const key = { scalar: own.d, point: own.point, outside: named };
    const derOfDepth = (depth: number): Buffer => openEcPkcs8(key, depth - LEVELS_AROUND_THE_VALUE);
    const [within, over] = [derOfDepth(64), derOfDepth(65)];
    const behind = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const pem = pemOfBytes("PRIVATE KEY", within);

    expect(askedOf(pem)).toEqual({ loads: true, ders: [within.length], texts: 1 });
    expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ecdsaPublicKeyBlob("nistp256", own.point));
    for (const text of [
      pemOfBytes("PRIVATE KEY", over),
      pemOfBytes("PRIVATE KEY", over) + behind,
    ]) {
      expect(createPrivateKey({ key: Buffer.from(text), format: "pem" }).type).toBe("private");
      expect(askedOf(text)).toEqual({ loads: false, ders: [over.length], texts: 0 });
      resetHandedOut();
      await expectRefused(text, MALFORMED);
    }
  });

  it.each(["EC", "SM2"] as const)(
    "a costly EC key whose lengths are left open around a value nested 7000 deep is refused and node asked nothing, a sound key behind it: %s's identifier",
    async (algorithm) => {
      const key = { scalar: Buffer.alloc(600, 0x5a), outside: shortOrderParameters(), algorithm };
      const behind = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const pem = pemOfBytes("PRIVATE KEY", openEcPkcs8(key, 7000)) + behind;

      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    },
  );

  it("an EC key by whose whole scalar node would multiply, at a cost that grows with its length, is refused and node asked nothing, under SM2's identifier in front of a sound key too", async () => {
    const outside = shortOrderParameters();
    const scalar = Buffer.alloc(600, 0x5a);
    const behind = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

    for (const algorithm of ["EC", "SM2"] as const) {
      const pem = pemOfBytes("PRIVATE KEY", ecKeyDer({ scalar, outside, algorithm })) + behind;
      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    }
  });

  /** What node is asked during the load of `pem`: the length of each DER, and how often about the text. */
  function askedOf(pem: string): { loads: boolean; ders: number[]; texts: number } {
    vi.mocked(createPrivateKey).mockClear();
    let loads = true;
    try {
      loadPrivateKey(pem);
    } catch {
      loads = false;
    }
    const ders = imports().filter(({ format }) => format === "der");
    return {
      loads,
      ders: ders.map(({ key }) => (key as Buffer).length),
      texts: imports().length - ders.length,
    };
  }

  const MANY = 2000;
  const SHARED_END = `${"-----BEGIN PRIVATE KEY-----\nAA==\n".repeat(MANY)}-----END PRIVATE KEY-----\n`;

  it("a key in front of or behind many BEGIN lines that share an END line loads, node asked about its 48 bytes and once about the text", () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

    for (const pem of [own + SHARED_END, SHARED_END + own]) {
      expect(askedOf(pem)).toEqual({ loads: true, ders: [48], texts: 1 });
    }
  });

  it("a block with the shape of a key of whose bytes node makes none ends the text: node is asked about it once, about no block behind it and not about the text, however many blocks there are", async () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

    for (const blocks of [1, 7, MANY]) {
      const pem = UNREAD_KEY_PEM.repeat(blocks) + own;
      expect(askedOf(pem)).toEqual({ loads: false, ders: [46], texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    }
  });

  it("node is asked about eight blocks of a text at most: behind seven EC keys under SM2's label, each of which it makes a key of and reads past, a key loads, behind eight it is refused and the text not asked about", async () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const { named: inside } = ecParametersOf("nistp256");
    const der = ecKeyDer({ scalar: ecdsaParts("nistp256").d, inside });
    const passed = pemOfBytes("SM2 PRIVATE KEY", der);
    const asked = (blocks: number): number[] => Array<number>(blocks).fill(der.length);

    expect(askedOf(passed.repeat(7) + own)).toEqual({
      loads: true,
      ders: [...asked(7), 48],
      texts: 1,
    });
    const most = Math.floor((MAX_PEM_TEXT_BYTES - own.length) / passed.length);
    expect(most).toBeGreaterThan(8);
    for (const blocks of [8, most]) {
      const pem = passed.repeat(blocks) + own;
      expect(askedOf(pem)).toEqual({ loads: false, ders: asked(8), texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    }
  });

  it("a block that can be no private key counts among the eight under a private key's label, and under another none does: a key behind seven of the first and twenty of each other loads", async () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const renamed = ["OLD KEY", "EC private key", "PRIVATE KEYS"]
      .map((label) => UNREAD_KEY_PEM.replace(/PRIVATE KEY/g, label))
      .join("");
    const others = (renamed + readFileSync(CERTIFICATE, "utf8")).repeat(20);

    const pem = others + EC_PARAMETERS_PEM.repeat(7) + own;
    expect(askedOf(pem)).toEqual({ loads: true, ders: [48], texts: 1 });
    expect(askedOf(EC_PARAMETERS_PEM + pem)).toEqual({ loads: false, ders: [], texts: 0 });
    resetHandedOut();
    await expectRefused(EC_PARAMETERS_PEM + pem, MALFORMED);
  });

  it.each(["ec PRIVATE KEY", "Dsa PRIVATE KEY", "OLD PRIVATE KEY"])(
    "a block under %s, a label node's older reader takes or one of its end, counts among the eight and is capped as one of the decoder's labels",
    async (label) => {
      const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const block = pemOfBytes(label, Buffer.from("no key at all"));
      const bytes = (length: number): string => pemOfBytes(label, Buffer.alloc(length, 7));
      const read = { loads: true, ders: [48], texts: 1 };

      expect(askedOf(block.repeat(7) + own)).toEqual(read);
      expect(askedOf(bytes(32 * 1024) + own)).toEqual(read);
      for (const pem of [block.repeat(8) + own, bytes(32 * 1024 + 1) + own]) {
        expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
        resetHandedOut();
        await expectRefused(pem, MALFORMED);
      }
    },
  );

  it("nine EC keys under SM2's identifier beside another curve, by each of which node multiplies as it reads the text, are refused and node asked nothing, a sound key behind them or not", async () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const { named: outside } = ecParametersOf("nistp521");
    const { d: scalar } = ecdsaParts("nistp521");
    const nine = pemOfBytes("PRIVATE KEY", ecKeyDer({ scalar, outside, algorithm: "SM2" })).repeat(
      9,
    );

    for (const pem of [nine, nine + own]) {
      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    }
  });

  it("a block of 32 KiB of DER is a key's still, and one a byte longer ends the text, node asked nothing, a key behind it or a small block in front", async () => {
    const own = ed25519Parts();
    const cap = 32 * 1024;
    const over = ed25519PemOfLength(own, cap + 1);
    const small = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

    expect(askedOf(ed25519PemOfLength(own, cap))).toEqual({ loads: true, ders: [cap], texts: 1 });
    for (const pem of [
      over,
      over + small,
      over.replace(/PRIVATE KEY/g, "EC PARAMETERS") + small,
      EC_PARAMETERS_PEM + over,
    ]) {
      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    }
    expect(askedOf(over.replace(/PRIVATE KEY/g, "OLD KEY") + small)).toEqual({
      loads: true,
      ders: [48],
      texts: 1,
    });
    expect(askedOf(small + over)).toEqual({ loads: true, ders: [48], texts: 1 });
  });

  const derOf = (wanted: string): Buffer =>
    LABELED_KEYS.find(({ form }) => form === wanted)?.der as Buffer;
  const [DSA, OLDER_DSA, DH] = [derOf("DSA"), derOf("DSA, older"), derOf("DH")];
  const [X942_DH, SM2_KEY] = [derOf("DH, X9.42"), derOf("SM2, PKCS#8")];
  const SM2_IDENTIFIER = Buffer.from("06082a811ccf5501822d", "hex");
  /** A DSA key's identifier with its length in two bytes, which node reads as it reads the usual one. */
  const DSA_OF_A_LONG_IDENTIFIER = withIdentifier(DSA);

  it.each([
    { what: "a DSA key", label: "PRIVATE KEY", der: DSA },
    { what: "a DSA key", label: "DSA PARAMETERS", der: DSA },
    { what: "a DSA key of six INTEGERs", label: "DSA PRIVATE KEY", der: OLDER_DSA },
    {
      what: "a DSA key with a long identifier",
      label: "DSA PUBLIC KEY",
      der: DSA_OF_A_LONG_IDENTIFIER,
    },
    {
      what: "a DSA key of more than 32 KiB",
      label: "PRIVATE KEY",
      der: pkcs8OfLength(DSA, 33_000),
    },
    { what: "a Diffie-Hellman key", label: "PRIVATE KEY", der: DH },
    { what: "a Diffie-Hellman key", label: "DH PARAMETERS", der: DH },
    { what: "a Diffie-Hellman key of X9.42", label: "X9.42 DH PARAMETERS", der: X942_DH },
    ...["PRIVATE KEY", "SM2 PRIVATE KEY", "SM2 PARAMETERS"].map((label) => ({
      what: "an SM2 key of its own identifier",
      label,
      der: withIdentifier(SM2_KEY, SM2_IDENTIFIER),
    })),
  ])(
    "$what under $label is named unsupported and node asked nothing, about its DER or the text, with a key behind it too",
    async ({ label, der }) => {
      const key = pemOfBytes(label, der);
      expect(createPrivateKey({ key: Buffer.from(key), format: "pem" }).type).toBe("private");

      for (const pem of [
        key,
        key + ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts()),
      ]) {
        expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
        resetHandedOut();
        await expectRefused(pem, "unsupported key type");
      }
    },
  );

  it("a key of each other type node makes is refused in the words node's own name for it gave, node asked nothing", async () => {
    for (const { type, options, says } of UNSERVED_TYPES) {
      const pem = generateKeyPairSync(
        type as "ed25519",
        {
          ...options,
          ...PEM_ENCODING,
        } as never,
      ).privateKey as unknown as string;

      expect([type, askedOf(pem)]).toEqual([type, { loads: false, ders: [], texts: 0 }]);
      resetHandedOut();
      await expectRefused(pem, says);
    }
  });

  it("a DSA key under the older identifier 1.3.14.3.2.12 is named as node names it alone, node asked nothing", async () => {
    const pem = pemOfBytes(
      "PRIVATE KEY",
      withIdentifier(DSA, Buffer.from("06052b0e03020c", "hex")),
    );
    const read = createPrivateKey({ key: Buffer.from(pem), format: "pem" });
    expect(read.asymmetricKeyType).toBe("dsa");

    expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
    await expectRefused(pem, "unsupported key type");
  });

  it.each([
    {
      what: "an RSA key under 2.5.8.1.1",
      label: "PRIVATE KEY",
      der: withIdentifier(derOf("RSA, PKCS#8"), Buffer.from("060455080101", "hex")),
    },
    {
      what: "a P-256 key under SM2's identifier",
      label: "PRIVATE KEY",
      der: withIdentifier(derOf("EC, PKCS#8"), SM2_IDENTIFIER),
    },
    {
      what: "an SM2 key of its own identifier",
      label: "EC PRIVATE KEY",
      der: withIdentifier(SM2_KEY, SM2_IDENTIFIER),
    },
  ])(
    "$what under the label $label, which node takes only where the text holds no other key, is passed over in front of another, node not asked about it, and refused alone, node asked nothing",
    async ({ label, der }) => {
      const pem = pemOfBytes(label, der);
      const behind = ed25519Parts();
      expect(createPrivateKey({ key: Buffer.from(pem), format: "pem" }).type).toBe("private");

      const both = pem + ED25519_FORMS_WITHOUT_PART["as node writes it"](behind);
      expect(askedOf(both)).toEqual({ loads: true, ders: [48], texts: 1 });
      expect(loadPrivateKey(both).publicKeyBlob).toEqual(ed25519PublicKeyBlob(behind.publicKey));
      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    },
  );

  it("a text whose blocks give no key, or a key that is judged out, is refused, node not asked about the text", async () => {
    const own = rsaParts();
    const cases: [string, string][] = [
      [UNREAD_KEY_PEM, MALFORMED],
      [EC_PARAMETERS_PEM, MALFORMED],
      ["a text without a block", MALFORMED],
      [
        ED25519_FORMS_WITH_PART["as RFC 8410 writes it"](ed25519Parts(), anotherPublicKey()),
        ANOTHER_KEYS_PART,
      ],
      [pkcs1Pem(own, { e: ANOTHER_EXPONENT }), ANOTHER_KEYS_PART],
      [pkcs1Pem(rsaParts(1023)), UNDER_THE_MINIMUM],
    ];

    for (const [pem, says] of cases) {
      expect(askedOf(pem)).toMatchObject({ loads: false, texts: 0 });
      resetHandedOut();
      await expectRefused(pem, says);
    }
  });

  it.each([
    { what: "seven DSA keys", label: "EC PRIVATE KEY", der: DSA_OF_A_LONG_IDENTIFIER, blocks: 7 },
    { what: "seven Diffie-Hellman keys", label: "EC PRIVATE KEY", der: DH, blocks: 7 },
    { what: "seven Diffie-Hellman keys", label: "RSA PRIVATE KEY", der: DH, blocks: 7 },
    { what: "seven DSA keys of six INTEGERs", label: "PRIVATE KEY", der: OLDER_DSA, blocks: 7 },
    { what: "seven DSA keys of six INTEGERs", label: "RSA PRIVATE KEY", der: OLDER_DSA, blocks: 7 },
  ])(
    "$what under $label, where node takes none, are passed over, node asked about none of their DER, and the key behind them served; behind one more it is refused, node asked nothing",
    ({ label, der, blocks }) => {
      const own = ed25519Parts();
      const block = pemOfBytes(label, der);
      const pem = block.repeat(blocks) + ED25519_FORMS_WITHOUT_PART["as node writes it"](own);
      expect(askedOf(block + pem)).toEqual({ loads: false, ders: [], texts: 0 });

      expect(askedOf(pem)).toEqual({ loads: true, ders: [48], texts: 1 });
      expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ed25519PublicKeyBlob(own.publicKey));
    },
  );

  it("an encrypted PKCS#8 whose label a NUL hides from the check of its text, or that stands under another one, ends the text where node ends it, node asked nothing", async () => {
    const der = generateKeyPairSync("ed25519").privateKey.export({
      type: "pkcs8",
      format: "der",
      cipher: "aes-256-cbc",
      passphrase: STORED_PASSPHRASE,
    });
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const hidden = pemOfBytes("ENCRYPTED PRIVATE KEY", der).replace("KEY-----", "KEY\0-----");

    for (const encrypted of [hidden, pemOfBytes("PRIVATE KEY", der)]) {
      expect(askedOf(encrypted + own)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(encrypted + own, MALFORMED);
    }
    expect(askedOf(pemOfBytes("EC PRIVATE KEY", der) + own)).toEqual({
      loads: true,
      ders: [48],
      texts: 1,
    });
  });

  it("a key that is not encrypted loads under an encrypted key's label that a NUL hides, as node reads it", () => {
    const own = ed25519Parts();
    const pem = ED25519_FORMS_WITHOUT_PART["as node writes it"](own)
      .replace("BEGIN PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY\0")
      .replace("END PRIVATE KEY", "END ENCRYPTED PRIVATE KEY");

    expect(loadPrivateKey(pem).publicKeyBlob).toEqual(ed25519PublicKeyBlob(own.publicKey));
  });

  it("a block that node gives up on is none, though node reads a key inside its text", () => {
    const own = ed25519Parts();
    const given = "-----BEGIN PRIVATE KEY\0 of a name-----\n\n\n";

    for (const pemOf of [
      ED25519_FORMS_WITHOUT_PART["as node writes it"],
      ED25519_FORMS_WITH_PART["as RFC 8410 writes it"],
    ]) {
      expect(loadPrivateKey(given + pemOf(own)).publicKeyBlob).toEqual(
        ed25519PublicKeyBlob(own.publicKey),
      );
    }
  });

  it.each([
    {
      what: "an empty set of attributes in an indefinite length",
      pemOf: ed25519PemOfEmptyAttributes,
    },
    { what: "its version's tag in the long form", pemOf: ed25519PemOfLongVersionTag },
  ])(
    "a PKCS#8 with $what, which node reads from a text and not as DER, is refused",
    async ({ pemOf }) => {
      const pem = pemOf(ed25519Parts());
      expect(createPrivateKey({ key: Buffer.from(pem), format: "pem" }).type).toBe("private");

      await expectRefused(pem, MALFORMED);
    },
  );

  it("a PKCS#8 whose public part, its key's own, stands in two pieces is refused, though node takes it", async () => {
    const pem = ed25519PemOfPartInPieces(ed25519Parts());
    expect(createPrivateKey({ key: Buffer.from(pem), format: "pem" }).type).toBe("private");

    await expectRefused(pem, MALFORMED);
  });

  it.each([
    {
      name: "ecdsa256_pem",
      how: "as DER alone, of its block's and of the text's, each zero once the key is loaded",
      asked: Array(2).fill([{ type: "pkcs8", format: "der" }]),
    },
    { name: "rsa_pem", how: "never", asked: [] },
  ])("$name: its load has node write its private key $how", ({ name, asked }) => {
    const pem = readFixture(name);

    loadPrivateKey(pem);

    expect(privateExports.mock.calls).toEqual(asked);
    expect(exportedPrivateKeys()).toHaveLength(asked.length);
    expectWiped(pem);
  });

  const RSA_FORMS = Object.entries(RSA_PEM_FORMS).map(([form, pemOf]) => ({ form, pemOf }));

  it.each(
    RSA_FORMS.flatMap((form) => rsaKeysOverTheirModulus().map((made) => ({ ...form, ...made }))),
  )(
    "an RSA key with $what is refused, node asked nothing and no signature made, a sound key behind it or not: $form",
    async ({ pemOf, key }) => {
      const behind = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());

      for (const pem of [pemOf(key), pemOf(key) + behind]) {
        vi.mocked(cryptoSign).mockClear();
        expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
        expect(vi.mocked(cryptoSign)).toHaveBeenCalledTimes(0);
        resetHandedOut();
        await expectRefused(pem, MALFORMED);
      }
    },
  );

  it("an RSA key of 16384 bits with each private number as long as its modulus is refused, node asked nothing and no signature made", async () => {
    const pem = RSA_PEM_FORMS["PKCS#1"](rsaNumbersAsLongAsTheirModulus(rsa16384Parts()));
    vi.mocked(cryptoSign).mockClear();

    expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
    resetHandedOut();
    await expectRefused(pem, MALFORMED);
    expect(vi.mocked(cryptoSign)).toHaveBeenCalledTimes(0);
  });

  it.each(
    RSA_FORMS.flatMap((form) => rsaKeysWithinTheirModulus().map((made) => ({ ...form, ...made }))),
  )("an RSA key, $what, loads and signs verifiably: $form", ({ pemOf, key: numbers, length }) => {
    const key = loadPrivateKey(pemOf(numbers, length));

    expect(key.publicKeyBlob).toEqual(rsaPublicKeyBlob(numbers.e, numbers.n));
    expect(signsVerifiably(key)).toBe(true);
  });

  const SOUND_RSA = rsaKeysWithinTheirModulus()[0]?.key as RsaNumbers;
  const LONG_RSA = rsaKeysOverTheirModulus()[0]?.key as RsaNumbers;

  it.each(
    RSA_FORMS_AT_THE_READERS_LIMIT.flatMap((form) => [
      { ...form, whose: "a sound RSA key", key: SOUND_RSA },
      { ...form, whose: "an RSA key of primes over their modulus", key: LONG_RSA },
    ]),
  )(
    "$whose in $what and one more, which node reads, is refused, node asked nothing and no signature made",
    async ({ pemOf, key }) => {
      const pem = pemOf(key, 1);
      expect(createPrivateKey(pem).asymmetricKeyType).toBe("rsa");
      vi.mocked(cryptoSign).mockClear();

      expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
      expect(vi.mocked(cryptoSign)).toHaveBeenCalledTimes(0);
      resetHandedOut();
      await expectRefused(pem, MALFORMED);
    },
  );

  it.each(RSA_FORMS_AT_THE_READERS_LIMIT)(
    "in $what a sound RSA key loads and signs verifiably, and one of primes over their modulus is refused, node asked nothing",
    ({ pemOf }) => {
      expect(signsVerifiably(loadPrivateKey(pemOf(SOUND_RSA, 0)))).toBe(true);

      expect(askedOf(pemOf(LONG_RSA, 0))).toEqual({ loads: false, ders: [], texts: 0 });
    },
  );

  it.each(["dsa PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "OLD PRIVATE KEY"])(
    "a costly key under %s, a block at which node's decoder ends and a sound key: the text ends at its first block, node asked nothing",
    async (label) => {
      const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const costly = pemOfBytes(label, pkcs8OfLength(DSA, 9000));

      for (const pem of [costly + mlDsaPemOfNoKey() + own, costly + own]) {
        expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
        resetHandedOut();
        await expectRefused(pem, MALFORMED);
      }
    },
  );

  it.each(
    ["EC PRIVATE KEY", "RSA PRIVATE KEY", "dsa PRIVATE KEY", "OLD PRIVATE KEY"].flatMap((label) => [
      { label, type: "DSA", der: () => DSA },
      { label, type: "Diffie-Hellman", der: () => DH },
      { label, type: "X9.42 Diffie-Hellman", der: () => X942_DH },
    ]),
  )(
    "a $type key under $label, which does not admit it, is passed over at 1152 bytes of DER and ends the text at a byte more",
    async ({ label, der }) => {
      const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const block = (length: number): string => pemOfBytes(label, pkcs8OfLength(der(), length));

      expect(askedOf(block(1152) + own)).toEqual({ loads: true, ders: [48], texts: 1 });
      expect(askedOf(block(1153) + own)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(block(1153) + own, MALFORMED);
    },
  );

  it.each(
    ["PRIVATE KEY", "RSA PRIVATE KEY", "OLD PRIVATE KEY"].flatMap((label) =>
      unlistedPkcs8Keys().map((key) => ({ label, ...key })),
    ),
  )(
    "a PKCS#8 of $what under $label is passed over at 1152 bytes of DER in front of a key, and at a byte more ends the text, node asked nothing; behind the key it is not read",
    async ({ label, der }) => {
      const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const block = (length: number): string => pemOfBytes(label, pkcs8OfLength(der, length));
      const read = { loads: true, ders: [48], texts: 1 };

      expect(askedOf(block(1152) + own)).toEqual(read);
      expect(askedOf(own + block(1153))).toEqual(read);
      expect(askedOf(block(1153) + own)).toEqual({ loads: false, ders: [], texts: 0 });
      resetHandedOut();
      await expectRefused(block(1153) + own, MALFORMED);
    },
  );

  it("a block that begins as a PKCS#8 of an unknown algorithm of an open length is held as one, though no key's string stands behind: passed over at 1152 bytes of DER in front of a key, and at a byte more it ends the text, node asked nothing", async () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const block = (bytes: number): string =>
      pemOfBytes("PRIVATE KEY", openAlgorithmWithoutKey(bytes));

    expect(askedOf(block(1152) + own)).toEqual({ loads: true, ders: [48], texts: 1 });
    expect(askedOf(block(1153) + own)).toEqual({ loads: false, ders: [], texts: 0 });
    resetHandedOut();
    await expectRefused(block(1153) + own, MALFORMED);
  });

  it.each(["RSA PRIVATE KEY", "DSA PRIVATE KEY", "rsa PRIVATE KEY", "ec PRIVATE KEY"])(
    "an EC key by whose whole scalar node would multiply ends the text under %s too; on its curve's name it is passed over",
    async (label) => {
      const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
      const scalar = Buffer.alloc(31_000, 0x55);
      const { named } = ecParametersOf("nistp256");

      for (const der of [
        ecKeyDer({ scalar, inside: shortOrderParameters() }),
        ecKeyDer({ scalar, outside: shortOrderParameters() }),
        ecKeyDer({ scalar, outside: shortOrderParameters(), algorithm: "SM2" }),
      ]) {
        const pem = pemOfBytes(label, der) + own;
        expect(askedOf(pem)).toEqual({ loads: false, ders: [], texts: 0 });
        resetHandedOut();
        await expectRefused(pem, MALFORMED);
      }
      const onItsName = ecKeyDer({ scalar: ecdsaParts("nistp256").d, inside: named });
      expect(askedOf(pemOfBytes(label, onItsName) + own)).toEqual({
        loads: true,
        ders: [48],
        texts: 1,
      });
    },
  );

  it("the text node reads ends with the block of the key that is served: what stands behind it reaches no reader of node's", () => {
    const own = ED25519_FORMS_WITHOUT_PART["as node writes it"](ed25519Parts());
    const upToKey = `a line\n${readFileSync(CERTIFICATE, "utf8")}${own}`;
    const behind = pemOfBytes("DSA PRIVATE KEY", pkcs8OfLength(DSA, 30_000)) + own;
    const texts: boolean[] = [];
    const real = vi.mocked(createPrivateKey).getMockImplementation() as typeof createPrivateKey;
    vi.mocked(createPrivateKey).mockImplementation((input) => {
      const { key, format } = input as { key: Buffer; format: string };
      if (format === "pem") texts.push(key.toString("latin1") === NO_KEY_BLOCK + upToKey);
      return real(input);
    });
    try {
      loadPrivateKey(upToKey + behind);
    } finally {
      vi.mocked(createPrivateKey).mockImplementation(real);
    }

    expect(texts).toEqual([true]);
  });
});

describe("the coefficient and the public exponent of an RSA key in an OpenSSH container", () => {
  /** The prime 2^89 − 1. */
  const SHORT_PRIVATE_EXPONENT = 2n ** 89n - 1n;
  /** A sound key whose public exponent is as long as its modulus. */
  function rsaPartsOfLongExponent(bits: number): RsaParts {
    const own = rsaPartsOfExponent(bits, SHORT_PRIVATE_EXPONENT);
    return { ...own, e: own.d, d: own.e };
  }

  beforeEach(() => {
    vi.mocked(createPrivateKey).mockClear();
    resetHandedOut();
  });

  it.each([
    { what: "another key's coefficient", of: () => rsaParts(1024).iqmp },
    { what: "a coefficient of zero", of: () => Buffer.alloc(1) },
    {
      what: "its own coefficient written a byte longer than its first prime",
      of: ({ p, iqmp }: RsaParts) => longerThan(8 * p.length, iqmp, numberOf(p)),
    },
    {
      what: "a coefficient longer than its modulus",
      of: ({ n }: RsaParts) => Buffer.concat([Buffer.from([1]), randomBytes(n.length)]),
    },
  ])(
    "a key whose container names $what loads and signs verifiably, node handed the coefficient of its primes, the container and its private copies zero",
    ({ of }) => {
      const own = rsaParts(1024);

      const key = loadPrivateKey(rsaContainer({ ...own, iqmp: of(own) }));

      const [{ key: jwk }] = imports() as [{ key: { qi: string } }];
      expect(numberOf(Buffer.from(jwk.qi, "base64url")) === numberOf(own.iqmp)).toBe(true);
      expect(signsVerifiably(key)).toBe(true);
      expect(handedOut().map(allZero)).toEqual([true, true, true, true]);
    },
  );

  it("a key whose two primes are one number, of which no coefficient can be worked out, loads and signs verifiably", () => {
    const own = rsaPartsOfOnePrimeTwice();

    expect(signsVerifiably(loadPrivateKey(rsaContainer(own)))).toBe(true);
  });

  it.each([
    {
      what: "3074 bits whose public exponent is as long",
      make: () => rsaPartsOfLongExponent(OVER_3072_BITS),
      says: "unsupported RSA key: its public exponent is over 64 bits on a modulus over 3072 bits",
    },
    {
      what: "3074 bits whose public exponent has 65",
      make: () => rsaPartsOfExponent(OVER_3072_BITS, EXPONENT_OF_65_BITS),
      says: "unsupported RSA key: its public exponent is over 64 bits on a modulus over 3072 bits",
    },
    {
      what: "1024 bits whose public exponent is longer",
      make: () => withLongerExponent(rsaParts(1024)),
      says: "unsupported or malformed private key",
    },
    {
      what: "1023 bits whose public exponent is longer",
      make: () => withLongerExponent(rsaParts(1023)),
      says: "unsupported RSA key: its modulus is under 1024 bits",
    },
  ])(
    "a key of $what is refused in the words a PEM key has, before any import, in a container and as PEM",
    async ({ make, says }) => {
      const own = make();
      const refusal = async (pem: string): Promise<VaultError> => {
        const err = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);
        expect(err.message).toBe(`Ephemeral ssh-agent failed: ${says}`);
        return err;
      };

      expect(recordOf(await refusal(rsaContainer(own)))).toBeDefined();
      expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
      expect(handedOut().map(allZero)).toEqual([true, true, true]);
      await refusal(pkcs1Pem(own));
    },
  );

  it.each([
    {
      what: "2048 bits whose public exponent is as long",
      make: () => rsaPartsOfLongExponent(2048),
    },
    {
      what: "3074 bits whose public exponent has 64",
      make: () => rsaPartsOfExponent(OVER_3072_BITS, EXPONENT_OF_64_BITS),
    },
  ])("a key of $what loads and signs verifiably, in a container and as PEM", ({ make }) => {
    const own = make();

    for (const pem of [rsaContainer(own), pkcs1Pem(own)]) {
      const key = loadPrivateKey(pem);
      expect(key.publicKeyBlob).toEqual(rsaPublicKeyBlob(own.e, own.n));
      expect(signsVerifiably(key)).toBe(true);
    }
  });

  function withLongerExponent(own: RsaParts): RsaParts {
    return { ...own, e: longerThan(8 * own.n.length, own.e, rsaExponentsModulus(own)) };
  }
});
