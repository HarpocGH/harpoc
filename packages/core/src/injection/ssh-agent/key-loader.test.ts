import {
  createECDH,
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ErrorCode, recordOf } from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handedOut, resetHandedOut } from "../../__fixtures__/plaintext-recorder.js";
import {
  armor,
  container,
  containerWithPublic,
  CURVES,
  ecdsaContainer,
  ecdsaParts,
  NISTP256_POINT,
  rsaContainer,
  rsaParts,
} from "../__fixtures__/openssh-containers.js";
import type {
  EcdsaParts,
  EcdsaSwap,
  RsaParts,
  RsaSwap,
} from "../__fixtures__/openssh-containers.js";
import { loadPrivateKey, opensshKeyCipher } from "./key-loader.js";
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
  return { ...actual, createPrivateKey: vi.fn(actual.createPrivateKey) };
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
    expect(err.message).toContain("encrypted private keys are not supported");
    expect(err.message).toContain("ssh-keygen -p -f <keyfile> -m PKCS8");
    expect(err.message).toContain("secret set --from-file");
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
    { name: "rsa_openssh", copies: 2 },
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
 * section's public field name its public key, `publicSection` or `publicField` in their place where
 * given, and whose private field holds its seed and public key, cut to `privateBytes` where given.
 */
function ed25519Container(
  options: { privateBytes?: number; publicSection?: Buffer; publicField?: Buffer } = {},
): {
  pem: string;
  seed: Buffer;
  publicKey: Buffer;
} {
  const jwk = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
  const seed = Buffer.from(jwk.d as string, "base64url");
  const publicKey = Buffer.from(jwk.x as string, "base64url");
  const field = Buffer.concat([seed, publicKey]);
  const pem = containerWithPublic(
    ed25519PublicKeyBlob(options.publicSection ?? publicKey),
    writeString("ssh-ed25519"),
    writeString(options.publicField ?? publicKey),
    writeString(
      options.privateBytes === undefined ? field : field.subarray(0, options.privateBytes),
    ),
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
    { what: "a PKCS#1 RSA PEM", pem: () => readFixture("rsa_pem") },
    { what: "a SEC1 EC PEM", pem: () => readFixture("ecdsa256_pem") },
    {
      what: "a PKCS#8 ed25519 PEM",
      pem: () => generateKeyPairSync("ed25519", PEM_ENCODING).privateKey,
    },
  ])(
    "$what: no Buffer.from during its load takes the PEM's text, and node is handed its bytes in a buffer of the loader's own, zero once the key is loaded",
    ({ pem: make }) => {
      const pem = make();

      const calls = bufferFromCalls(() => loadPrivateKey(pem));

      const pemText = calls.filter(
        ({ args }) => typeof args[0] === "string" && args[0].includes("PRIVATE KEY"),
      );
      expect(pemText.map(({ args }) => (args[0] as string).length)).toEqual([]);
      const handed = handedOut();
      expect(handed.map((bytes) => bytes.length)).toEqual([Buffer.byteLength(pem.trim())]);
      expect(imports().map((input) => [input.key === handed[0], input.format])).toEqual([
        [true, "pem"],
      ]);
      expect(handed.map(allZero)).toEqual([true]);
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
    order: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  },
  nistp384: {
    node: "secp384r1",
    bytes: 48,
    order:
      0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  },
  nistp521: {
    node: "secp521r1",
    bytes: 66,
    order:
      0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
  },
} as const;

function atLength(value: bigint, bytes: number): Buffer {
  return Buffer.from(value.toString(16).padStart(bytes * 2, "0"), "hex");
}

/** An ECDSA key of a scalar no longer than 17 bytes, its scalar written with the curve's order added: still at the curve's length, and of the same point. */
function scalarPlusOrderKey(curve: (typeof CURVES)[number]): EcdsaParts {
  const { node, bytes, order } = CURVE_FACTS[curve];
  const scalar = BigInt(`0x${randomBytes(16).toString("hex")}`) + 1n;
  const ecdh = createECDH(node);
  ecdh.setPrivateKey(atLength(scalar, bytes));
  return { curve, point: ecdh.getPublicKey(), d: atLength(scalar + order, bytes) };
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
    "an ECDSA %s key whose scalar has a byte in front of its curve's length still loads and serves the key of the scalar's last bytes",
    (curve) => {
      const own = ecdsaParts(curve);
      const longer = Buffer.concat([Buffer.from([0x01]), own.d]);

      const key = loadPrivateKey(ecdsaContainer({ ...own, d: longer }));

      expect(key.publicKeyBlob).toEqual(ecdsaPublicKeyBlob(curve, own.point));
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

  it("every ssh-keygen fixture that is not encrypted, seven of them, still loads and serves the key of its .pub", () => {
    expect(UNENCRYPTED_FIXTURES).toHaveLength(7);
    for (const name of UNENCRYPTED_FIXTURES) {
      expect(loadPrivateKey(readFixture(name)).publicKeyBlob, name).toEqual(pubBlob(name));
    }
  });
});
