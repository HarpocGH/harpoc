import {
  createPrivateKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ErrorCode, recordOf } from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handedOut, resetHandedOut } from "../../__fixtures__/plaintext-recorder.js";
import { loadPrivateKey, opensshKeyCipher } from "./key-loader.js";
import {
  SshReader,
  ed25519PublicKeyBlob,
  writeMpint,
  writeString,
  writeUint32,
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
const NISTP256_POINT = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 7)]);

function armor(body: Buffer): string {
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString("base64")}\n-----END OPENSSH PRIVATE KEY-----`;
}

/** An unencrypted one-key `openssh-key-v1` container whose private section holds `fields` after its check pair. */
function container(...fields: Buffer[]): string {
  return containerWithPublic(Buffer.alloc(0), ...fields);
}

/** {@link container} whose public section holds `publicBlob`. */
function containerWithPublic(publicBlob: Buffer, ...fields: Buffer[]): string {
  const priv = Buffer.concat([writeUint32(7), writeUint32(7), ...fields, writeString("comment")]);
  return armor(
    Buffer.concat([
      Buffer.from("openssh-key-v1\0", "binary"),
      writeString("none"),
      writeString("none"),
      writeString(""),
      writeUint32(1),
      writeString(publicBlob),
      writeString(priv),
    ]),
  );
}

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
    const pem = container(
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
