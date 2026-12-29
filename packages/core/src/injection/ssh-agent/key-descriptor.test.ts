import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keyAlgorithmLabel, keyClassOf } from "@harpoc/shared";
import type { KeyClass, PublicKeyDescriptor } from "@harpoc/shared";
import { allZero, ecKeyOfScalar, longScalarKey, watchKeyDetails } from "@harpoc/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handedOut, resetHandedOut } from "../../__fixtures__/plaintext-recorder.js";
import { fixturePublicBlob, readSshFixture } from "../__fixtures__/agent-client.js";
import {
  EXAMPLE_P384_PUBLIC_BLOB,
  EXAMPLE_PUBLIC_BLOB,
} from "../__fixtures__/composite-vectors.js";
import {
  compositeContainer,
  compositeParts,
  ecdsaContainer,
  ecdsaParts,
  rsaParts,
} from "../__fixtures__/openssh-containers.js";
import { EXPLICIT_PARAMETERS_PEM, pkcs1Pem, rsa16384Parts } from "../__fixtures__/pem-keys.js";
import { SK_ECDSA_KEY, SK_KEY } from "../__fixtures__/ssh-public-keys.js";
import { sshPrivateKeyDescriptor, sshPublicKeyDescriptor } from "./key-descriptor.js";
import { loadPrivateKey } from "./key-loader.js";
import {
  ecdsaPublicKeyBlob,
  ed25519PublicKeyBlob,
  rsaPublicKeyBlob,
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
    createPublicKey: vi.fn(actual.createPublicKey),
  };
});

afterEach(() => {
  resetHandedOut();
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "__fixtures__", "certs");
const readCertFixture = (name: string): string => readFileSync(join(CERTS, name), "utf8");

const EXPONENT = Buffer.from([1, 0, 1]);
const UNCOMPRESSED = Buffer.from([0x04]);

/** A modulus of `bits` bits, its top bit and its last one set. */
function modulusOf(bits: number): Buffer {
  const modulus = Buffer.alloc(Math.ceil(bits / 8), 0x5a);
  modulus[0] = 1 << ((bits - 1) % 8);
  modulus[modulus.length - 1] = 0x5b;
  return modulus;
}

/** The line a key is shown by. */
const shown = (key: PublicKeyDescriptor | null): string | null =>
  key === null ? null : `${keyAlgorithmLabel(key)} (${keyClassOf(key)})`;

/** The answer, and how often node was asked for a key on the way to it. */
function described(blob: Uint8Array): { key: PublicKeyDescriptor | null; asked: number } {
  vi.mocked(createPrivateKey).mockClear();
  vi.mocked(createPublicKey).mockClear();
  const key = sshPublicKeyDescriptor(blob);
  const asked =
    vi.mocked(createPrivateKey).mock.calls.length + vi.mocked(createPublicKey).mock.calls.length;
  return { key, asked };
}

const UNREAD = { key: null, asked: 0 };

const FIXTURE_KEYS: [string, PublicKeyDescriptor, string, KeyClass][] = [
  ["ed25519_openssh", { type: "ed25519" }, "Ed25519", "flagged"],
  ["ecdsa256_openssh", { type: "ec", curve: "nistp256" }, "EC P-256", "flagged"],
  ["ecdsa384_openssh", { type: "ec", curve: "nistp384" }, "EC P-384", "classical"],
  ["ecdsa521_openssh", { type: "ec", curve: "nistp521" }, "EC P-521", "classical"],
  ["rsa_openssh", { type: "rsa", bits: 2048 }, "RSA 2048", "flagged"],
  [
    "mldsa44_ed25519_openssh",
    { type: "ssh-mldsa44-ed25519" },
    "ML-DSA-44 + Ed25519",
    "post-quantum",
  ],
];

/** A blob of each type the descriptor names. */
const NAMED_BLOBS: [string, Buffer][] = [
  ...FIXTURE_KEYS.map(([name]): [string, Buffer] => [name, fixturePublicBlob(name)]),
  ["ssh-mldsa87-p384", EXAMPLE_P384_PUBLIC_BLOB],
];

describe("sshPublicKeyDescriptor", () => {
  it.each(FIXTURE_KEYS)(
    "the public key of %s is described by its bytes alone",
    (name, descriptor, label, keyClass) => {
      const answer = described(fixturePublicBlob(name));
      expect(answer).toEqual({ key: descriptor, asked: 0 });
      expect(shown(answer.key)).toBe(`${label} (${keyClass})`);
    },
  );

  it("the draft's example key of the type ssh-mldsa87-p384 is ML-DSA-87 + EC P-384, post-quantum, and its other one ML-DSA-44 + Ed25519", () => {
    const answer = described(EXAMPLE_P384_PUBLIC_BLOB);
    expect(answer).toEqual({ key: { type: "ssh-mldsa87-p384" }, asked: 0 });
    expect(shown(answer.key)).toBe("ML-DSA-87 + EC P-384 (post-quantum)");
    expect(described(EXAMPLE_PUBLIC_BLOB).key).toEqual({ type: "ssh-mldsa44-ed25519" });
  });

  it.each([
    [1023, "RSA 1023 (flagged)"],
    [2048, "RSA 2048 (flagged)"],
    [3071, "RSA 3071 (flagged)"],
    [3072, "RSA 3072 (classical)"],
    [3073, "RSA 3073 (classical)"],
    [16384, "RSA 16384 (classical)"],
  ])("an RSA key has the bits of its modulus: %i", (bits, line) => {
    const answer = described(rsaPublicKeyBlob(EXPONENT, modulusOf(bits)));
    expect(answer).toEqual({ key: { type: "rsa", bits }, asked: 0 });
    expect(shown(answer.key)).toBe(line);
  });

  it("a blob is read where it stands in a larger buffer, and as a Uint8Array that is no Buffer", () => {
    const blob = fixturePublicBlob("ecdsa384_openssh");
    const within = new Uint8Array(blob.length + 16).fill(0xff);
    within.set(blob, 8);
    expect(described(within.subarray(8, 8 + blob.length)).key).toEqual({
      type: "ec",
      curve: "nistp384",
    });
  });

  it.each([
    ["a FIDO Ed25519 key", Buffer.from(SK_KEY.split(" ")[1] as string, "base64")],
    ["a FIDO ECDSA key", Buffer.from(SK_ECDSA_KEY.split(" ")[1] as string, "base64")],
    [
      "an Ed25519 key's certificate",
      Buffer.concat([
        writeString("ssh-ed25519-cert-v01@openssh.com"),
        writeString(Buffer.alloc(32)),
        writeString(Buffer.alloc(32)),
      ]),
    ],
    [
      "a hybrid key's certificate",
      Buffer.concat([
        writeString("ssh-mldsa44-ed25519-cert"),
        writeString(Buffer.alloc(32)),
        writeString(Buffer.alloc(1344)),
      ]),
    ],
    [
      "an Ed25519 key whose type ends in a NUL",
      Buffer.concat([writeString("ssh-ed25519\0"), writeString(Buffer.alloc(32))]),
    ],
    ["an ECDSA key on another curve", ecdsaPublicKeyBlob("1.3.132.0.10", Buffer.alloc(65, 4))],
    ["a type of another name", Buffer.concat([writeString("constructor"), writeString("a")])],
    ["no bytes at all", Buffer.alloc(0)],
  ])("%s has no descriptor, node asked nothing", (_label, blob) => {
    expect(described(blob)).toEqual(UNREAD);
  });

  it.each(NAMED_BLOBS)(
    "%s cut at any byte, or with a byte behind it, has no descriptor, node asked nothing",
    (_name, blob) => {
      const wrong = [
        ...Array.from({ length: blob.length }, (_, length) => blob.subarray(0, length)),
        Buffer.concat([blob, Buffer.from([0])]),
      ];
      const read = wrong.filter((bytes) => {
        const { key, asked } = described(bytes);
        return key !== null || asked !== 0;
      });
      expect(read.map((bytes) => bytes.length)).toEqual([]);
      expect(described(blob).key).not.toBeNull();
    },
  );

  const p384Hybrid = (publicPart: Buffer): Buffer =>
    Buffer.concat([writeString("ssh-mldsa87-p384"), writeString(publicPart)]);
  const mlDsa87 = Buffer.alloc(2592, 9);
  const point = (bytes: number): Buffer => Buffer.concat([UNCOMPRESSED, Buffer.alloc(bytes, 9)]);

  it.each([
    ["an Ed25519 key of 31 bytes", ed25519PublicKeyBlob(Buffer.alloc(31, 9))],
    ["an Ed25519 key of 33 bytes", ed25519PublicKeyBlob(Buffer.alloc(33, 9))],
    ["a P-256 point a byte short", ecdsaPublicKeyBlob("nistp256", point(63))],
    ["a P-256 point a byte long", ecdsaPublicKeyBlob("nistp256", point(65))],
    ["a P-521 key with P-384's point", ecdsaPublicKeyBlob("nistp521", point(96))],
    [
      "a compressed point",
      ecdsaPublicKeyBlob("nistp256", Buffer.concat([Buffer.from([0x02]), Buffer.alloc(32, 9)])),
    ],
    [
      "a point of the right length in another form",
      ecdsaPublicKeyBlob("nistp256", Buffer.alloc(65, 6)),
    ],
    [
      "an ECDSA key whose type names another curve than its curve field",
      Buffer.concat([
        writeString("ecdsa-sha2-nistp384"),
        writeString("nistp256"),
        writeString(point(64)),
      ]),
    ],
    [
      "a hybrid key a byte short",
      Buffer.concat([writeString("ssh-mldsa44-ed25519"), writeString(Buffer.alloc(1343, 9))]),
    ],
    [
      "a hybrid key a byte long",
      Buffer.concat([writeString("ssh-mldsa44-ed25519"), writeString(Buffer.alloc(1345, 9))]),
    ],
    [
      "an ssh-mldsa87-p384 key a byte short in its ML-DSA-87 half",
      p384Hybrid(Buffer.concat([mlDsa87.subarray(1), writeString(point(96))])),
    ],
    [
      "one whose point is a byte short",
      p384Hybrid(Buffer.concat([mlDsa87, writeString(point(95))])),
    ],
    [
      "one whose point is a byte long",
      p384Hybrid(Buffer.concat([mlDsa87, writeString(point(97))])),
    ],
    [
      "one whose point has no length in front",
      p384Hybrid(Buffer.concat([mlDsa87, point(96), Buffer.alloc(4)])),
    ],
    [
      "one whose point is in another form",
      p384Hybrid(Buffer.concat([mlDsa87, writeString(Buffer.alloc(97, 6))])),
    ],
    [
      "one with bytes behind its point",
      p384Hybrid(Buffer.concat([mlDsa87, writeString(point(96)), Buffer.alloc(1)])),
    ],
    [
      "an RSA key of a negative modulus",
      Buffer.concat([
        writeString("ssh-rsa"),
        writeString(EXPONENT),
        writeString(Buffer.alloc(256, 0xa5)),
      ]),
    ],
    [
      "an RSA key of an empty modulus",
      Buffer.concat([writeString("ssh-rsa"), writeString(EXPONENT), writeString("")]),
    ],
    [
      "an RSA key of a modulus of zero bytes",
      Buffer.concat([
        writeString("ssh-rsa"),
        writeString(EXPONENT),
        writeString(Buffer.alloc(256)),
      ]),
    ],
    ["an RSA key of 16385 bits", rsaPublicKeyBlob(EXPONENT, modulusOf(16_385))],
    ["an RSA key of an exponent over 16384 bits", rsaPublicKeyBlob(modulusOf(16_385), EXPONENT)],
  ])("%s has no descriptor, node asked nothing", (_label, blob) => {
    expect(described(blob)).toEqual(UNREAD);
  });
});

const CERTIFICATE_PEM = readCertFixture("ec-cert.pem");

const pkcs8Pem = (pair: { privateKey: { export(o: object): string | Buffer } }): string =>
  pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string;

/** What node is asked on the way: the form of each private key it reads, how many public ones it makes, how often a key's details. */
function askedAt(run: () => unknown): {
  privateKeys: unknown[];
  publicKeys: number;
  details: number;
} {
  vi.mocked(createPrivateKey).mockClear();
  vi.mocked(createPublicKey).mockClear();
  const details = watchKeyDetails();
  try {
    run();
    return {
      privateKeys: vi
        .mocked(createPrivateKey)
        .mock.calls.map(([key]) => (key as { format?: string }).format),
      publicKeys: vi.mocked(createPublicKey).mock.calls.length,
      details: details.mock.calls.length,
    };
  } finally {
    details.mockRestore();
  }
}

describe("sshPrivateKeyDescriptor", () => {
  it.each([
    ["ed25519_openssh", "Ed25519 (flagged)"],
    ["ecdsa256_openssh", "EC P-256 (flagged)"],
    ["ecdsa256_pem", "EC P-256 (flagged)"],
    ["ecdsa384_openssh", "EC P-384 (classical)"],
    ["ecdsa521_openssh", "EC P-521 (classical)"],
    ["rsa_openssh", "RSA 2048 (flagged)"],
    ["rsa_pem", "RSA 2048 (flagged)"],
    ["mldsa44_ed25519_openssh", "ML-DSA-44 + Ed25519 (post-quantum)"],
  ])("a key ssh-keygen wrote is described from its text: %s", (name, line) => {
    expect(shown(sshPrivateKeyDescriptor(readSshFixture(name)))).toBe(line);
  });

  it.each([
    ["Ed25519 (flagged)", pkcs8Pem(generateKeyPairSync("ed25519"))],
    ["EC P-384 (classical)", pkcs8Pem(generateKeyPairSync("ec", { namedCurve: "P-384" }))],
    ["RSA 3072 (classical)", pkcs8Pem(generateKeyPairSync("rsa", { modulusLength: 3072 }))],
    ["RSA 16384 (classical)", pkcs1Pem(rsa16384Parts())],
  ])("a key node or OpenSSL wrote is described from its text: %s", (line, text) => {
    expect(shown(sshPrivateKeyDescriptor(text))).toBe(line);
  });

  it.each([
    ["ecdsa256_pem", readSshFixture("ecdsa256_pem")],
    ["rsa_pem", readSshFixture("rsa_pem")],
    ["an Ed25519 key in PKCS#8", pkcs8Pem(generateKeyPairSync("ed25519"))],
  ])(
    "node reads a PEM text once, behind the one block it is asked about, and is asked nothing more than at the key's load: %s",
    (_label, text) => {
      const atTheLoad = askedAt(() => loadPrivateKey(text));
      expect(atTheLoad.privateKeys).toEqual(["der", "pem"]);
      expect(askedAt(() => sshPrivateKeyDescriptor(text))).toEqual(atTheLoad);
    },
  );

  it("a text is described by the key the loader takes from it: behind white space, and of a container in front of a PEM key", () => {
    const pem = readSshFixture("rsa_pem");
    expect(shown(sshPrivateKeyDescriptor(`\n  ${pem}`))).toBe("RSA 2048 (flagged)");
    expect(shown(sshPrivateKeyDescriptor(`${readSshFixture("ecdsa384_openssh")}\n${pem}`))).toBe(
      "EC P-384 (classical)",
    );
  });

  const own = rsaParts();
  const p256 = pkcs8Pem(generateKeyPairSync("ec", { namedCurve: "P-256" }));

  it.each([
    ["an encrypted container", readSshFixture("ed25519_enc")],
    [
      "an encrypted PKCS#8",
      generateKeyPairSync("ed25519").privateKey.export({
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: "a passphrase",
      }) as string,
    ],
    ["a plain value", "a value that is no key"],
    ["no text at all", ""],
    ["a certificate", CERTIFICATE_PEM],
    [
      "a public key",
      generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }) as string,
    ],
    ["a truncated container", readSshFixture("ed25519_openssh").slice(0, 200)],
    [
      "a hybrid container that names another key",
      compositeContainer(compositeParts(), { publicSection: compositeParts().publicPart }),
    ],
    [
      "an EC container that names another key",
      ecdsaContainer(ecdsaParts("nistp256"), { publicSection: ecdsaParts("nistp256").point }),
    ],
    ["an EC key whose parameters stand in full", EXPLICIT_PARAMETERS_PEM],
    ["an EC key of a scalar of zero", ecKeyOfScalar(p256, (scalar) => Buffer.alloc(scalar.length))],
    ["an ML-DSA-65 key, which is no SSH key", readCertFixture("ml-dsa-65-key-seed.pem")],
    ["an X25519 key", pkcs8Pem(generateKeyPairSync("x25519"))],
    ["an EC key on secp256k1", pkcs8Pem(generateKeyPairSync("ec", { namedCurve: "secp256k1" }))],
    ["an RSA key under 1024 bits", pkcs8Pem(generateKeyPairSync("rsa", { modulusLength: 1023 }))],
    ["an RSA key that names another modulus", pkcs1Pem(own, { n: rsaParts().n })],
    [
      "a PEM key in front of a container",
      `${readSshFixture("rsa_pem")}\n${readSshFixture("ed25519_openssh")}`,
    ],
  ])("a text the loader takes no key from has no descriptor: %s", (_label, text) => {
    expect(sshPrivateKeyDescriptor(text)).toBeNull();
  });

  // Node 24.19.0 ends the process where such a key is asked for its details.
  it.each([
    ["PKCS#8", longScalarKey(p256)],
    ["SEC1", longScalarKey(p256, "SEC1")],
  ])(
    "an EC key of a scalar longer than its curve, in %s, has no descriptor, its details not asked",
    (_label, text) => {
      const details = watchKeyDetails();
      try {
        expect(sshPrivateKeyDescriptor(text)).toBeNull();
        expect(details).toHaveBeenCalledTimes(0);
      } finally {
        details.mockRestore();
      }
    },
  );

  it.each(["ed25519_openssh", "ecdsa256_openssh", "rsa_openssh", "mldsa44_ed25519_openssh"])(
    "nothing it decoded of a container is left: %s",
    (name) => {
      sshPrivateKeyDescriptor(readSshFixture(name));
      const decoded = handedOut();
      expect(decoded.length).toBeGreaterThan(0);
      expect(decoded.every(allZero)).toBe(true);
    },
  );

  it.each(["ecdsa256_pem", "rsa_pem"])(
    "nothing it decoded of a PEM key is left, and no copy of the text is made that it does not zero: %s",
    (name) => {
      const text = readSshFixture(name);
      const line = text.split(/\r?\n/)[1] as string;
      const from = vi.spyOn(Buffer, "from");
      let copies: number;
      try {
        sshPrivateKeyDescriptor(text);
        copies = from.mock.calls.filter(
          ([value]) => typeof value === "string" && value.includes(line),
        ).length;
      } finally {
        from.mockRestore();
      }
      const decoded = handedOut();
      expect(decoded.length).toBeGreaterThan(0);
      expect(decoded.every(allZero)).toBe(true);
      expect(copies).toBe(0);
    },
  );
});
