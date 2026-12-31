import { createHash, createPublicKey } from "node:crypto";
import type { PublicKeyDescriptor } from "@harpoc/shared";
import { describe, expect, it, vi } from "vitest";
import { hostKeyBinding } from "../__fixtures__/agent-client.js";
import {
  EXAMPLE_P384_PUBLIC_BLOB,
  EXAMPLE_PUBLIC_BLOB,
  EXAMPLE_SIGNATURE_BLOB,
  EXAMPLE_TEXT,
} from "../__fixtures__/composite-vectors.js";
import { SK_ECDSA_KEY, SK_KEY } from "../__fixtures__/ssh-public-keys.js";
import { compositePublicKeyBlob } from "./composite-key.js";
import { sshPublicKeyDescriptor } from "./key-descriptor.js";
import { verifyHostKeySignature } from "./session-bind.js";
import { readSshPublicKey } from "./ssh-public-key.js";
import type { SshPublicKey } from "./ssh-public-key.js";
import {
  ecdsaPublicKeyBlob,
  ed25519PublicKeyBlob,
  encodeSignature,
  rsaPublicKeyBlob,
} from "./ssh-wire.js";

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, createPublicKey: vi.fn(actual.createPublicKey) };
});

const SID = createHash("sha256").update("one reader of the wire form").digest();

interface Vector {
  blob: Buffer;
  signature: Buffer;
  data: Buffer;
  descriptor: PublicKeyDescriptor | null;
  /** How many public keys the host-key check makes of the blob: none of one it refuses. */
  hostKeys: number;
}

const fixture = (
  name: string,
  descriptor: PublicKeyDescriptor,
  hostKeys: number,
): [string, Vector] => {
  const { hostKeyBlob, signature } = hostKeyBinding(name, SID);
  return [name, { blob: hostKeyBlob, signature, data: SID, descriptor, hostKeys }];
};

/** A key no host key is made of, beside a signature that names the key's own type. */
const noHostKey = (
  type: string,
  blob: Buffer,
  descriptor: PublicKeyDescriptor | null,
): [string, Vector] => [
  type,
  {
    blob,
    signature: encodeSignature(type, Buffer.alloc(64, 1)),
    data: SID,
    descriptor,
    hostKeys: 0,
  },
];

const fidoKey = (line: string): [string, Vector] => {
  const [type, base64] = line.split(" ") as [string, string];
  return noHostKey(type, Buffer.from(base64, "base64"), null);
};

const VECTORS: [string, Vector][] = [
  fixture("ed25519_openssh", { type: "ed25519" }, 1),
  fixture("ecdsa256_openssh", { type: "ec", curve: "nistp256" }, 1),
  fixture("ecdsa384_openssh", { type: "ec", curve: "nistp384" }, 1),
  fixture("ecdsa521_openssh", { type: "ec", curve: "nistp521" }, 1),
  fixture("rsa_openssh", { type: "rsa", bits: 2048 }, 1),
  fixture("mldsa44_ed25519_openssh", { type: "ssh-mldsa44-ed25519" }, 2),
  [
    "the hybrid draft's example key",
    {
      blob: EXAMPLE_PUBLIC_BLOB,
      signature: EXAMPLE_SIGNATURE_BLOB,
      data: EXAMPLE_TEXT,
      descriptor: { type: "ssh-mldsa44-ed25519" },
      hostKeys: 2,
    },
  ],
  noHostKey("ssh-mldsa87-p384", EXAMPLE_P384_PUBLIC_BLOB, { type: "ssh-mldsa87-p384" }),
  fidoKey(SK_KEY),
  fidoKey(SK_ECDSA_KEY),
];

const ED25519 = Buffer.alloc(32, 9);
const EXPONENT = Buffer.from([1, 0, 1]);
const MODULUS = Buffer.alloc(256, 0xa5);
const HYBRID = Buffer.alloc(1312 + 32, 9);
const pointOf = (coordinate: number): Buffer =>
  Buffer.concat([Buffer.from([0x04]), Buffer.alloc(2 * coordinate, 9)]);

const FIELDS: [SshPublicKey, Buffer][] = [
  [{ type: "ssh-ed25519", publicPart: ED25519 }, ed25519PublicKeyBlob(ED25519)],
  [{ type: "ssh-rsa", exponent: EXPONENT, modulus: MODULUS }, rsaPublicKeyBlob(EXPONENT, MODULUS)],
  [
    { type: "ecdsa-sha2-nistp256", curve: "nistp256", point: pointOf(32) },
    ecdsaPublicKeyBlob("nistp256", pointOf(32)),
  ],
  [
    { type: "ecdsa-sha2-nistp384", curve: "nistp384", point: pointOf(48) },
    ecdsaPublicKeyBlob("nistp384", pointOf(48)),
  ],
  [
    { type: "ecdsa-sha2-nistp521", curve: "nistp521", point: pointOf(66) },
    ecdsaPublicKeyBlob("nistp521", pointOf(66)),
  ],
  [{ type: "ssh-mldsa44-ed25519", publicPart: HYBRID }, compositePublicKeyBlob(HYBRID)],
  [{ type: "ssh-mldsa87-p384" }, EXAMPLE_P384_PUBLIC_BLOB],
];

describe("readSshPublicKey", () => {
  it.each(FIELDS.map(([key, blob]) => ({ type: key.type, key, blob })))(
    "answers $type with its fields as the blob holds them",
    ({ key, blob }) => {
      expect(readSshPublicKey(blob)).toEqual(key);
    },
  );
});

/** The host-key check's verdict, and how many public keys it made on the way to it. */
function judged(blob: Buffer, { signature, data }: Vector): { verdict: boolean; keys: number } {
  vi.mocked(createPublicKey).mockClear();
  const verdict = verifyHostKeySignature(blob, signature, data);
  return { verdict, keys: vi.mocked(createPublicKey).mock.calls.length };
}

describe("a public key's blob before the key descriptor and the host-key check", () => {
  it.each(VECTORS)(
    "%s: each gives it its own answer, and neither takes it a byte short or with a byte behind it",
    (_label, vector) => {
      const { blob, descriptor, hostKeys } = vector;
      expect(sshPublicKeyDescriptor(blob)).toEqual(descriptor);
      expect(judged(blob, vector)).toEqual({ verdict: hostKeys > 0, keys: hostKeys });

      const short = blob.subarray(0, blob.length - 1);
      const long = Buffer.concat([blob, Buffer.from([0])]);
      for (const wrong of [short, long]) {
        expect(sshPublicKeyDescriptor(wrong)).toBeNull();
        expect(judged(wrong, vector)).toEqual({ verdict: false, keys: 0 });
      }
    },
  );
});
