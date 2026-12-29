import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { describe, expect, it, vi } from "vitest";
import {
  EXAMPLE_PUBLIC_BLOB,
  EXAMPLE_SEEDS,
  EXAMPLE_SIGNATURE_BLOB,
  EXAMPLE_TEXT,
} from "../__fixtures__/composite-vectors.js";
import { compositeParts } from "../__fixtures__/openssh-containers.js";
import {
  COMPOSITE_KEY_TYPE,
  compositeFromSeeds,
  compositeMessage,
  compositePublicKeyBlob,
  ed25519KeyOfSeed,
  signComposite,
  verifyComposite,
} from "./composite-key.js";
import { SshReader } from "./ssh-wire.js";

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return {
    ...actual,
    createPrivateKey: vi.fn(actual.createPrivateKey),
    createPublicKey: vi.fn(actual.createPublicKey),
    verify: vi.fn(actual.verify),
  };
});

/** The bytes the draft spells for its prefix and its label (§ 4.2.2 and § 4.2.2.1). */
const DRAFT_PREFIX = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235";
const DRAFT_LABEL = "434f4d505349472d4d4c44534134342d456432353531392d534841353132";
const LABEL = Buffer.from(DRAFT_LABEL, "hex");

const ML_DSA_PUBLIC_BYTES = 1312;
const ML_DSA_SIGNATURE_BYTES = 2420;

const CHALLENGE = Buffer.from("harpoc hybrid challenge");

/** What a blob holds behind the name of its type, which must be the hybrid key's. */
function behindType(blob: Buffer): Buffer {
  const r = new SshReader(blob);
  expect(r.readCString()).toBe("ssh-mldsa44-ed25519");
  const body = r.readString();
  expect(r.remaining).toBe(0);
  return body;
}

const EXAMPLE_PUBLIC_PART = behindType(EXAMPLE_PUBLIC_BLOB);
const EXAMPLE_SIGNATURE = behindType(EXAMPLE_SIGNATURE_BLOB);

function publicKeysOf(publicPart: Buffer): { mlDsa: KeyObject; ed25519: KeyObject } {
  const keyOf = (spkiHead: string, bytes: Buffer): KeyObject =>
    createPublicKey({
      key: Buffer.concat([Buffer.from(spkiHead, "hex"), bytes]),
      format: "der",
      type: "spki",
    });
  return {
    mlDsa: keyOf(
      "30820532300b06096086480165030403110382052100",
      publicPart.subarray(0, ML_DSA_PUBLIC_BYTES),
    ),
    ed25519: keyOf("302a300506032b6570032100", publicPart.subarray(ML_DSA_PUBLIC_BYTES)),
  };
}

function withBitTurned(bytes: Buffer, at: number): Buffer {
  const turned = Buffer.from(bytes);
  turned[at] = (turned[at] as number) ^ 1;
  return turned;
}

const longer = (bytes: Buffer): Buffer => Buffer.concat([bytes, Buffer.alloc(1)]);

const OTHER_LENGTHS: { what: string; publicPart?: Buffer; signature?: Buffer }[] = [
  { what: "an empty signature", signature: Buffer.alloc(0) },
  { what: "an ML-DSA-44 half a byte short", signature: EXAMPLE_SIGNATURE.subarray(0, 2419) },
  { what: "a signature a byte short", signature: EXAMPLE_SIGNATURE.subarray(0, 2483) },
  { what: "a signature a byte longer", signature: longer(EXAMPLE_SIGNATURE) },
  { what: "a public part a byte short", publicPart: EXAMPLE_PUBLIC_PART.subarray(0, 1343) },
  { what: "a public part a byte longer", publicPart: longer(EXAMPLE_PUBLIC_PART) },
];

describe("the hybrid key ssh-mldsa44-ed25519 against draft-ietf-sshm-composite-sigs-04", () => {
  it("the example's 64 seed bytes give its 1371-byte public blob", () => {
    const { publicPart } = compositeFromSeeds(EXAMPLE_SEEDS, []);

    const blob = compositePublicKeyBlob(publicPart);

    expect(EXAMPLE_SEEDS).toHaveLength(64);
    expect(blob).toHaveLength(1371);
    expect(blob).toEqual(EXAMPLE_PUBLIC_BLOB);
    expect(COMPOSITE_KEY_TYPE).toBe("ssh-mldsa44-ed25519");
  });

  it("the example's signature over `Was I sleeping, while the others suffered?` verifies", () => {
    expect(EXAMPLE_TEXT.toString()).toBe("Was I sleeping, while the others suffered?");

    expect(verifyComposite(EXAMPLE_PUBLIC_PART, EXAMPLE_SIGNATURE, EXAMPLE_TEXT)).toBe(true);
  });

  it.each([
    { half: "ML-DSA-44", at: 0 },
    { half: "ML-DSA-44", at: 2419 },
    { half: "Ed25519", at: 2420 },
    { half: "Ed25519", at: 2483 },
  ])(
    "the example's signature with one bit of its $half half turned, in byte $at, does not verify",
    ({ at }) => {
      const turned = withBitTurned(EXAMPLE_SIGNATURE, at);

      expect(verifyComposite(EXAMPLE_PUBLIC_PART, turned, EXAMPLE_TEXT)).toBe(false);
    },
  );

  it("the message is the draft's prefix and label, a zero byte and the SHA-512 of the data", () => {
    const hash = createHash("sha512").update(CHALLENGE).digest("hex");

    expect(compositeMessage(CHALLENGE).toString("hex")).toBe(
      `${DRAFT_PREFIX}${DRAFT_LABEL}00${hash}`,
    );
  });
});

describe("a signature of a hybrid key made at run time", () => {
  it("our signature is 2420 and 64 bytes and verifies", () => {
    const { seeds, publicPart } = compositeParts();
    const { mlDsa, ed25519 } = publicKeysOf(publicPart);

    const signature = signComposite(compositeFromSeeds(seeds, []), CHALLENGE);

    expect(verifyComposite(publicPart, signature, CHALLENGE)).toBe(true);
    const message = compositeMessage(CHALLENGE);
    const [first, second] = [
      signature.subarray(0, ML_DSA_SIGNATURE_BYTES),
      signature.subarray(ML_DSA_SIGNATURE_BYTES),
    ];
    expect([first.length, second.length]).toEqual([2420, 64]);
    expect(cryptoVerify(null, message, { key: mlDsa, context: LABEL }, first)).toBe(true);
    expect(cryptoVerify(null, message, ed25519, second)).toBe(true);
  });

  it("without the label as context it does not", () => {
    const { seeds, publicPart } = compositeParts();
    const key = compositeFromSeeds(seeds, []);
    const message = compositeMessage(CHALLENGE);
    const signature = signComposite(key, CHALLENGE);

    const { mlDsa } = publicKeysOf(publicPart);
    const own = signature.subarray(0, ML_DSA_SIGNATURE_BYTES);
    expect(cryptoVerify(null, message, mlDsa, own)).toBe(false);

    const withoutContext = Buffer.concat([
      cryptoSign(null, message, key.mlDsa),
      signature.subarray(ML_DSA_SIGNATURE_BYTES),
    ]);
    expect(withoutContext).toHaveLength(2484);
    expect(verifyComposite(publicPart, withoutContext, CHALLENGE)).toBe(false);
  });

  it.each(OTHER_LENGTHS)("$what verifies nothing, node asked nothing", (other) => {
    const { publicPart = EXAMPLE_PUBLIC_PART, signature = EXAMPLE_SIGNATURE } = other;
    vi.mocked(createPublicKey).mockClear();
    vi.mocked(cryptoVerify).mockClear();

    expect(verifyComposite(publicPart, signature, EXAMPLE_TEXT)).toBe(false);

    expect(vi.mocked(createPublicKey)).toHaveBeenCalledTimes(0);
    expect(vi.mocked(cryptoVerify)).toHaveBeenCalledTimes(0);
  });
});

describe("the key of one seed", () => {
  it.each([31, 33])(
    "a seed of %i bytes is refused malformed OpenSSH private key, node asked nothing",
    async (bytes) => {
      const copies: Buffer[] = [];
      vi.mocked(createPrivateKey).mockClear();

      const err = await expectVaultError(
        () => ed25519KeyOfSeed(Buffer.alloc(bytes, 7), copies),
        ErrorCode.SSH_AGENT_FAILED,
      );

      expect(err.message).toBe("Ephemeral ssh-agent failed: malformed OpenSSH private key");
      expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
      expect(copies).toHaveLength(0);
    },
  );
});
