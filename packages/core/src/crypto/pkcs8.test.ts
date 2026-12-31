import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { allZero } from "@harpoc/test-utils";
import { describe, expect, it, vi } from "vitest";
import {
  hasPrimesOverModulus,
  isEcKeyToAskAbout,
  pkcs8EcScalar,
  pkcs8PublicPart,
  privateKeyForm,
  rsaPublicIntegers,
  spkiPublicPart,
  withPkcs8,
} from "./pkcs8.js";
import { ecdsaParts } from "../injection/__fixtures__/openssh-containers.js";
import {
  ecParametersOf,
  RSA_PEM_FORMS,
  rsaKeysOverTheirModulus,
  rsaKeysWithinTheirModulus,
} from "../injection/__fixtures__/pem-keys.js";
import type { RsaNumbers } from "../injection/__fixtures__/pem-keys.js";

const USE_FAILURE = "harpoc-use-failure-71c4";

const hex = (text: string): Buffer => Buffer.from(text, "hex");

function pkcs8Of(type: "ed25519" | "dsa"): Buffer {
  const { privateKey } =
    type === "dsa"
      ? generateKeyPairSync("dsa", { modulusLength: 1024, divisorLength: 160 })
      : generateKeyPairSync("ed25519");
  return privateKey.export({ type: "pkcs8", format: "der" });
}

/** `ber`, of an outer length of one byte, with that length left open. */
function indefinite(ber: Buffer): Buffer {
  return Buffer.concat([ber.subarray(0, 1), hex("80"), ber.subarray(2), Buffer.alloc(2)]);
}

describe("withPkcs8", () => {
  it.each([
    { outcome: "once the use returns", fails: false },
    { outcome: "where the use throws", fails: true },
  ])("hands over a buffer of its own, which is zero $outcome", ({ fails }) => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const seen: { der: Buffer; bytes: number; written: boolean }[] = [];
    const use = (): boolean =>
      withPkcs8(privateKey, (der) => {
        seen.push({ der, bytes: der.buffer.byteLength, written: !allZero(der) });
        if (fails) throw new Error(USE_FAILURE);
        return true;
      });

    if (fails) expect(use).toThrow(USE_FAILURE);
    else expect(use()).toBe(true);

    expect(
      seen.map(({ der, bytes, written }) => [der.length, bytes, written, allZero(der)]),
    ).toEqual([[48, 48, true, true]]);
  });
});

const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 });
const der = { format: "der" } as const;
const ENCRYPTION = { cipher: "aes-256-cbc", passphrase: "a-passphrase" };

describe("privateKeyForm", () => {
  it.each([
    { what: "an ed25519 key's PKCS#8", form: "pkcs8 ed25519", ber: pkcs8Of("ed25519") },
    {
      what: "an EC key's PKCS#8",
      form: "pkcs8 ec",
      ber: ec.privateKey.export({ type: "pkcs8", ...der }),
    },
    {
      what: "an RSA key's PKCS#8",
      form: "pkcs8 rsa",
      ber: rsa.privateKey.export({ type: "pkcs8", ...der }),
    },
    {
      what: "a PKCS#8 whose key is a string in two pieces",
      form: "pkcs8 ed25519",
      ber: hex("3013020100300506032b65702407040204200401aa"),
    },
    {
      what: "a PKCS#8 whose tags are in the long form",
      form: "pkcs8 ed25519",
      ber: hex("3f1010" + "1f020100" + "3f10061f06032b6570" + "040100"),
    },
    {
      what: "a PKCS#8 whose identifier has a length of eight bytes",
      form: "pkcs8 ed25519",
      ber: hex("3015" + "020100" + "300d0688" + "0000000000000003" + "2b6570" + "040100"),
    },
    {
      what: "a SEC1 key",
      form: "sec1 ec",
      ber: ec.privateKey.export({ type: "sec1", ...der }),
    },
    {
      what: "a PKCS#1 key",
      form: "pkcs1 rsa",
      ber: rsa.privateKey.export({ type: "pkcs1", ...der }),
    },
    {
      what: "a SEC1 key whose scalar is a string in two pieces",
      form: "sec1 ec",
      ber: hex("300b" + "020101" + "2406" + "0401aa" + "0401bb"),
    },
    { what: "nine integers", form: "pkcs1 rsa", ber: hex(`301b${"020101".repeat(9)}`) },
    { what: "eight integers", form: undefined, ber: hex(`3018${"020101".repeat(8)}`) },
    { what: "six integers", form: "pkcs1 dsa", ber: hex(`3012${"020101".repeat(6)}`) },
    { what: "a DSA key's PKCS#8", form: "pkcs8 dsa", ber: pkcs8Of("dsa") },
    {
      what: "an SM2 key's PKCS#8 of its own identifier",
      form: "pkcs8 sm2",
      ber: hex("301c" + "020100" + "3014" + "06082a811ccf5501822d".repeat(2) + "040100"),
    },
    {
      what: "a P-256 key's PKCS#8 of SM2's identifier",
      form: "pkcs8 unknown",
      ber: hex(
        "301c" + "020100" + "3014" + "06082a811ccf5501822d" + "06082a8648ce3d030107" + "040100",
      ),
    },
    {
      what: "a PKCS#8 of SM2's identifier that names no curve",
      form: "pkcs8 unknown",
      ber: hex("3012" + "020100" + "300a" + "06082a811ccf5501822d" + "040100"),
    },
    {
      what: "an RSA key's PKCS#8 of the identifier 2.5.8.1.1",
      form: "pkcs8 unknown",
      ber: hex("3010" + "020100" + "3008" + "060455080101" + "0500" + "040100"),
    },
    {
      what: "a PKCS#8 of an unknown algorithm",
      form: "pkcs8 unknown",
      ber: hex("300c" + "020100" + "300406022b01" + "040100"),
    },
    {
      what: "a PKCS#8 of an unknown algorithm whose key is a string in pieces",
      form: "pkcs8 unknown",
      ber: hex("300e" + "020100" + "300406022b01" + "24030401aa"),
    },
    {
      what: "a PKCS#8 of an unknown algorithm whose length is left open, whatever stands behind",
      form: "pkcs8 unknown",
      ber: hex("300d" + "020100" + "3080" + "06022b01" + "0000" + "3000"),
    },
    {
      what: "a PKCS#8 of an unknown algorithm without a key",
      form: undefined,
      ber: hex("3009" + "020100" + "300406022b01"),
    },
    {
      what: "a PKCS#8 whose algorithm is named by no identifier",
      form: undefined,
      ber: hex("300b" + "020100" + "30030201aa" + "040100"),
    },
    {
      what: "a PKCS#8 with thousands of open lengths behind its algorithm",
      form: "pkcs8 dsa",
      ber: Buffer.concat([
        hex("30829c4e" + "020100" + "3080" + "06072a8648ce380401"),
        Buffer.alloc(40_000, hex("3080")),
      ]),
    },
    {
      what: "an encrypted PKCS#8",
      form: "pkcs8 encrypted",
      ber: ec.privateKey.export({ type: "pkcs8", ...der, ...ENCRYPTION }),
    },
    { what: "a public key", form: undefined, ber: ec.publicKey.export({ type: "spki", ...der }) },
    {
      what: "an RSA key's public half",
      form: undefined,
      ber: rsa.publicKey.export({ type: "pkcs1", ...der }),
    },
    { what: "a curve's name", form: undefined, ber: hex("06082a8648ce3d030107") },
    { what: "explicit parameters", form: undefined, ber: hex("300b0201013003060103300102") },
    { what: "nothing", form: undefined, ber: Buffer.alloc(0) },
    { what: "a DSA key's PKCS#8 cut short", form: undefined, ber: pkcs8Of("dsa").subarray(0, -1) },
    { what: "a sequence cut short", form: undefined, ber: hex("30090201") },
    { what: "a tag without an end", form: undefined, ber: hex("3f8080") },
  ])("$what: $form", ({ ber, form }) => {
    const told = privateKeyForm(ber);

    expect(told && `${told.type} ${told.of}`).toBe(form);
  });
});

describe("bytes whose outer length is left open", () => {
  it.each([
    { what: "an ed25519 key's PKCS#8", ber: hex("300c" + "020100" + "300506032b6570" + "0400") },
    { what: "a DSA key's PKCS#8", ber: hex("300e" + "020100" + "300906072a8648ce380401" + "0400") },
    { what: "an encrypted PKCS#8", ber: hex("3006" + "3002" + "0500" + "0400") },
    { what: "a SEC1 key", ber: hex("3006" + "020101" + "0401aa") },
    { what: "nine integers", ber: hex(`301b${"020101".repeat(9)}`) },
    { what: "six integers", ber: hex(`3012${"020101".repeat(6)}`) },
    {
      what: "SM2's identifier beside a curve",
      ber: hex("300f" + "020100" + "300a" + "06082a811ccf5501822d"),
    },
    { what: "an unknown algorithm", ber: hex("300a" + "020100" + "300306012b") },
    { what: "a sequence of no key", ber: hex("30020500") },
    { what: "a set", ber: hex("31020500") },
    { what: "a string", ber: hex("24020400") },
    { what: "nothing in it", ber: hex("3000") },
  ])("$what: a refusal, ahead of every word on what it is", ({ ber }) => {
    expect(() => privateKeyForm(ber)).not.toThrow();
    expect(() => privateKeyForm(indefinite(ber))).toThrow("ber: an open outer length");
  });
});

describe("an EC key node is asked about", () => {
  const { d: scalar, point } = ecdsaParts("nistp256");
  const { named, explicit } = ecParametersOf("nistp256");
  const NULL = hex("0500");

  const lengthOf = (bytes: number): Buffer =>
    bytes < 0x80 ? Buffer.from([bytes]) : Buffer.from([0x82, bytes >> 8, bytes & 0xff]);
  const element = (tag: string, ...content: Buffer[]): Buffer => {
    const body = Buffer.concat(content);
    return Buffer.concat([hex(tag), lengthOf(body.length), body]);
  };
  const open = (tag: string, ...content: Buffer[]): Buffer =>
    Buffer.concat([hex(tag), hex("80"), ...content, hex("0000")]);
  /** `bytes` as a string in pieces, `depth` strings deep, each piece under `tag`. */
  const pieces = (bytes: Buffer, depth = 1, tag = "04"): Buffer => {
    const cut = [bytes.subarray(0, 9), bytes.subarray(9)].map((piece) => element(tag, piece));
    return depth === 1 ? element("24", ...cut) : element("24", nested(cut, depth - 1));
  };
  const nested = (cut: Buffer[], depth: number): Buffer =>
    depth === 1 ? element("24", ...cut) : element("24", nested(cut, depth - 1));

  const sec1 = (string: Buffer, parameters: Buffer[], tag = "a0"): Buffer =>
    element(
      "30",
      hex("020101"),
      string,
      ...parameters.map((of) => element(tag, of)),
      element("a1", element("03", hex("00"), point)),
    );
  const pkcs8 = (around: Buffer[], string: Buffer, version = hex("020100")): Buffer =>
    element("30", version, element("30", hex("06072a8648ce3d0201"), ...around), string);
  const nestedOpen = (depth: number): Buffer =>
    Buffer.concat([Buffer.alloc(2 * depth, hex("3080")), Buffer.alloc(2 * depth)]);
  /** EC's algorithm on the named curve, its length left open around `depth - 1` more behind the curve. */
  const algorithmOfDepth = (depth: number): Buffer =>
    open("30", hex("06072a8648ce3d0201"), named, nestedOpen(depth - 1));
  const own = element("04", scalar);
  const long = (bytes: number): Buffer => Buffer.alloc(bytes, 0x5a);

  it.each([
    { what: "named around the key", ber: pkcs8([named], element("04", sec1(own, []))) },
    { what: "named twice", ber: pkcs8([named], element("04", sec1(own, [named]))) },
    { what: "named in SEC1", ber: sec1(own, [named]), type: "sec1" },
    { what: "named under a long tag", ber: sec1(own, [named], "bf00"), type: "sec1" },
    { what: "the key in pieces", ber: pkcs8([named], pieces(sec1(own, []))) },
    {
      what: "the key in pieces under another tag",
      ber: pkcs8([named], pieces(sec1(own, []), 1, "02")),
    },
    { what: "the key in pieces six deep", ber: pkcs8([named], pieces(sec1(own, []), 6)) },
    { what: "the scalar in pieces", ber: sec1(pieces(scalar), [named]), type: "sec1" },
    {
      what: "indefinite lengths but the outer one",
      ber: element(
        "30",
        hex("020100"),
        open("30", hex("06072a8648ce3d0201"), named),
        open("24", element("04", sec1(own, []))),
      ),
    },
  ])("$what: node reads it and is asked", ({ ber, type = "pkcs8" }) => {
    const key = createPrivateKey({ key: ber, format: "der", type: type as "pkcs8" | "sec1" });
    expect(key.asymmetricKeyType).toBe("ec");

    expect(isEcKeyToAskAbout(ber, privateKeyForm(ber))).toBe(true);
  });

  it.each([
    { what: "in full around the key", ber: pkcs8([explicit], element("04", sec1(own, []))) },
    { what: "in full inside it", ber: pkcs8([named], element("04", sec1(own, [explicit]))) },
    {
      what: "in full around it, named inside",
      ber: pkcs8([explicit], element("04", sec1(own, [named]))),
    },
    { what: "in full inside a key in pieces", ber: pkcs8([named], pieces(sec1(own, [explicit]))) },
    { what: "in full in SEC1 under a long tag", ber: sec1(own, [explicit], "bf00") },
    { what: "as inherited around the key", ber: pkcs8([NULL], element("04", sec1(own, []))) },
    { what: "as inherited inside it", ber: pkcs8([named], element("04", sec1(own, [NULL]))) },
  ])("parameters $what are refused", ({ ber }) => {
    expect(() => isEcKeyToAskAbout(ber, privateKeyForm(ber))).toThrow("ec: no named curve");
  });

  it.each([
    { what: "in one string", string: (bytes: number) => element("04", hex("0000"), long(bytes)) },
    {
      what: "in pieces",
      string: (bytes: number) => pieces(Buffer.concat([hex("0000"), long(bytes)])),
    },
  ])(
    "a scalar of 83 bytes behind zero bytes is asked about, one of 84 refused: $what",
    ({ string }) => {
      for (const berOf of [
        (bytes: number) => sec1(string(bytes), [named]),
        (bytes: number) => pkcs8([named], element("04", sec1(string(bytes), []))),
      ]) {
        expect(isEcKeyToAskAbout(berOf(83), privateKeyForm(berOf(83)))).toBe(true);
        expect(() => isEcKeyToAskAbout(berOf(84), privateKeyForm(berOf(84)))).toThrow(
          "ec: a long scalar",
        );
      }
    },
  );

  it.each([
    { what: "SEC1 that names no parameters", ber: sec1(own, []), type: "sec1" },
    { what: "an algorithm without parameters", ber: pkcs8([], element("04", sec1(own, []))) },
    { what: "a string that holds no key", ber: pkcs8([named], element("04", hex("00"))) },
    { what: "a string that ends behind the key", ber: pkcs8([named], hex("047f00")) },
    { what: "a key that ends behind its string", ber: pkcs8([named], hex("0403307f02")) },
    {
      what: "a scalar that is no string",
      ber: pkcs8([named], element("04", sec1(hex("020101"), []))),
    },
  ])("$what: node reads no key and is not asked", ({ ber, type = "pkcs8" }) => {
    expect(privateKeyForm(ber)?.of).toBe("ec");
    expect(() =>
      createPrivateKey({ key: ber, format: "der", type: type as "pkcs8" | "sec1" }),
    ).toThrow();

    expect(isEcKeyToAskAbout(ber, privateKeyForm(ber))).toBe(false);
  });

  it.each([
    {
      what: "a key in pieces seven deep, which node does not read",
      ber: pkcs8([named], pieces(sec1(own, []), 7)),
    },
    {
      what: "an algorithm with 65 lengths without end in one another",
      ber: element("30", hex("020100"), algorithmOfDepth(65), element("04", sec1(own, []))),
    },
    {
      what: "a scalar in 4097 pieces",
      ber: sec1(open("24", own, Buffer.alloc(2 * 4096, hex("0400"))), [named]),
    },
  ])(
    "$what: beyond a bound of the reader is a refusal, never the word that it is no key",
    ({ ber }) => {
      expect(privateKeyForm(ber)?.of).toBe("ec");
      expect(() => isEcKeyToAskAbout(ber, privateKeyForm(ber))).toThrow(/^ber: (beyond|a string)/);
    },
  );

  it("64 lengths without end in one another are walked, in the algorithm of an EC key and in that of an encrypted one, and 65 are a refusal", () => {
    const ecKey = (depth: number): Buffer =>
      element("30", hex("020100"), algorithmOfDepth(depth), element("04", sec1(own, [])));
    const encrypted = (depth: number): Buffer =>
      element("30", nestedOpen(depth), element("04", hex("00")));

    expect(isEcKeyToAskAbout(ecKey(64), privateKeyForm(ecKey(64)))).toBe(true);
    expect(privateKeyForm(encrypted(64))).toEqual({ type: "pkcs8", of: "encrypted" });
    expect(() => privateKeyForm(encrypted(65))).toThrow("ber: beyond the bounds of a walk");
  });

  it("what it copies of a key in pieces is zero once it answers or throws", () => {
    const alloc = vi.spyOn(Buffer, "alloc");
    try {
      for (const parameters of [[named], [explicit]]) {
        const ber = pkcs8([named], pieces(sec1(pieces(scalar), parameters)));
        const form = privateKeyForm(ber);
        alloc.mockClear();
        const ask = (): boolean => isEcKeyToAskAbout(ber, form);
        if (parameters[0] === named) expect(ask()).toBe(true);
        else expect(ask).toThrow();

        const copies = alloc.mock.results.map(({ value }) => value as Buffer);
        expect(copies.map(({ length }) => length > 0)).toEqual([true, true]);
        expect(copies.map(allZero)).toEqual([true, true]);
      }
    } finally {
      alloc.mockRestore();
    }
  });

  it("a key that is no EC key is left to its own rules", () => {
    const ber = pkcs8Of("ed25519");
    expect(isEcKeyToAskAbout(ber, privateKeyForm(ber))).toBe(true);
    expect(isEcKeyToAskAbout(Buffer.from("no key at all"), undefined)).toBe(true);
  });
});

describe("the primes of an RSA key in the forms of BER that node reads", () => {
  const numbers = rsaKeysOverTheirModulus()[0]?.key as RsaNumbers;
  const derOf = (pem: string): Buffer => Buffer.from(pem.replace(/-----.*-----/g, ""), "base64");
  const key = derOf(RSA_PEM_FORMS["PKCS#1"](numbers));
  const ALGORITHM = hex("300d" + "06092a864886f70d010101" + "0500");
  const long = (tag: string, content: Buffer): Buffer =>
    Buffer.concat([
      hex(tag),
      hex("84"),
      hex(content.length.toString(16).padStart(8, "0")),
      content,
    ]);
  const open = (tag: string, ...content: Buffer[]): Buffer =>
    Buffer.concat([hex(tag), hex("80"), ...content, hex("0000")]);
  const contentOf = (ber: Buffer): Buffer => ber.subarray(4);
  const pieces = (bytes: Buffer): Buffer[] =>
    [bytes.subarray(0, 100), bytes.subarray(100)].map((piece) => long("04", piece));
  const pkcs8Of = (string: Buffer): Buffer =>
    long("30", Buffer.concat([hex("020100"), ALGORITHM, string]));

  it.each([
    { what: "each length in four bytes", ber: pkcs8Of(long("04", key)), copied: 0 },
    {
      what: "the key's string in pieces",
      ber: pkcs8Of(long("24", Buffer.concat(pieces(key)))),
      copied: 1,
    },
    { what: "that string's length left open", ber: pkcs8Of(open("24", ...pieces(key))), copied: 1 },
    {
      what: "the key's own length left open",
      ber: pkcs8Of(long("04", open("30", contentOf(key)))),
      copied: 0,
    },
    { what: "its string under a long tag", ber: pkcs8Of(long("1f04", key)), copied: 0 },
  ])(
    "$what: node reads the key, its primes over their modulus are told, and what is copied of it is zero",
    ({ ber, copied }) => {
      const read = createPrivateKey({ key: ber, format: "der", type: "pkcs8" });
      expect(read.asymmetricKeyType).toBe("rsa");

      const alloc = vi.spyOn(Buffer, "alloc");
      try {
        expect(hasPrimesOverModulus(ber, { type: "pkcs8", of: "rsa" })).toBe(true);
        const copies = alloc.mock.results.map(({ value }) => value as Buffer);
        expect(copies.map(({ length }) => length)).toEqual(Array(copied).fill(key.length));
        expect(copies.map(allZero)).toEqual(copies.map(() => true));
      } finally {
        alloc.mockRestore();
      }
    },
  );
});

describe("what stands behind the ninth number of an RSA key", () => {
  const { key: numbers } = rsaKeysOverTheirModulus().find(
    ({ what }) => what === "three further primes as long as the modulus",
  ) as { key: RsaNumbers };
  const { key: sound } = rsaKeysWithinTheirModulus().find(
    ({ what }) => what === "a sound key of three primes",
  ) as { key: RsaNumbers };
  const TAGS = Array.from({ length: 256 }, (_, tag) => tag);
  const derOf = (pem: string): Buffer => Buffer.from(pem.replace(/-----.*-----/g, ""), "base64");
  const under = (listTag: number, key = numbers): Buffer =>
    derOf(RSA_PEM_FORMS["PKCS#1"]({ ...key, listTag }));
  const FORM = { type: "pkcs1", of: "rsa" } as const;

  const nodeTakes = (ber: Buffer): boolean => {
    try {
      createPrivateKey({ key: ber, format: "der", type: "pkcs1" });
      return true;
    } catch {
      return false;
    }
  };
  const passes = (ber: Buffer): boolean => {
    try {
      return !hasPrimesOverModulus(ber, FORM);
    } catch {
      return false;
    }
  };

  it("under no value of its first byte does node take a key whose further primes the reader has neither counted nor refused", () => {
    const taken = TAGS.filter((tag) => nodeTakes(under(tag)));

    expect(taken).toContain(0x30);
    expect(taken.filter((tag) => passes(under(tag)))).toEqual([]);
  });

  it("under each value of its first byte with which node takes a sound key of three primes the reader lets that key pass", () => {
    const taken = TAGS.filter((tag) => nodeTakes(under(tag, sound)));

    expect(taken).toContain(0x30);
    expect(taken.filter((tag) => !passes(under(tag, sound)))).toEqual([]);
  });

  it("what is neither the end of the key nor a list of primes is a refusal, and node, asked, makes no key of it either", () => {
    for (const tag of [0x02, 0x04, 0x31, 0xb0]) {
      expect(nodeTakes(under(tag))).toBe(false);
      expect(() => hasPrimesOverModulus(under(tag), FORM)).toThrow("rsa: no list of primes");
    }
  });
});

describe("the parts of a key's DER", () => {
  it("an EC key's scalar is that of its JWK", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
    const { d } = privateKey.export({ format: "jwk" });

    const same = withPkcs8(privateKey, (der) =>
      pkcs8EcScalar(der).equals(Buffer.from(d as string, "base64url")),
    );

    expect(same).toBe(true);
  });

  it("a public key's part is that of its JWK, and the PKCS#8 node writes carries none", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const { x } = publicKey.export({ format: "jwk" });
    const spki = createPublicKey(privateKey).export({ type: "spki", format: "der" });

    expect(spkiPublicPart(spki)).toEqual(Buffer.from(x as string, "base64url"));
    expect(withPkcs8(privateKey, (der) => pkcs8PublicPart(der) === undefined)).toBe(true);
  });

  it("an RSA key's public integers are those of its JWK", () => {
    const { n, e } = rsa.publicKey.export({ format: "jwk" });

    expect(
      rsaPublicIntegers(spkiPublicPart(rsa.publicKey.export({ type: "spki", ...der }))),
    ).toEqual({
      n: Buffer.from(n as string, "base64url"),
      e: Buffer.from(e as string, "base64url"),
    });
  });

  it.each([
    { what: "behind a tag of two bytes", hex: "30081f810000810200aa" },
    { what: "under its tag in the long form", hex: "30059f010200aa" },
    { what: "with a length of eight bytes", hex: "300c8188" + "0000000000000002" + "00aa" },
  ])("a public part $what is read", ({ hex }) => {
    expect(pkcs8PublicPart(Buffer.from(hex, "hex"))).toEqual(Buffer.from([0xaa]));
  });

  it.each([
    { what: "in two pieces", hex: "300aa108030200aa030200bb", says: /in pieces/ },
    { what: "with bits of its last byte unused", hex: "3004810204aa", says: /broken bytes/ },
    { what: "of no bytes at all", hex: "30028100", says: /broken bytes/ },
    { what: "behind a tag without an end", hex: "30041f818181", says: /out(side| of)/ },
    { what: "that ends behind its parent", hex: "3004810500aa", says: /truncated/ },
    { what: "in a length that is not closed", hex: "3080810200aa", says: /out(side| of)/ },
  ])("a public part $what is not read", ({ hex, says }) => {
    expect(() => pkcs8PublicPart(Buffer.from(hex, "hex"))).toThrow(says);
  });
});
