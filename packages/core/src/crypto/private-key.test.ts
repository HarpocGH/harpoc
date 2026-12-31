import {
  createDiffieHellmanGroup,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { ErrorCode, MAX_PEM_TEXT_BYTES } from "@harpoc/shared";
import { allZero, ecKeyOfScalar, expectVaultError, watchKeyDetails } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { handedOut, resetHandedOut } from "../__fixtures__/plaintext-recorder.js";
import { CURVES, ecdsaParts, rsaParts } from "../injection/__fixtures__/openssh-containers.js";
import {
  blocksOfManyPieces,
  dsaPair,
  ecKeyDer,
  ecParametersOf,
  ecPkcs8InPieces,
  ECDSA_PEM_FORMS,
  EXPLICIT_EC_FORMS,
  mlDsaPemOfNoKey,
  noPrimeFieldParameters,
  olderDsaKey,
  openAlgorithmWithoutKey,
  openEcPkcs8,
  pem as pemOf,
  pkcs8OfLength,
  RSA_FORMS_AT_THE_READERS_LIMIT,
  RSA_PEM_FORMS,
  rsa16384Parts,
  rsaKeysOverTheirModulus,
  rsaKeysWithinTheirModulus,
  rsaNumbersAsLongAsTheirModulus,
  rsaPemOfOpenPrimes,
  rsaPssPem,
  shortOrderParameters,
  unlistedPkcs8Keys,
  UNREAD_KEY_PEM,
  withOpenOuterLength,
  x942DhPkcs8,
} from "../injection/__fixtures__/pem-keys.js";
import type { RsaNumbers } from "../injection/__fixtures__/pem-keys.js";
import { takePemKey } from "./pem-key.js";
import { privateKeyFromPem } from "./private-key.js";

vi.mock("./plaintext.js", async (importOriginal) =>
  (await import("../__fixtures__/plaintext-recorder.js")).plaintextRecorder(importOriginal),
);
vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, createPrivateKey: vi.fn(actual.createPrivateKey) };
});
vi.mock("./pem-key.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./pem-key.js")>();
  return { ...actual, takePemKey: vi.fn(actual.takePemKey) };
});

const DER = { type: "pkcs8", format: "der" } as const;
const PKCS8_PEM = { type: "pkcs8", format: "pem" } as const;
const CERTS = new URL("../__fixtures__/certs/", import.meta.url);
const CERT_KEYS = readdirSync(CERTS).filter((name) => name.includes("key"));
const fx = (name: string): string => readFileSync(new URL(name, CERTS), "utf8");

const FORMS = Object.keys(ECDSA_PEM_FORMS) as (keyof typeof ECDSA_PEM_FORMS)[];
const EC_FORMS = CURVES.flatMap((curve) => FORMS.map((form) => ({ curve, form })));

/** The orders of the three curves (SEC 2), of which P-521's alone has a multiple as long as itself. */
const ORDER_OF = {
  nistp256: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
  nistp384:
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
  nistp521: `01${"ff".repeat(32)}fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409`,
} as const;
const EXPLICIT_FORMS = Object.keys(EXPLICIT_EC_FORMS) as (keyof typeof EXPLICIT_EC_FORMS)[];
/** The labels under which node's reading of a text multiplies for an EC key of each form (measured on three releases). */
const LABELS_OF_AN_EC_KEY = {
  EC: [
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "EC PRIVATE KEY",
    "EC PARAMETERS",
    "SM2 PRIVATE KEY",
    "SM2 PARAMETERS",
  ],
  SM2: ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "SM2 PRIVATE KEY", "SM2 PARAMETERS"],
  SEC1: ["EC PRIVATE KEY", "EC PARAMETERS", "SM2 PRIVATE KEY", "SM2 PARAMETERS"],
} as const;
const NOTHING_ASKED = { read: false, ders: [], texts: 0 };
const MESSAGE = Buffer.from("a message to sign");
/** What the reader puts in front of the text it hands node; a literal of this file's own. */
const NO_KEY_BLOCK = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const PRIVATE_KEY_CLASS = Object.getPrototypeOf(privateKey) as KeyObject;
const PUBLIC_KEY_CLASS = Object.getPrototypeOf(publicKey) as KeyObject;

const dh = (group: string): KeyObject =>
  generateKeyPairSync("dh", { prime: createDiffieHellmanGroup(group).getPrime() }).privateKey;
const DSA = dsaPair(1024).privateKey;
const DSA_DER = DSA.export(DER);
const DH_DER = dh("modp5").export(DER);
const OLDER_DSA = olderDsaKey(
  DSA_DER,
  createPublicKey(DSA).export({ type: "spki", format: "der" }),
);

const spkiOf = (key: KeyObject | string | undefined): string =>
  createPublicKey(key as KeyObject | string)
    .export({ type: "spki", format: "der" })
    .toString("base64");

let privateExports: MockInstance<KeyObject["export"]>;
let publicExports: MockInstance<KeyObject["export"]>;
let details: MockInstance<() => KeyObject["asymmetricKeyDetails"]>;

/** The bytes of each key node was handed: a block's DER, then the text. */
function handedToNode(): Buffer[] {
  return vi.mocked(createPrivateKey).mock.calls.map(([input]) => (input as { key: Buffer }).key);
}

/** What node was asked to read of `text`: the lengths of the DERs and how often the text. */
function askedAbout(text: string): { read: boolean; ders: number[]; texts: number } {
  vi.mocked(createPrivateKey).mockClear();
  const read = privateKeyFromPem(text) !== undefined;
  const inputs = vi
    .mocked(createPrivateKey)
    .mock.calls.map(([input]) => input as { key: Buffer; format: string });
  return {
    read,
    ders: inputs.filter(({ format }) => format === "der").map(({ key }) => key.length),
    texts: inputs.filter(({ format }) => format === "pem").length,
  };
}

beforeEach(() => {
  vi.mocked(createPrivateKey).mockClear();
  privateExports = vi.spyOn(PRIVATE_KEY_CLASS, "export");
  publicExports = vi.spyOn(PUBLIC_KEY_CLASS, "export");
  details = watchKeyDetails();
});

afterEach(() => {
  for (const spy of [privateExports, publicExports, details]) spy.mockRestore();
  resetHandedOut();
});

describe("privateKeyFromPem — an EC key", () => {
  it.each(EC_FORMS)(
    "an ECDSA key whose scalar is longer than its curve is refused, and node is asked for neither its details nor a JWK: $curve, $form",
    ({ curve, form }) => {
      const own = ecdsaParts(curve);
      const longer = { ...own, d: Buffer.concat([Buffer.from([1]), own.d]) };
      privateExports.mockClear();

      for (const point of [own.point, null]) {
        const read = privateKeyFromPem(ECDSA_PEM_FORMS[form](longer, point));
        expect(read === undefined).toBe(true);
      }

      expect(details).toHaveBeenCalledTimes(0);
      expect(publicExports).toHaveBeenCalledTimes(0);
      expect(privateExports.mock.calls).toEqual([[DER], [DER]]);
    },
  );

  it.each(EC_FORMS)(
    "an ECDSA key that names the point at infinity is refused, its details not asked: $curve, $form",
    ({ curve, form }) => {
      const read = privateKeyFromPem(ECDSA_PEM_FORMS[form](ecdsaParts(curve), Buffer.from([0])));

      expect(read === undefined).toBe(true);
      expect(details).toHaveBeenCalledTimes(0);
    },
  );

  it.each(EC_FORMS)(
    "an ECDSA key of a scalar of zero, of its curve's order or of a multiple of it whose text names no point, for which node computes the one at infinity, is refused, its details not asked: $curve, $form",
    ({ curve, form }) => {
      const own = ecdsaParts(curve);
      const order = BigInt(`0x${ORDER_OF[curve]}`);
      const multiples = curve === "nistp521" ? [order, 2n * order, 128n * order] : [order];
      const scalars = multiples.map((of) =>
        Buffer.from(of.toString(16).padStart(2 * own.d.length, "0"), "hex"),
      );
      for (const d of [Buffer.alloc(own.d.length), Buffer.alloc(1), ...scalars]) {
        expect(d.length).toBeLessThanOrEqual(own.d.length);
        const read = privateKeyFromPem(ECDSA_PEM_FORMS[form]({ ...own, d }, null));
        expect(read === undefined).toBe(true);
      }

      expect(details).toHaveBeenCalledTimes(0);
    },
  );

  it.each(EC_FORMS)(
    "zero bytes in front of a scalar of its curve's length are no reason to refuse: $curve, $form",
    ({ curve, form }) => {
      const own = ecdsaParts(curve);
      const padded = { ...own, d: Buffer.concat([Buffer.alloc(5), own.d]) };
      const pem = ECDSA_PEM_FORMS[form];

      expect(spkiOf(privateKeyFromPem(pem(padded)))).toBe(spkiOf(pem(own)));
      expect(spkiOf(privateKeyFromPem(pem(padded, null)))).toBe(spkiOf(pem(own)));
    },
  );

  it("each DER it asks of node, the block's key's and the text's, is zero once it returns", () => {
    expect(privateKeyFromPem(fx("p384-key.pem"))).toBeDefined();

    const asked = privateExports.mock.results.map(({ value }) => value as unknown as Buffer);
    expect(asked.map((der) => [der.length > 48, allZero(der)])).toEqual([
      [true, true],
      [true, true],
    ]);
  });
});

describe("privateKeyFromPem — what node is handed", () => {
  it("the DER of the key's block and then a text of the reader's own, as bytes that are zero once it returns", () => {
    const seen: [string, boolean][] = [];
    const real = vi.mocked(createPrivateKey).getMockImplementation() as typeof createPrivateKey;
    vi.mocked(createPrivateKey).mockImplementation((input) => {
      const { key, format } = input as { key: Buffer; format: string };
      seen.push([format, allZero(key)]);
      return real(input);
    });
    try {
      expect(privateKeyFromPem(fx("rsa-key.pem"))).toBeDefined();
    } finally {
      vi.mocked(createPrivateKey).mockImplementation(real);
    }

    expect(seen).toEqual([
      ["der", false],
      ["pem", false],
    ]);
    expect(handedToNode().map(allZero)).toEqual([true, true]);
    expect(handedOut().map(allZero)).toEqual([true]);
  });

  it.each([
    { what: "nothing behind the key", behind: "" },
    {
      what: "a certificate, a second key and a costly one behind it",
      behind:
        fx("rsa-cert.pem") +
        fx("ec-key.pem") +
        pemOf("DSA PRIVATE KEY", pkcs8OfLength(DSA_DER, 30_000)),
    },
  ])(
    "the text node reads is a block of no key and then the caller's up to the end of the key's block: $what",
    ({ behind }) => {
      const upToKey = `a line\n${fx("p384-cert.pem")}${fx("rsa-key.pem")}`;
      const texts: boolean[] = [];
      const real = vi.mocked(createPrivateKey).getMockImplementation() as typeof createPrivateKey;
      vi.mocked(createPrivateKey).mockImplementation((input) => {
        const { key, format } = input as { key: Buffer; format: string };
        if (format === "pem") texts.push(key.toString("latin1") === NO_KEY_BLOCK + upToKey);
        return real(input);
      });
      try {
        expect(spkiOf(privateKeyFromPem(upToKey + behind))).toBe(spkiOf(fx("rsa-key.pem")));
      } finally {
        vi.mocked(createPrivateKey).mockImplementation(real);
      }

      expect(texts).toEqual([true]);
    },
  );

  it("a caller's own bytes are read where they stand and left as they were", () => {
    const bytes = Buffer.from(fx("ec-key.pem"));

    expect(spkiOf(privateKeyFromPem(bytes))).toBe(spkiOf(fx("ec-key.pem")));

    expect(bytes.toString("utf8") === fx("ec-key.pem")).toBe(true);
    expect(handedOut()).toEqual([]);
  });

  it("where the import of the text throws, the bytes are zero all the same", () => {
    const real = vi.mocked(createPrivateKey).getMockImplementation() as typeof createPrivateKey;
    vi.mocked(createPrivateKey)
      .mockImplementationOnce(real)
      .mockImplementationOnce(() => {
        throw new Error("harpoc-import-failure-52b8");
      });

    expect(privateKeyFromPem(fx("rsa-key.pem"))).toBeUndefined();

    expect(handedToNode().map(allZero)).toEqual([true, true]);
  });
});

describe("privateKeyFromPem — an EC key's parameters and the length of its scalar", () => {
  it.each(CURVES.flatMap((curve) => EXPLICIT_FORMS.map((form) => ({ curve, form }))))(
    "an ECDSA key whose parameters stand in full is refused and node asked nothing, though it reads the key: $curve, $form",
    ({ curve, form }) => {
      const pem = EXPLICIT_EC_FORMS[form](ecdsaParts(curve));
      expect(createPrivateKey(pem).asymmetricKeyType).toBe("ec");

      expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
      expect(askedAbout(pem + UNREAD_KEY_PEM)).toEqual(NOTHING_ASKED);
    },
  );

  it("a key on a field that is no prime, which node reads, is refused and node asked nothing", () => {
    const scalar = ecdsaParts("nistp256").d;
    const pem = pemOf("PRIVATE KEY", ecKeyDer({ scalar, outside: noPrimeFieldParameters() }));
    expect(createPrivateKey(pem).asymmetricKeyType).toBe("ec");

    expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
  });

  it("a key by whose whole scalar node would multiply, at a cost that grows with its length, is refused and node asked nothing, a sound key behind it or not, under each identifier and label node reads it by", () => {
    const parameters = shortOrderParameters();
    const scalar = Buffer.alloc(600, 0x5a);
    const { named } = ecParametersOf("nistp256");
    const sound = privateKey.export(PKCS8_PEM) as string;
    const keys = [
      ...(["EC", "SM2"] as const).flatMap((algorithm) => [
        { der: ecKeyDer({ scalar, outside: parameters, algorithm }), algorithm },
        { der: ecKeyDer({ scalar, outside: named, inside: parameters, algorithm }), algorithm },
      ]),
      { der: ecKeyDer({ scalar, inside: parameters }), algorithm: "SEC1" },
    ];
    const asked = keys.flatMap(({ der, algorithm }) =>
      LABELS_OF_AN_EC_KEY[algorithm as keyof typeof LABELS_OF_AN_EC_KEY].map((label) => ({
        alone: askedAbout(pemOf(label, der)),
        inFront: askedAbout(pemOf(label, der) + sound),
      })),
    );

    expect(asked).toEqual(asked.map(() => ({ alone: NOTHING_ASKED, inFront: NOTHING_ASKED })));
  });

  it.each(EC_FORMS)(
    "parameters named as inherited, a NULL, are refused and node asked nothing, which reads no such key: $curve, $form",
    ({ curve, form }) => {
      const { d: scalar, point } = ecdsaParts(curve);
      const NULL = Buffer.from([0x05, 0x00]);
      const der = ecKeyDer({ scalar, point, [form === "SEC1" ? "inside" : "outside"]: NULL });
      const pem = pemOf(form === "SEC1" ? "EC PRIVATE KEY" : "PRIVATE KEY", der);
      expect(() => createPrivateKey(pem)).toThrow();

      expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
    },
  );

  it.each(EC_FORMS)(
    "node is asked about a scalar of 83 bytes behind zero bytes, and of one a byte longer nothing: $curve, $form",
    ({ curve, form }) => {
      const pemOfScalar = (bytes: number): string => {
        const d = Buffer.concat([Buffer.alloc(5), Buffer.alloc(bytes, 0x5a)]);
        return ECDSA_PEM_FORMS[form]({ ...ecdsaParts(curve), d });
      };

      expect(askedAbout(pemOfScalar(83)).ders).toHaveLength(1);
      expect(askedAbout(pemOfScalar(84))).toEqual(NOTHING_ASKED);
    },
  );
});

describe("privateKeyFromPem — a key whose lengths are left open", () => {
  const { named } = ecParametersOf("nistp256");
  const own = ecdsaParts("nistp256");
  const sound = { scalar: own.d, point: own.point, outside: named };
  const behind = privateKey.export(PKCS8_PEM) as string;

  it.each(
    [0, 60, 61, 7000].flatMap((levels) =>
      (["EC", "SM2"] as const).map((algorithm) => ({ levels, algorithm })),
    ),
  )(
    "a key by whose whole scalar node would multiply is refused and node asked nothing, a sound key behind it or not, however deep a value nests in its attributes: $levels levels, $algorithm's identifier",
    ({ levels, algorithm }) => {
      const scalar = Buffer.alloc(600, 0x5a);
      const der = openEcPkcs8({ scalar, outside: shortOrderParameters(), algorithm }, levels);

      for (const pem of [der, withOpenOuterLength(der)].map((of) => pemOf("PRIVATE KEY", of))) {
        expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
        expect(askedAbout(pem + behind)).toEqual(NOTHING_ASKED);
      }
    },
  );

  it.each([0, 60, 61, 7000])(
    "a sound key so written is read, as node reads it, since nothing of what stands behind the key is: %i levels",
    (levels) => {
      const der = openEcPkcs8(sound, levels);
      const pem = pemOf("PRIVATE KEY", der);

      expect(askedAbout(pem)).toEqual({ read: true, ders: [der.length], texts: 1 });
      expect(spkiOf(privateKeyFromPem(pem))).toBe(spkiOf(ECDSA_PEM_FORMS["PKCS#8"](own)));
    },
  );

  it.each([
    { length: "left open", isOpen: true },
    { length: "given", isOpen: false },
  ])(
    "a sound key whose string is in 4096 pieces is read, and one of a piece more, which node reads too, is refused, node asked nothing, a sound key behind it or not: its length $length",
    ({ isOpen }) => {
      const [within, over] = [4096, 4097].map((pieces) =>
        ecPkcs8InPieces(sound, pieces, isOpen),
      ) as [Buffer, Buffer];
      expect(createPrivateKey(pemOf("PRIVATE KEY", over)).asymmetricKeyType).toBe("ec");

      const read = { read: true, ders: [within.length], texts: 1 };
      expect(askedAbout(pemOf("PRIVATE KEY", within))).toEqual(read);
      expect(askedAbout(pemOf("PRIVATE KEY", over))).toEqual(NOTHING_ASKED);
      expect(askedAbout(pemOf("PRIVATE KEY", over) + behind)).toEqual(NOTHING_ASKED);
    },
  );
});

describe("privateKeyFromPem — a block whose outer length is left open", () => {
  const sound = privateKey.export(PKCS8_PEM) as string;

  it("a block that node would read header by header is refused and node asked nothing, alone and as many of it as the text's cap takes in front of a sound key; with its length given the text ends there too, node asked once about an EC key's and nothing about an RSA key's, whose reader cannot walk what stands behind its numbers", () => {
    for (const { label, der } of blocksOfManyPieces(ecdsaParts("nistp256"), rsaParts(1024))) {
      const open = pemOf(label, withOpenOuterLength(der));
      const most = Math.floor((MAX_PEM_TEXT_BYTES - sound.length) / open.length);
      expect(most).toBeGreaterThan(1);
      expect(askedAbout(open)).toEqual(NOTHING_ASKED);
      expect(askedAbout(open.repeat(most) + sound)).toEqual(NOTHING_ASKED);

      const given = pemOf(label, der).repeat(most) + sound;
      const ders = label === "EC PRIVATE KEY" ? [der.length] : [];
      expect(askedAbout(given)).toEqual({ read: false, ders, texts: 0 });
    }
  });

  it.each([
    { label: "PRIVATE KEY", what: "an EC key", make: () => own("ec", "pkcs8") },
    { label: "EC PRIVATE KEY", what: "an EC key's SEC1", make: () => own("ec", "sec1") },
    { label: "RSA PRIVATE KEY", what: "an RSA key's PKCS#1", make: () => own("rsa", "pkcs1") },
    { label: "PRIVATE KEY", what: "an ML-DSA key", make: () => own("ml-dsa-44", "pkcs8") },
    { label: "PRIVATE KEY", what: "a DSA key", make: () => DSA_DER },
    { label: "DSA PRIVATE KEY", what: "an older DSA key", make: () => OLDER_DSA },
  ])("$what so written, which node reads, is refused and node asked nothing", ({ label, make }) => {
    const pem = pemOf(label, withOpenOuterLength(make()));
    expect(createPrivateKey(pem).type).toBe("private");

    expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
    expect(askedAbout(pem + sound)).toEqual(NOTHING_ASKED);
  });

  function own(kind: "ec" | "rsa" | "ml-dsa-44", type: "pkcs8" | "sec1" | "pkcs1"): Buffer {
    const { privateKey: key } =
      kind === "ec"
        ? generateKeyPairSync("ec", { namedCurve: "P-256" })
        : kind === "rsa"
          ? generateKeyPairSync("rsa", { modulusLength: 1024 })
          : generateKeyPairSync("ml-dsa-44");
    return key.export({ type: type as "pkcs8", format: "der" });
  }
});

describe("privateKeyFromPem — the blocks under a private key's label in a text", () => {
  const sound = privateKey.export(PKCS8_PEM) as string;
  const ec = ecdsaParts("nistp256");
  const { named } = ecParametersOf("nistp256");
  const underSm2 = ecKeyDer({ scalar: ec.d, outside: named, algorithm: "SM2" });

  it.each([
    { what: "an EC key under SM2's identifier", block: pemOf("PRIVATE KEY", underSm2) },
    { what: "the same behind a short header", block: pemOf("PRIVATE KEY", underSm2, "a: b\n\n") },
    {
      what: "an EC key under SM2's label",
      block: pemOf("SM2 PRIVATE KEY", ecKeyDer({ scalar: ec.d, inside: named })),
    },
    { what: "a key of another type than its label's", block: pemOf("EC PRIVATE KEY", DH_DER) },
    {
      what: "an EC key's structure that holds no key",
      block: pemOf("EC PRIVATE KEY", Buffer.from("3006020101040130", "hex")),
    },
    { what: "a curve's name", block: pemOf("EC PARAMETERS", named) },
    { what: "bytes of no key", block: pemOf("PRIVATE KEY", Buffer.from("no key at all")) },
    {
      what: "a key under a label of the older reader alone",
      block: pemOf("ec PRIVATE KEY", ecKeyDer({ scalar: ec.d, inside: named })),
    },
    { what: "a key under a label no reader knows", block: pemOf("OLD PRIVATE KEY", DH_DER) },
  ])(
    "each counts among the eight up to the key, the key too, whatever it holds: $what",
    ({ block }) => {
      const read = askedAbout(block.repeat(7) + sound);
      expect({ ...read, ders: read.ders.at(-1) }).toEqual({ read: true, ders: 48, texts: 1 });

      const refused = { read: false, texts: 0 };
      expect(askedAbout(block.repeat(8) + sound)).toMatchObject(refused);
      expect(askedAbout(block.repeat(9) + sound)).toMatchObject(refused);
      expect(askedAbout(block.repeat(9))).toMatchObject(refused);
    },
  );

  it("nine EC keys under SM2's identifier, by each of which node multiplies as it reads the text, are refused and node asked nothing, a sound key behind them or not", () => {
    const nine = pemOf("PRIVATE KEY", underSm2).repeat(9);

    expect(askedAbout(nine)).toEqual(NOTHING_ASKED);
    expect(askedAbout(nine + sound)).toEqual(NOTHING_ASKED);
  });

  it("a certificate chain and other blocks under a label that is no private key's are not counted, nor what stands behind the key", () => {
    const chain = fx("p384-cert.pem").repeat(12);
    const others = ["PUBLIC KEY", "EC private key", "PRIVATE KEYS", "OLD PRIVATE KEY BLOCK"]
      .map((label) => pemOf(label, underSm2).repeat(12))
      .join("");
    const read = { read: true, ders: [48], texts: 1 };

    expect(askedAbout(chain + others + sound)).toEqual(read);
    expect(askedAbout(sound + pemOf("PRIVATE KEY", underSm2).repeat(12))).toEqual(read);
  });
});

describe("privateKeyFromPem — node's older reader", () => {
  const sound = privateKey.export(PKCS8_PEM) as string;
  const first = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  const last = generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey;
  const lastPem = last.export(PKCS8_PEM) as string;
  const endsDecoder = mlDsaPemOfNoKey();
  const nodeReads = (text: string): string => {
    try {
      return spkiOf(createPrivateKey(text));
    } catch {
      return "no key";
    }
  };
  const costly = pkcs8OfLength(DSA_DER, 9000);

  it.each(["ec PRIVATE KEY", "eC PRIVATE KEY", "Rsa PRIVATE KEY"])(
    "node itself, where its decoder ends at a block, starts anew and answers the first key under a label its older reader takes: %s",
    (label) => {
      const own = label.startsWith("R")
        ? generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey
        : first;
      const under = pemOf(label, own.export(DER));

      expect(nodeReads(under + endsDecoder + lastPem)).toBe(spkiOf(own));
      expect(nodeReads(under + lastPem)).toBe(spkiOf(last));
      expect(nodeReads(endsDecoder + lastPem)).toBe("no key");
    },
  );

  it("node's decoder knows no label in another case, so that a key under one is read by its older reader alone, and one under a name that is no type's by neither", () => {
    const der = first.export({ type: "sec1", format: "der" });

    expect(nodeReads(pemOf("ec PRIVATE KEY", der))).toBe(spkiOf(first));
    expect(nodeReads(pemOf("ec PRIVATE KEY", der) + lastPem)).toBe(spkiOf(last));
    for (const label of ["sm2 PRIVATE KEY", "OLD PRIVATE KEY", "ec private key"]) {
      expect(nodeReads(pemOf(label, der))).toBe("no key");
      expect(nodeReads(pemOf(label, der) + endsDecoder + lastPem)).toBe("no key");
    }
  });

  it("behind a block of no key under PRIVATE KEY node's older reader reads nothing, and its decoder passes that block over", () => {
    const under = pemOf("ec PRIVATE KEY", first.export({ type: "sec1", format: "der" }));

    expect(nodeReads(NO_KEY_BLOCK + under)).toBe("no key");
    expect(nodeReads(NO_KEY_BLOCK + under + endsDecoder + lastPem)).toBe("no key");
    expect(nodeReads(NO_KEY_BLOCK + lastPem)).toBe(spkiOf(last));
  });

  it.each(["dsa PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "OLD PRIVATE KEY"])(
    "a costly key under %s, a block at which node's decoder ends and a sound key: the text ends at its first block, node asked nothing",
    (label) => {
      const text = pemOf(label, costly) + endsDecoder + sound;

      expect(askedAbout(text)).toEqual(NOTHING_ASKED);
      expect(askedAbout(pemOf(label, costly) + sound)).toEqual(NOTHING_ASKED);
    },
  );

  it("a block of whose bytes node makes no key ends the text, the text not read; a sound key of its type is read", () => {
    const asked = askedAbout(endsDecoder + sound);
    expect(asked).toEqual({ read: false, ders: [2588], texts: 0 });
    expect(askedAbout(UNREAD_KEY_PEM + sound)).toEqual({ read: false, ders: [46], texts: 0 });

    const own = generateKeyPairSync("ml-dsa-44").privateKey;
    expect(spkiOf(privateKeyFromPem((own.export(PKCS8_PEM) as string) + sound))).toBe(spkiOf(own));
  });

  it.each(["rsa PRIVATE KEY", "dsa PRIVATE KEY", "ec PRIVATE KEY", "OLD PRIVATE KEY"])(
    "a block under %s is capped as one under a label of the decoder's: 32 KiB of DER in front of a key are passed over, a byte more ends the text",
    (label) => {
      const bytes = (length: number): string => pemOf(label, Buffer.alloc(length, 7));

      expect(askedAbout(bytes(32 * 1024) + sound)).toEqual({ read: true, ders: [48], texts: 1 });
      expect(askedAbout(bytes(32 * 1024 + 1) + sound)).toEqual(NOTHING_ASKED);
    },
  );

  it.each(
    [
      "EC PRIVATE KEY",
      "RSA PRIVATE KEY",
      "EC PARAMETERS",
      "dsa PRIVATE KEY",
      "OLD PRIVATE KEY",
    ].flatMap(
      (label) =>
        [
          { label, type: "DSA", der: DSA_DER },
          { label, type: "Diffie-Hellman", der: DH_DER },
          { label, type: "X9.42 Diffie-Hellman", der: x942DhPkcs8(DSA_DER) },
        ] as const,
    ),
  )(
    "a $type key under $label, which does not admit it, is passed over at 1152 bytes of DER and ends the text at a byte more",
    ({ label, der }) => {
      const block = (length: number): string => pemOf(label, pkcs8OfLength(der, length));

      expect(askedAbout(block(1152) + sound)).toEqual({ read: true, ders: [48], texts: 1 });
      expect(askedAbout(block(1153) + sound)).toEqual(NOTHING_ASKED);
    },
  );

  it.each(
    ["PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OLD PRIVATE KEY"].flatMap((label) =>
      unlistedPkcs8Keys().map((key) => ({ label, ...key })),
    ),
  )(
    "a PKCS#8 of $what under $label is passed over at 1152 bytes of DER in front of a key, and at a byte more ends the text, node asked nothing; behind the key it is not read",
    ({ label, der }) => {
      const block = (length: number): string => pemOf(label, pkcs8OfLength(der, length));
      const read = { read: true, ders: [48], texts: 1 };

      expect(askedAbout(block(1152) + sound)).toEqual(read);
      expect(askedAbout(sound + block(1153))).toEqual(read);
      expect(askedAbout(block(1153) + sound)).toEqual(NOTHING_ASKED);
    },
  );

  it("a block that begins as a PKCS#8 of an unknown algorithm of an open length is held as one, though no key's string stands behind: passed over at 1152 bytes of DER in front of a key, and at a byte more it ends the text, node asked nothing", () => {
    const block = (bytes: number): string => {
      const der = openAlgorithmWithoutKey(bytes);
      expect(der).toHaveLength(bytes);
      return pemOf("PRIVATE KEY", der);
    };

    expect(askedAbout(block(1152) + sound)).toEqual({ read: true, ders: [48], texts: 1 });
    expect(askedAbout(block(1153) + sound)).toEqual(NOTHING_ASKED);
  });

  it("a key under SM2's identifier beside another curve is passed over in front of a key whatever its scalar's length under the cap: that of a named EC key's alone is judged", () => {
    const { named: outside } = ecParametersOf("nistp256");
    const block = (bytes: number, algorithm: "EC" | "SM2"): string =>
      pemOf("PRIVATE KEY", ecKeyDer({ scalar: Buffer.alloc(bytes, 0x55), outside, algorithm }));

    for (const bytes of [84, 1000]) {
      expect(askedAbout(block(bytes, "SM2") + sound)).toEqual({ read: true, ders: [48], texts: 1 });
      expect(askedAbout(block(bytes, "EC") + sound)).toEqual(NOTHING_ASKED);
    }
  });

  it.each([
    { what: "names its algorithm by no identifier", front: "020100" + "30030201aa" + "0482" },
    { what: "holds no string behind the algorithm", front: "020100" + "300406022b01" + "3082" },
  ])(
    "a block that begins as a PKCS#8 and $what is no key's and keeps the longer cap: 32 KiB of DER in front of a key are passed over, a byte more ends the text",
    ({ front }) => {
      const block = (length: number): string => {
        const start = Buffer.concat([Buffer.from("3082", "hex"), Buffer.alloc(2)]);
        const fields = Buffer.concat([Buffer.from(front, "hex"), Buffer.alloc(2)]);
        const der = Buffer.concat([start, fields], length);
        der.writeUInt16BE(length - start.length, start.length - 2);
        der.writeUInt16BE(length - start.length - fields.length, start.length + fields.length - 2);
        return pemOf("PRIVATE KEY", der);
      };

      expect(askedAbout(block(32 * 1024) + sound)).toEqual({ read: true, ders: [48], texts: 1 });
      expect(askedAbout(block(32 * 1024 + 1) + sound)).toEqual(NOTHING_ASKED);
    },
  );

  it.each([
    "RSA PRIVATE KEY",
    "DSA PRIVATE KEY",
    "rsa PRIVATE KEY",
    "ec PRIVATE KEY",
    "OLD PRIVATE KEY",
  ])(
    "an EC key by whose whole scalar node would multiply ends the text under %s too, in each writing; on its curve's name it is passed over",
    (label) => {
      const scalar = Buffer.alloc(31_000, 0x55);
      const { named } = ecParametersOf("nistp256");
      const writings = [
        ecKeyDer({ scalar, inside: shortOrderParameters() }),
        ecKeyDer({ scalar, outside: shortOrderParameters() }),
        ecKeyDer({ scalar, outside: shortOrderParameters(), algorithm: "SM2" }),
        ecKeyDer({ scalar: scalar.subarray(0, 84), inside: named }),
      ];
      for (const der of writings) {
        expect(askedAbout(pemOf(label, der) + sound)).toEqual(NOTHING_ASKED);
      }

      const onItsName = ecKeyDer({ scalar: ecdsaParts("nistp256").d, inside: named });
      expect(askedAbout(pemOf(label, onItsName) + sound)).toEqual({
        read: true,
        ders: [48],
        texts: 1,
      });
    },
  );
});

describe("privateKeyFromPem — the keys the certificate paths take", () => {
  it.each(CERT_KEYS)("a fixture's key is read, from a text and from its bytes: %s", (name) => {
    const own = spkiOf(fx(name));

    expect(spkiOf(privateKeyFromPem(fx(name)))).toBe(own);
    expect(spkiOf(privateKeyFromPem(Buffer.from(fx(name))))).toBe(own);
  });

  const rsa = (modulusLength: number): KeyObject =>
    generateKeyPairSync("rsa", { modulusLength }).privateKey;
  it.each<{ label: string; make: () => KeyObject }>([
    { label: "RSA 2048", make: () => rsa(2048) },
    { label: "RSA 3072", make: () => rsa(3072) },
    { label: "RSA 4096", make: () => rsa(4096) },
    {
      label: "RSA-PSS 2048",
      make: () => generateKeyPairSync("rsa-pss", { modulusLength: 2048 }).privateKey,
    },
    { label: "ML-DSA-44", make: () => generateKeyPairSync("ml-dsa-44").privateKey },
    { label: "ML-DSA-65", make: () => generateKeyPairSync("ml-dsa-65").privateKey },
    { label: "ML-DSA-87", make: () => generateKeyPairSync("ml-dsa-87").privateKey },
    {
      label: "SLH-DSA-SHA2-128f",
      make: () => generateKeyPairSync("slh-dsa-sha2-128f").privateKey,
    },
    { label: "Ed25519", make: () => generateKeyPairSync("ed25519").privateKey },
    { label: "Ed448", make: () => generateKeyPairSync("ed448").privateKey },
    { label: "X25519", make: () => generateKeyPairSync("x25519").privateKey },
    { label: "DSA 1024", make: () => DSA },
    { label: "DSA 2048", make: () => dsaPair(2048).privateKey },
    { label: "DSA 3072", make: () => dsaPair(3072).privateKey },
    { label: "Diffie-Hellman 2048", make: () => dh("modp14") },
    { label: "Diffie-Hellman 8192", make: () => dh("modp18") },
  ])(
    "a key of a standard size that is no EC key is read, neither its details nor its private DER asked: $label",
    ({ make }) => {
      const own = make();
      const pem = own.export(PKCS8_PEM) as string;
      privateExports.mockClear();

      const read = privateKeyFromPem(pem);

      expect(privateExports).toHaveBeenCalledTimes(0);
      expect(details).toHaveBeenCalledTimes(0);
      expect(spkiOf(read)).toBe(spkiOf(own));
    },
  );

  it.each([
    { bits: 1024, subprime: 160, length: 334 },
    { bits: 2048, subprime: 256, length: 616 },
    { bits: 3072, subprime: 256, length: 872 },
  ] as const)(
    "the fixture's DSA key of $bits bits has a subprime of $subprime and $length bytes of PKCS#8",
    ({ bits, subprime, length }) => {
      const key = dsaPair(bits).privateKey;

      expect(key.asymmetricKeyDetails).toEqual({ modulusLength: bits, divisorLength: subprime });
      expect(key.export(DER)).toHaveLength(length);
    },
  );

  it.each([
    {
      label: "a DSA key as OpenSSL wrote one before PKCS#8",
      form: "DSA PRIVATE KEY",
      der: OLDER_DSA,
    },
    { label: "an X9.42 Diffie-Hellman key", form: "PRIVATE KEY", der: x942DhPkcs8(DSA_DER) },
  ])("$label is read", ({ form, der }) => {
    const pem = pemOf(form, der);
    expect(spkiOf(privateKeyFromPem(pem))).toBe(spkiOf(pem));
  });

  it.each(["P-256", "P-384", "P-521"])("an EC key is read in both forms: %s", (namedCurve) => {
    const pair = generateKeyPairSync("ec", { namedCurve });
    const pem = pair.privateKey.export(PKCS8_PEM) as string;

    for (const form of ["SEC1", "PKCS#8"] as const) {
      const read = privateKeyFromPem(ecKeyOfScalar(pem, (scalar) => scalar, form));
      expect(spkiOf(read)).toBe(spkiOf(pair.privateKey));
    }
  });

  it.each([
    [
      "the text of a PKCS#12 export in front",
      (key: string) =>
        `Bag Attributes\n    friendlyName: a\nKey Attributes: <No Attributes>\n${key}`,
    ],
    ["its certificate in front", (key: string) => fx("rsa-cert.pem") + key],
    [
      "its certificate and Diffie-Hellman parameters behind",
      (key: string) =>
        `${key}${fx("rsa-cert.pem")}${pemOf("DH PARAMETERS", Buffer.from("3008020300fff1020102", "hex"))}`,
    ],
    [
      "the curve's parameters in front",
      () => pemOf("EC PARAMETERS", Buffer.from("06082a8648ce3d030107", "hex")) + fx("ec-key.pem"),
    ],
    ["CR LF line ends", (key: string) => key.replaceAll("\n", "\r\n")],
  ])("a file as a server's tools write it gives its key: %s", (_label, fileOf) => {
    const file = fileOf(fx("rsa-key.pem"));
    expect(spkiOf(privateKeyFromPem(file))).toBe(spkiOf(file));
  });
});

describe("privateKeyFromPem — what bounds node's reading", () => {
  const computed = 1152;
  const any = 32 * 1024;
  const pem = (der: Buffer): string => pemOf("PRIVATE KEY", der);
  const RSA_DER = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export(DER);
  const ML_DSA_DER = generateKeyPairSync("ml-dsa-65").privateKey.export(DER);

  it.each([
    { label: "DSA", der: DSA_DER, cap: computed },
    { label: "Diffie-Hellman", der: DH_DER, cap: computed },
    { label: "X9.42 Diffie-Hellman", der: x942DhPkcs8(DSA_DER), cap: computed },
    { label: "RSA", der: RSA_DER, cap: any },
    { label: "ML-DSA", der: ML_DSA_DER, cap: any },
  ])(
    "a $label key of $cap bytes of DER is read, and of a byte more node is asked nothing",
    ({ der, cap }) => {
      expect(askedAbout(pem(pkcs8OfLength(der, cap)))).toEqual({
        read: true,
        ders: [cap],
        texts: 1,
      });
      expect(askedAbout(pem(pkcs8OfLength(der, cap + 1)))).toEqual({
        read: false,
        ders: [],
        texts: 0,
      });
    },
  );

  it("a DSA key of numbers over the cap is refused and node asked nothing, also in front of a sound key", () => {
    const long = pem(pkcs8OfLength(DSA_DER, computed + 1));
    expect(askedAbout(long + fx("ec-key.pem"))).toEqual({ read: false, ders: [], texts: 0 });
  });

  it("an older DSA key, whose public part node does not compute, is bounded as any other key", () => {
    const big = (bytes: number): Buffer => {
      const number = randomBytes(bytes);
      number[0] = 0x7f;
      number[bytes - 1] = 0x01;
      return Buffer.concat([Buffer.from([0x02, 0x82, bytes >> 8, bytes & 0xff]), number]);
    };
    const integers = Buffer.concat([
      Buffer.from("020100", "hex"),
      ...Array.from({ length: 5 }, () => big(1000)),
    ]);
    const der = Buffer.concat([
      Buffer.from([0x30, 0x82, integers.length >> 8, integers.length & 0xff]),
      integers,
    ]);
    expect(askedAbout(pemOf("DSA PRIVATE KEY", der))).toEqual({
      read: true,
      ders: [der.length],
      texts: 1,
    });
  });

  it.each([
    [
      "behind a block with a longer header",
      pemOf("CERTIFICATE", randomBytes(48), "Comment: a block\n\n"),
    ],
    [
      "behind an encrypted key",
      generateKeyPairSync("ed25519").privateKey.export({
        ...PKCS8_PEM,
        cipher: "aes-256-cbc",
        passphrase: "a",
      }) as string,
    ],
    [
      "behind a long block of no key under a key's label",
      pemOf("PRIVATE KEY", Buffer.alloc(any + 1, 7)),
    ],
  ])("a sound key is refused, and node asked nothing: %s", (_label, front) => {
    expect(askedAbout(front + fx("ec-key.pem"))).toEqual({ read: false, ders: [], texts: 0 });
  });
});

describe("privateKeyFromPem — the primes of an RSA key against its modulus", () => {
  const sound = privateKey.export(PKCS8_PEM) as string;
  const forms = Object.entries({ ...RSA_PEM_FORMS, "PKCS#8 of RSA-PSS": rsaPssPem }).map(
    ([form, pemOfKey]) => ({ form, pemOfKey }),
  );

  it.each(forms.flatMap((form) => rsaKeysOverTheirModulus().map((made) => ({ ...form, ...made }))))(
    "a key with $what is refused and node asked nothing, a sound key behind it or not: $form",
    ({ pemOfKey, key }) => {
      const pem = pemOfKey(key);
      expect(createPrivateKey(pem).type).toBe("private");

      expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
      expect(askedAbout(pem + sound)).toEqual(NOTHING_ASKED);
    },
  );

  it("a key of 16384 bits with each private number as long as its modulus is refused and node asked nothing", () => {
    const pem = RSA_PEM_FORMS["PKCS#8"](rsaNumbersAsLongAsTheirModulus(rsa16384Parts()));

    expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
  });

  it.each(
    forms.flatMap((form) => rsaKeysWithinTheirModulus().map((made) => ({ ...form, ...made }))),
  )("$what is read and signs verifiably: $form", ({ pemOfKey, key, length }) => {
    const read = privateKeyFromPem(pemOfKey(key, length)) as KeyObject;

    const signature = cryptoSign("sha256", MESSAGE, read);
    expect(cryptoVerify("sha256", MESSAGE, createPublicKey(read), signature)).toBe(true);
  });
});

describe("privateKeyFromPem — an RSA key at the limits of the reader's walk", () => {
  const behind = privateKey.export(PKCS8_PEM) as string;
  const sound = rsaKeysWithinTheirModulus()[0]?.key as RsaNumbers;
  const long = rsaKeysOverTheirModulus()[0]?.key as RsaNumbers;

  it.each(
    RSA_FORMS_AT_THE_READERS_LIMIT.flatMap((form) => [
      { ...form, whose: "a sound key", key: sound },
      { ...form, whose: "a key of primes over their modulus", key: long },
    ]),
  )(
    "$whose in $what and one more, which node reads, is refused and node asked nothing, a sound key behind it or not",
    ({ pemOf: write, key }) => {
      const pem = write(key, 1);
      expect(createPrivateKey(pem).asymmetricKeyType).toBe("rsa");

      expect(askedAbout(pem)).toEqual(NOTHING_ASKED);
      expect(askedAbout(pem + behind)).toEqual(NOTHING_ASKED);
    },
  );

  it.each(RSA_FORMS_AT_THE_READERS_LIMIT)(
    "in $what a sound key is read and signs verifiably, and one of primes over their modulus is refused, node asked nothing",
    ({ pemOf: write }) => {
      const read = privateKeyFromPem(write(sound, 0)) as KeyObject;

      const signature = cryptoSign("sha256", MESSAGE, read);
      expect(cryptoVerify("sha256", MESSAGE, createPublicKey(read), signature)).toBe(true);
      expect(askedAbout(write(long, 0))).toEqual(NOTHING_ASKED);
    },
  );

  it("a list of further primes behind an open length has no limit but the block's: a key of 820 is read, as node reads it", () => {
    expect(askedAbout(rsaPemOfOpenPrimes(820))).toMatchObject({ read: true, texts: 1 });
  });
});

describe("privateKeyFromPem — the cap of a key's text", () => {
  const own = fx("ec-key.pem");
  const OVER_THE_CAP = "Certificate invalid: private key PEM is over 262144 bytes";

  it.each([
    { given: "a text", as: (text: string): string | Buffer => text },
    { given: "a caller's bytes", as: (text: string): string | Buffer => Buffer.from(text) },
  ])(
    "$given of 262144 bytes, white space behind a sound key, is read, and one of a byte more is refused CERT_INVALID in words that name the limit alone, the reader not called",
    async ({ as }) => {
      const atCap = own.padEnd(MAX_PEM_TEXT_BYTES);
      expect(spkiOf(privateKeyFromPem(as(atCap)))).toBe(spkiOf(own));
      vi.mocked(takePemKey).mockClear();
      resetHandedOut();

      const err = await expectVaultError(
        () => privateKeyFromPem(as(`${atCap} `)),
        ErrorCode.CERT_INVALID,
      );

      expect(err.message).toBe(OVER_THE_CAP);
      expect(vi.mocked(takePemKey)).toHaveBeenCalledTimes(0);
      expect(handedOut()).toHaveLength(0);
    },
  );

  it("counts the bytes of the text in UTF-8, not its characters", async () => {
    const even = own.padEnd(own.length + (own.length % 2));
    const atCap = even + "é".repeat((MAX_PEM_TEXT_BYTES - even.length) / 2);
    expect(atCap.length).toBeLessThan(MAX_PEM_TEXT_BYTES);

    expect(spkiOf(privateKeyFromPem(atCap))).toBe(spkiOf(own));
    const err = await expectVaultError(
      () => privateKeyFromPem(`${atCap} `),
      ErrorCode.CERT_INVALID,
    );

    expect(err.message).toBe(OVER_THE_CAP);
  });
});

describe("privateKeyFromPem — a text without a key it can answer", () => {
  it.each([
    ["no PEM", "not a key"],
    ["an empty text", ""],
    ["a certificate alone", fx("ec-cert.pem")],
    ["a block that holds no key", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"],
    [
      "an encrypted key",
      privateKey.export({ ...PKCS8_PEM, cipher: "aes-256-cbc", passphrase: "a" }) as string,
    ],
  ])("it is answered with none, and node asked nothing: %s", (_label, text) => {
    expect(askedAbout(text)).toEqual({ read: false, ders: [], texts: 0 });
  });

  it.each([undefined, null, 7, {}])(
    "what code without the types hands in place of a text is answered with none: %s",
    (value) => {
      expect(privateKeyFromPem(value as never)).toBeUndefined();
    },
  );

  it("a block with the shape of a key from which node makes none is asked about once", () => {
    expect(askedAbout(UNREAD_KEY_PEM)).toMatchObject({ read: false, texts: 0 });
    expect(handedToNode()).toHaveLength(1);
  });
});
