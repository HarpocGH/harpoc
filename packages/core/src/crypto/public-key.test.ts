import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  X509Certificate,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { atInfinity, longScalarKey, overPublicKey, watchKeyDetails } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { MockInstance } from "vitest";
import { CURVES, ecdsaParts, NODE_CURVE } from "../injection/__fixtures__/openssh-containers.js";
import {
  ECDSA_PEM_FORMS,
  ecKeyDer,
  noPrimeFieldParameters,
} from "../injection/__fixtures__/pem-keys.js";
import {
  describeKeyOfUnnamedCurve,
  describePublicKey,
  haveSamePublicPart,
  spkiDerOf,
} from "./public-key.js";

const SPKI = { type: "spki", format: "der" } as const;
const CERTS = new URL("../__fixtures__/certs/", import.meta.url);
const fx = (name: string): string => readFileSync(new URL(name, CERTS), "utf8");
const P384 = fx("p384-cert.pem");
/** An uncompressed point, the last field of a SubjectPublicKeyInfo. */
const P384_POINT_BYTES = 97;

const infinityOn = (namedCurve: string): Buffer =>
  atInfinity(generateKeyPairSync("ec", { namedCurve }).publicKey.export(SPKI));
const keyOf = (spki: Buffer): KeyObject =>
  createPublicKey({ key: spki, format: "der", type: "spki" });

/** A sound EC key and one of its point whose scalar is longer than the curve, each as node itself reads it. */
function soundAndLong(namedCurve: string): { sound: KeyObject; long: KeyObject } {
  const { privateKey: sound } = generateKeyPairSync("ec", { namedCurve });
  const pem = sound.export({ type: "pkcs8", format: "pem" }) as string;
  return { sound, long: createPrivateKey(longScalarKey(pem)) };
}

let details: MockInstance<() => KeyObject["asymmetricKeyDetails"]>;

beforeEach(() => {
  details = watchKeyDetails();
});

afterEach(() => {
  details.mockRestore();
});

describe("describePublicKey", () => {
  it.each(["P-256", "P-384", "P-521", "secp256k1"])(
    "a key whose point is the one at infinity has no descriptor, a certificate's neither, and node is asked for no details of it: %s",
    (namedCurve) => {
      const spki = infinityOn(namedCurve);
      expect(keyOf(spki).asymmetricKeyType).toBe("ec");

      expect(describePublicKey(keyOf(spki))).toBeNull();
      expect(describePublicKey(new X509Certificate(overPublicKey(P384, spki)))).toBeNull();

      expect(details).toHaveBeenCalledTimes(0);
    },
  );

  it.each(["P-256", "P-384", "P-521"])(
    "a private key whose scalar is longer than its curve, read by node and by no guard, has no descriptor, and node is asked for no details of it: %s",
    (namedCurve) => {
      const { long } = soundAndLong(namedCurve);
      expect([long.type, long.asymmetricKeyType]).toEqual(["private", "ec"]);

      const descriptor = describePublicKey(long);

      expect(details).toHaveBeenCalledTimes(0);
      expect(descriptor).toBeNull();
    },
  );

  it.each(["nistp256", "nistp384", "nistp521"] as const)(
    "a private key of a scalar of zero, for which node computes the point at infinity, has no descriptor, its public key neither, and node is asked for no details of them: %s",
    (curve) => {
      const own = ecdsaParts(curve);
      const zero = { ...own, d: Buffer.alloc(own.d.length) };
      const key = createPrivateKey(ECDSA_PEM_FORMS["PKCS#8"](zero, null));
      expect(() => createPublicKey(key).export(SPKI)).not.toThrow();

      const descriptors = [key, createPublicKey(key)].map((of) => describePublicKey(of));

      expect(details).toHaveBeenCalledTimes(0);
      expect(descriptors).toEqual([null, null]);
    },
  );

  it.each(CURVES)(
    "a key whose curve's parameters stand in full has no descriptor, a certificate's neither, and node is asked for no details of it: %s",
    (curve) => {
      const { privateKey, publicKey } = generateKeyPairSync("ec", {
        namedCurve: NODE_CURVE[curve],
        paramEncoding: "explicit",
      });
      const certificate = new X509Certificate(overPublicKey(P384, publicKey.export(SPKI)));

      const descriptors = [privateKey, publicKey, certificate].map((of) => describePublicKey(of));

      expect(details).toHaveBeenCalledTimes(0);
      expect(descriptors).toEqual([null, null, null]);
    },
  );

  it("a key on a field that is no prime, whose point node writes and does not read again, has no descriptor", () => {
    const scalar = ecdsaParts("nistp256").d;
    const der = ecKeyDer({ scalar, outside: noPrimeFieldParameters() });
    const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    const spki = createPublicKey(key).export(SPKI);
    expect(() => keyOf(spki)).toThrow();

    const descriptor = describePublicKey(key);

    expect(details).toHaveBeenCalledTimes(0);
    expect(descriptor).toBeNull();
  });

  it.each(["P-256", "P-384", "P-521"])(
    "an EC key handed over is asked for no details, the public key node makes of such a private one among them: it is named by a key made anew of its SubjectPublicKeyInfo: %s",
    (namedCurve) => {
      const { sound, long } = soundAndLong(namedCurve);
      const handed = [createPublicKey(long), createPublicKey(sound), sound];

      const descriptors = handed.map((key) => describePublicKey(key));

      const asked = details.mock.contexts as unknown[];
      expect(handed.map((key) => asked.includes(key))).toEqual([false, false, false]);
      const own = { type: "ec", curve: createPublicKey(sound).asymmetricKeyDetails?.namedCurve };
      expect(descriptors).toEqual([own, own, own]);
    },
  );

  it.each([
    ["ec-cert.pem", { type: "ec", curve: "prime256v1", bits: undefined }],
    ["p384-cert.pem", { type: "ec", curve: "secp384r1", bits: undefined }],
    ["rsa-cert.pem", { type: "rsa", curve: undefined, bits: 2048 }],
    ["ml-dsa-65-cert.pem", { type: "ml-dsa-65", curve: undefined, bits: undefined }],
  ])("a certificate's key is described as node names it: %s", (name, descriptor) => {
    const certificate = new X509Certificate(fx(name));

    expect(describePublicKey(certificate)).toEqual(descriptor);
    expect(describePublicKey(certificate.publicKey)).toEqual(descriptor);
  });

  it.each([1024, 2048, 2050, 3072, 4096])(
    "an RSA key's size is node's own, and node is asked for no details of it: %i bits",
    (modulusLength) => {
      for (const { privateKey, publicKey } of [
        generateKeyPairSync("rsa", { modulusLength }),
        generateKeyPairSync("rsa-pss", { modulusLength }),
      ]) {
        const type = publicKey.asymmetricKeyType;

        expect(describePublicKey(publicKey)).toEqual({ type, bits: modulusLength });
        expect(describePublicKey(privateKey)).toEqual({ type, bits: modulusLength });
        expect(details).toHaveBeenCalledTimes(0);
        expect(publicKey.asymmetricKeyDetails?.modulusLength).toBe(modulusLength);
        details.mockClear();
      }
    },
  );

  it("a private key is described by its public part", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
    expect(describePublicKey(privateKey)).toEqual({ type: "ec", curve: "secp384r1" });
  });

  it("a certificate whose key node cannot read has no descriptor", () => {
    const spki = createPublicKey(P384).export(SPKI);
    spki.fill(0xff, spki.length - 96);
    const certificate = new X509Certificate(overPublicKey(P384, spki));
    expect(() => certificate.publicKey).toThrow();

    expect(describePublicKey(certificate)).toBeNull();
  });
});

describe("describeKeyOfUnnamedCurve", () => {
  it.each(CURVES)(
    "names a key whose curve's parameters stand in full by its type alone, a certificate's too, and asks node for no details of it: %s",
    (curve) => {
      const { privateKey, publicKey } = generateKeyPairSync("ec", {
        namedCurve: NODE_CURVE[curve],
        paramEncoding: "explicit",
      });
      const certificate = new X509Certificate(overPublicKey(P384, publicKey.export(SPKI)));

      const descriptors = [privateKey, publicKey, certificate].map((of) =>
        describeKeyOfUnnamedCurve(of),
      );

      expect(details).toHaveBeenCalledTimes(0);
      expect(descriptors).toEqual([{ type: "ec" }, { type: "ec" }, { type: "ec" }]);
    },
  );

  it.each([
    { what: "an EC key of a named curve", of: () => new X509Certificate(P384) },
    { what: "a key of another type", of: () => new X509Certificate(fx("rsa-cert.pem")) },
    {
      what: "a key whose point is the one at infinity",
      of: () => new X509Certificate(overPublicKey(P384, infinityOn("P-384"))),
    },
    {
      what: "a certificate whose key node cannot read",
      of: () => {
        const spki = createPublicKey(P384).export(SPKI);
        return new X509Certificate(overPublicKey(P384, spki.fill(0xff, spki.length - 96)));
      },
    },
  ])("answers null for $what", ({ of }) => {
    expect(describeKeyOfUnnamedCurve(of())).toBeNull();
    expect(details).toHaveBeenCalledTimes(0);
  });
});

describe("haveSamePublicPart", () => {
  it.each([
    {
      what: "the point at infinity",
      make: () => ({ key: keyOf(infinityOn("P-384")), ofItsPoint: keyOf(infinityOn("P-384")) }),
    },
    {
      what: "its curve's parameters in full",
      make: () => {
        const named = createPublicKey(P384).export(SPKI);
        const key = generateKeyPairSync("ec", {
          namedCurve: "P-384",
          paramEncoding: "explicit",
        }).publicKey;
        const point = key.export(SPKI).subarray(-P384_POINT_BYTES);
        const ofItsPoint = keyOf(Buffer.concat([named.subarray(0, -P384_POINT_BYTES), point]));
        return { key, ofItsPoint };
      },
    },
    {
      what: "a scalar longer than its curve",
      make: () => {
        const { sound, long } = soundAndLong("P-384");
        return { key: long, ofItsPoint: sound };
      },
    },
  ])(
    "an EC key of $what has no equal, neither itself nor another of its point, and node is asked for no details of the two",
    ({ make }) => {
      const { key, ofItsPoint } = make();

      const answers = [
        haveSamePublicPart(key, key),
        haveSamePublicPart(key, ofItsPoint),
        haveSamePublicPart(ofItsPoint, key),
      ];

      expect(details).toHaveBeenCalledTimes(0);
      expect(answers).toEqual([false, false, false]);
    },
  );

  it.each(["P-256", "P-384", "P-521"])(
    "two EC keys handed over are asked for no details: the curve is that of keys made anew of their SubjectPublicKeyInfo: %s",
    (namedCurve) => {
      const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve });

      expect(haveSamePublicPart(publicKey, privateKey)).toBe(true);

      const asked = details.mock.contexts as unknown[];
      expect(asked).toHaveLength(2);
      expect([publicKey, privateKey].map((key) => asked.includes(key))).toEqual([false, false]);
    },
  );
});

it("spkiDerOf answers a private key's public part and a public key alike, and throws for a key node cannot write", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
  expect(spkiDerOf(privateKey)).toEqual(publicKey.export(SPKI));
  expect(spkiDerOf(publicKey)).toEqual(publicKey.export(SPKI));
  expect(() => spkiDerOf(keyOf(infinityOn("P-256")))).toThrow();
});
