import {
  createDiffieHellmanGroup,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import { derChildren } from "@harpoc/shared";
import type { DerTlv } from "@harpoc/shared";
import {
  bytesOf,
  inverse,
  longerThan,
  NODE_CURVE,
  numberOf,
  primeOf,
  rsaParts,
  rsaPartsOfPrimes,
} from "./openssh-containers.js";
import type { EcdsaCurve, EcdsaParts, RsaParts } from "./openssh-containers.js";

const OID_RSA_ENCRYPTION = Buffer.from("06092a864886f70d0101010500", "hex");
const OID_RSASSA_PSS = Buffer.from("06092a864886f70d01010a", "hex");
const OID_EC_PUBLIC_KEY = Buffer.from("06072a8648ce3d0201", "hex");
const OID_ED25519 = Buffer.from("06032b6570", "hex");
const OID_DSA = Buffer.from("06072a8648ce380401", "hex");
const OID_SM2 = Buffer.from("06082a811ccf5501822d", "hex");
const OID_PRIME_FIELD = Buffer.from("06072a8648ce3d0101", "hex");
const OID_X942_DH = Buffer.from("06072a8648ce3e0201", "hex");
const OID_ML_DSA_44 = Buffer.from("0609608648016503040311", "hex");
const OID_CURVE: Record<EcdsaCurve, Buffer> = {
  nistp256: Buffer.from("06082a8648ce3d030107", "hex"),
  nistp384: Buffer.from("06052b81040022", "hex"),
  nistp521: Buffer.from("06052b81040023", "hex"),
};

/** The versions of RFC 5958's PKCS#8: the second is that of a key with a public part. */
const V1 = Buffer.from([0]);
const V2 = Buffer.from([1]);

const END_OF_CONTENTS = Buffer.alloc(2);

/** Node reads a longer line of a PEM text as several. */
const NODE_LINE_BYTES = 254;

const OID_FRIENDLY_NAME = Buffer.from("06092a864886f70d010914", "hex");
/** A `friendlyName` attribute (PKCS#9), long enough to put a key's outer length into the long form. */
const FRIENDLY_NAME = sequence(
  OID_FRIENDLY_NAME,
  element(0x31, element(0x1e, Buffer.alloc(80, 0x61))),
);

/** Attributes in indefinite lengths around a value of a two-byte tag, which node takes. */
const TWO_BYTE_TAG_ATTRIBUTES = Buffer.from(
  "a080308006035504033180" + "1f810003010203" + "000000000000",
  "hex",
);

/** A `PRIVATE KEY` block that holds nothing with the shape of a key. */
const NO_KEY_PEM = pem("PRIVATE KEY", Buffer.from("no key at all"));

/** An Ed25519 PKCS#8 whose string holds no seed: a block with the shape of a key, of which node makes none. */
export const UNREAD_KEY_PEM = pkcs8(
  integer(V1),
  sequence(OID_ED25519),
  octets(Buffer.alloc(32, 7)),
);

/**
 * An ML-DSA-44 PKCS#8 whose expanded key is random bytes: a block of which node makes no key, and at
 * which its decoder ends as it reads a text, so that its older reader starts.
 */
export function mlDsaPemOfNoKey(): string {
  return pkcs8(integer(V1), sequence(OID_ML_DSA_44), octets(octets(randomBytes(2560))));
}

/** What stands in front of a key in files of other programs: a curve's name, and explicit parameters. */
export const EC_PARAMETERS_PEM = pem("EC PARAMETERS", OID_CURVE.nistp256);
export const EXPLICIT_PARAMETERS_PEM = pem(
  "EC PARAMETERS",
  sequence(
    integer(V2),
    sequence(Buffer.from("06072a8648ce3d0101", "hex"), integer(Buffer.alloc(32, 0x7f))),
    sequence(octets(Buffer.alloc(32, 1)), octets(Buffer.alloc(32, 2))),
    octets(Buffer.alloc(65, 4)),
    integer(Buffer.alloc(32, 0x7f)),
  ),
);

function derLength(bytes: number): Buffer {
  if (bytes < 0x80) return Buffer.from([bytes]);
  if (bytes < 0x100) return Buffer.from([0x81, bytes]);
  return Buffer.from([0x82, bytes >> 8, bytes & 0xff]);
}

function element(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

/** `der`, its tag written in the long form that BER keeps for higher numbers, which node reads as the short one. */
function longTagged(der: Buffer): Buffer {
  const tag = der[0] as number;
  return Buffer.concat([Buffer.from([tag | 0x1f, tag & 0x1f]), der.subarray(1)]);
}

function sequence(...content: Buffer[]): Buffer {
  return element(0x30, ...content);
}

function integer(magnitude: Buffer): Buffer {
  const signed = (magnitude[0] as number) & 0x80 ? [Buffer.alloc(1), magnitude] : [magnitude];
  return element(0x02, ...signed);
}

function octets(content: Buffer): Buffer {
  return element(0x04, content);
}

function bits(content: Buffer): Buffer {
  return element(0x03, Buffer.alloc(1), content);
}

function publicKeyField(publicKey: Buffer): Buffer {
  return element(0x81, Buffer.alloc(1), publicKey);
}

export function pem(label: string, der: Buffer, header = ""): string {
  const lines = der.toString("base64").match(/.{1,64}/g) as string[];
  return `-----BEGIN ${label}-----\n${header}${lines.join("\n")}\n-----END ${label}-----\n`;
}

function pkcs8(...fields: Buffer[]): string {
  return pem("PRIVATE KEY", sequence(...fields));
}

/** The PEM forms of an ECDSA key; each names `point` as its public part, none where it is `null`. */
export const ECDSA_PEM_FORMS = {
  SEC1: (own: EcdsaParts, point: Buffer | null = own.point): string =>
    pem("EC PRIVATE KEY", ecPrivateKey(own, point, element(0xa0, OID_CURVE[own.curve]))),
  "PKCS#8": (own: EcdsaParts, point: Buffer | null = own.point): string =>
    pkcs8(...ecdsaFields(V1, own, point)),
} as const;

/** An EC private key's DER: SEC1 where `outside` is left out, else a PKCS#8 whose algorithm has those parameters. */
export function ecKeyDer(own: {
  scalar: Buffer;
  point?: Buffer;
  outside?: Buffer;
  inside?: Buffer;
  algorithm?: "EC" | "SM2";
}): Buffer {
  const key = sequence(
    integer(Buffer.from([1])),
    octets(own.scalar),
    ...(own.inside ? [element(0xa0, own.inside)] : []),
    ...(own.point ? [element(0xa1, bits(own.point))] : []),
  );
  if (own.outside === undefined) return key;
  const algorithm = own.algorithm === "SM2" ? OID_SM2 : OID_EC_PUBLIC_KEY;
  return sequence(integer(V1), sequence(algorithm, own.outside), octets(key));
}

/** `ber`, of a given outer length, with that length left open, as BER allows; node reads it where it reads `ber`. */
export function withOpenOuterLength(ber: Buffer): Buffer {
  const length = ber[1] as number;
  return openElement(ber[0] as number, ber.subarray(length < 0x80 ? 2 : 2 + (length & 0x7f)));
}

function openElement(tag: number, ...content: Buffer[]): Buffer {
  return Buffer.concat([Buffer.from([tag, 0x80]), ...content, END_OF_CONTENTS]);
}

/**
 * {@link ecKeyDer}'s PKCS#8 with every length left open that encloses another, but the outer one, and
 * behind the key an attribute whose value is `levels` sequences in one another, which node reads. In
 * all `levels` and {@link LEVELS_AROUND_THE_VALUE} lengths without end stand in one another there.
 */
export function openEcPkcs8(
  own: Omit<Parameters<typeof ecKeyDer>[0], "outside"> & { outside: Buffer },
  levels: number,
): Buffer {
  const { outside, algorithm, ...key } = own;
  const identifier = algorithm === "SM2" ? OID_SM2 : OID_EC_PUBLIC_KEY;
  const parameters = outside[0] === 0x30 ? withOpenOuterLength(outside) : outside;
  const value = Buffer.concat([
    Buffer.alloc(2 * levels, Buffer.from([0x30, 0x80])),
    Buffer.alloc(2 * levels),
  ]);
  return sequence(
    integer(V1),
    openElement(0x30, identifier, parameters),
    openElement(0x24, octets(withOpenOuterLength(ecKeyDer(key)))),
    openElement(0xa0, openElement(0x30, OID_FRIENDLY_NAME, openElement(0x31, value))),
  );
}
/** The attributes, the attribute and its set of values. */
export const LEVELS_AROUND_THE_VALUE = 3;

/**
 * Two blocks of which node makes no key, 10 600 strings of one byte in each behind a length without
 * end: an EC key's public part in such pieces, and such pieces behind an RSA key's numbers.
 */
export function blocksOfManyPieces(
  ec: EcdsaParts,
  rsa: RsaParts,
): { label: string; der: Buffer }[] {
  const pieces = Buffer.alloc(3 * 10_600, Buffer.from([0x04, 0x01, 0x00]));
  const ecKey = sequence(
    integer(Buffer.from([1])),
    octets(ec.d),
    element(0xa0, OID_CURVE[ec.curve]),
    openElement(0xa1, openElement(0x23, pieces)),
  );
  const numbers = rsaPrivateKey(rsa);
  const [first] = derChildren(numbers, 0) as [DerTlv];
  const rsaKey = sequence(numbers.subarray(first.start), openElement(0x24, pieces));
  return [
    { label: "EC PRIVATE KEY", der: ecKey },
    { label: "RSA PRIVATE KEY", der: rsaKey },
  ];
}

/** An EC key's PKCS#8 whose string is in as many pieces as `pieces` says, all but the first empty, its length left open or not, which node reads. */
export function ecPkcs8InPieces(
  own: { scalar: Buffer; point: Buffer; outside: Buffer },
  pieces: number,
  isOpen: boolean,
): Buffer {
  const { outside, ...key } = own;
  const empty = Buffer.alloc(2 * (pieces - 1), Buffer.from([0x04, 0x00]));
  return sequence(
    integer(V1),
    sequence(OID_EC_PUBLIC_KEY, outside),
    (isOpen ? openElement : element)(0x24, octets(ecKeyDer(key)), empty),
  );
}

/** The parameters of a curve in full, X9.62's `ECParameters`, as OpenSSL writes them, and taken apart. */
function parametersInFull(namedCurve: string): { whole: Buffer; fields: Buffer[] } {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve, paramEncoding: "explicit" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const [algorithm] = derChildren(spki, 0) as [DerTlv];
  const [, parameters] = derChildren(spki, algorithm.start) as [DerTlv, DerTlv];
  const cut = ({ start, end }: DerTlv): Buffer => Buffer.from(spki.subarray(start, end));
  const fields = (derChildren(spki, parameters.start) as DerTlv[]).map(cut);
  return { whole: cut(parameters), fields };
}

/** The parameters of a curve by its name and in full. */
export function ecParametersOf(curve: EcdsaCurve): { named: Buffer; explicit: Buffer } {
  return { named: OID_CURVE[curve], explicit: parametersInFull(NODE_CURVE[curve]).whole };
}

/**
 * The PEM forms of an ECDSA key with its curve's parameters in full, in each place node looks for them:
 * it takes those inside the key over those of the PKCS#8's algorithm.
 */
export const EXPLICIT_EC_FORMS = {
  SEC1: ({ d: scalar, point, curve }: EcdsaParts): string =>
    pem("EC PRIVATE KEY", ecKeyDer({ scalar, point, inside: ecParametersOf(curve).explicit })),
  "PKCS#8": ({ d: scalar, point, curve }: EcdsaParts): string =>
    pem("PRIVATE KEY", ecKeyDer({ scalar, point, outside: ecParametersOf(curve).explicit })),
  "PKCS#8 without the point": ({ d: scalar, curve }: EcdsaParts): string =>
    pem("PRIVATE KEY", ecKeyDer({ scalar, outside: ecParametersOf(curve).explicit })),
  "PKCS#8, inside the key alone": ({ d: scalar, point, curve }: EcdsaParts): string => {
    const { named, explicit } = ecParametersOf(curve);
    return pem("PRIVATE KEY", ecKeyDer({ scalar, point, outside: named, inside: explicit }));
  },
  "PKCS#8, around the key alone": ({ d: scalar, point, curve }: EcdsaParts): string => {
    const { named, explicit } = ecParametersOf(curve);
    return pem("PRIVATE KEY", ecKeyDer({ scalar, point, outside: explicit, inside: named }));
  },
} as const;

/**
 * sect571r1's parameters but for an order of 65537 and no cofactor: for so short an order OpenSSL
 * guesses none, and multiplies by a scalar of any length whole as it reads a key without a point.
 */
export function shortOrderParameters(): Buffer {
  const [version, field, curve, base] = parametersInFull("sect571r1").fields as [
    Buffer,
    Buffer,
    Buffer,
    Buffer,
  ];
  return sequence(version, field, curve, base, integer(Buffer.from([1, 0, 1])));
}

/** P-256's parameters over a field that is no prime, its prime and two, with a base on that curve. */
export function noPrimeFieldParameters(): Buffer {
  const field = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n + 1n;
  const number = (value: bigint): Buffer =>
    Buffer.from(value.toString(16).padStart(64, "0"), "hex");
  const [version, , , , order, cofactor] = parametersInFull("P-256").fields as Buffer[];
  const [a, x, y] = [field - 3n, 5n, 7n];
  const b = (((y * y - x * x * x - a * x) % field) + field) % field;
  return sequence(
    version as Buffer,
    sequence(OID_PRIME_FIELD, integer(number(field))),
    sequence(octets(number(a)), octets(number(b))),
    octets(Buffer.concat([Buffer.from([4]), number(x), number(y)])),
    order as Buffer,
    cofactor as Buffer,
  );
}

/** The labels under which node reads a PKCS#8 of the type from a text. */
export const ECDSA_PKCS8_LABELS = ["PRIVATE KEY", "EC PRIVATE KEY", "EC PARAMETERS"] as const;
export const RSA_PKCS8_LABELS = ["PRIVATE KEY", "RSA PRIVATE KEY", "RSA PUBLIC KEY"] as const;

/** `own` as a PKCS#8 PEM that names its point, and `outer` behind the key, in RFC 5958's public field. */
export function ecdsaPemWithOuterPart(
  own: EcdsaParts,
  outer: Buffer,
  label: (typeof ECDSA_PKCS8_LABELS)[number] = "PRIVATE KEY",
): string {
  return pem(label, sequence(...ecdsaFields(V2, own, own.point), publicKeyField(outer)));
}

function ecdsaFields(version: Buffer, own: EcdsaParts, point: Buffer | null): Buffer[] {
  return [
    integer(version),
    sequence(OID_EC_PUBLIC_KEY, OID_CURVE[own.curve]),
    octets(ecPrivateKey(own, point)),
  ];
}

function ecPrivateKey(own: EcdsaParts, point: Buffer | null, ...parameters: Buffer[]): Buffer {
  return sequence(
    integer(Buffer.from([1])),
    octets(own.d),
    ...parameters,
    ...(point === null ? [] : [element(0xa1, bits(point))]),
  );
}

/** `own` as a PKCS#1 PEM that names its modulus and exponent, `swap`'s in their place where given. */
export function pkcs1Pem(own: RsaParts, swap: { n?: Buffer; e?: Buffer } = {}): string {
  return pem("RSA PRIVATE KEY", rsaPrivateKey({ ...own, ...swap }));
}

/** `own` as a PKCS#8 PEM, and the modulus and exponent of `outer` behind the key, in RFC 5958's public field. */
export function rsaPemWithOuterPart(
  own: RsaParts,
  outer: RsaParts,
  label: (typeof RSA_PKCS8_LABELS)[number] = "PRIVATE KEY",
): string {
  return pem(
    label,
    sequence(
      integer(V2),
      sequence(OID_RSA_ENCRYPTION),
      octets(rsaPrivateKey(own)),
      publicKeyField(sequence(integer(outer.n), integer(outer.e))),
    ),
  );
}

/** The numbers of an RSAPrivateKey (RFC 8017 § A.1.2), `further` those of each prime behind the second. */
export interface RsaNumbers extends RsaParts {
  dP: Buffer;
  dQ: Buffer;
  further?: { r: Buffer; d: Buffer; t: Buffer }[];
  /** The tag over the list of those primes, a SEQUENCE's unless given. */
  listTag?: number;
}

function rsaPrivateKey(own: RsaParts): Buffer {
  return rsaPrivateKeyOf(rsaNumbers(own));
}

function rsaNumbers(own: RsaParts): RsaNumbers {
  return { ...own, dP: modulo(own.d, own.p), dQ: modulo(own.d, own.q) };
}

/** `length` is what zero bytes in front fill each number up to that is shorter. */
function rsaPrivateKeyOf(key: RsaNumbers, length = 0): Buffer {
  const written = (magnitude: Buffer): Buffer =>
    integer(Buffer.concat([Buffer.alloc(Math.max(0, length - magnitude.length)), magnitude]));
  const { n, e, d, p, q, dP, dQ, iqmp, further, listTag = 0x30 } = key;
  return sequence(
    integer(Buffer.from([further ? 1 : 0])),
    ...[n, e, d, p, q, dP, dQ, iqmp].map(written),
    ...(further
      ? [
          element(
            listTag,
            ...further.map((prime) => sequence(...[prime.r, prime.d, prime.t].map(written))),
          ),
        ]
      : []),
  );
}

function rsaPkcs8Of(algorithm: Buffer, key: RsaNumbers, length?: number): string {
  return pkcs8(integer(V1), sequence(algorithm), octets(rsaPrivateKeyOf(key, length)));
}

/** The PEM forms of an RSA key that give each of its numbers as `key` has it. */
export const RSA_PEM_FORMS = {
  "PKCS#1": (key: RsaNumbers, length?: number): string =>
    pem("RSA PRIVATE KEY", rsaPrivateKeyOf(key, length)),
  "PKCS#8": (key: RsaNumbers, length?: number): string =>
    rsaPkcs8Of(OID_RSA_ENCRYPTION, key, length),
} as const;
/** An RSA-PSS key's, which the certificate paths take and the SSH loader does not. */
export const rsaPssPem = (key: RsaNumbers, length?: number): string =>
  rsaPkcs8Of(OID_RSASSA_PSS, key, length);

/** An algorithm whose length is left open around RSA's identifier and `parameters`. */
const openRsaAlgorithm = (parameters: Buffer): Buffer =>
  openElement(0x30, OID_RSA_ENCRYPTION.subarray(0, -2), parameters);
/** The identifier, the sequence of NULLs and that sequence's end, each a step of the reader's walk. */
const BESIDE_THE_NULLS = 3;
/** `bytes` as a string's pieces, `count` of them, all but the first empty. */
const inPieces = (bytes: Buffer, count: number): Buffer[] => [
  octets(bytes),
  Buffer.alloc(2 * (count - 1), Buffer.from([0x04, 0x00])),
];

/**
 * An RSA key's PKCS#8 in the forms of BER at which the reader's walk ends: `what` is the last that it
 * walks, and with `more` of 1 the form has one more, which node reads all the same.
 */
export const RSA_FORMS_AT_THE_READERS_LIMIT: {
  what: string;
  pemOf: (key: RsaNumbers, more: 0 | 1) => string;
}[] = [
  {
    what: "a string of 4096 pieces",
    pemOf: (key, more) =>
      pkcs8(
        integer(V1),
        sequence(OID_RSA_ENCRYPTION),
        element(0x24, ...inPieces(rsaPrivateKeyOf(key), 4096 + more)),
      ),
  },
  {
    what: "a string of 4096 pieces behind an open length",
    pemOf: (key, more) =>
      pkcs8(
        integer(V1),
        sequence(OID_RSA_ENCRYPTION),
        openElement(0x24, ...inPieces(rsaPrivateKeyOf(key), 4096 + more)),
      ),
  },
  {
    what: "an algorithm of 64 open lengths in one another",
    pemOf: (key, more) => {
      const inner = 63 + more;
      const lengths = [Buffer.alloc(2 * inner, Buffer.from([0x30, 0x80])), Buffer.alloc(2 * inner)];
      const algorithm = openRsaAlgorithm(Buffer.concat(lengths));
      return pkcs8(integer(V1), algorithm, octets(rsaPrivateKeyOf(key)));
    },
  },
  {
    what: "an algorithm of 4096 elements behind an open length",
    pemOf: (key, more) => {
      const nulls = Buffer.alloc(2 * (4096 - BESIDE_THE_NULLS + more), Buffer.from([0x05, 0x00]));
      const algorithm = openRsaAlgorithm(openElement(0x30, nulls));
      return pkcs8(integer(V1), algorithm, octets(rsaPrivateKeyOf(key)));
    },
  },
];

/** An RSA key's PKCS#8 with `count` further primes of a byte, each of them and their list behind an open length. */
export function rsaPemOfOpenPrimes(count: number): string {
  const key = rsaPrivateKey(rsaParts(1024));
  const [version] = derChildren(key, 0) as [DerTlv];
  const prime = openElement(0x30, ...[3, 1, 1].map((number) => integer(Buffer.from([number]))));
  const primes = openElement(0x30, ...Array<Buffer>(count).fill(prime));
  const numbers = sequence(integer(Buffer.from([1])), key.subarray(version.end), primes);
  return pkcs8(integer(V1), sequence(OID_RSA_ENCRYPTION), octets(numbers));
}

/** A SEQUENCE's number without the bit that says it is constructed: node reads a list of further primes under it too. */
const LIST_OF_A_SEQUENCES_NUMBER = 0x10;

/**
 * A block of `bytes` bytes that begins as a PKCS#8 of an unknown identifier, its algorithm's length left
 * open, and holds a sequence where a PKCS#8 has its key's string.
 */
export function openAlgorithmWithoutKey(bytes: number): Buffer {
  const of = (filling: number): Buffer =>
    sequence(
      integer(V1),
      openElement(0x30, Buffer.from("06022b01", "hex")),
      sequence(octets(Buffer.alloc(filling))),
    );
  return of(bytes - (of(bytes - 100).length - (bytes - 100)));
}

/** A number of `bytes` bytes that is no key's: odd, as OpenSSL needs a modulus to be. */
function oddNumber(bytes: number): Buffer {
  const number = randomBytes(bytes);
  number[0] = (number[0] as number) | 0x80;
  number[bytes - 1] = (number[bytes - 1] as number) | 0x01;
  return number;
}

/**
 * RSA keys whose primes are together longer than their modulus and one byte for each but the first, the
 * modulus of 128 bytes. OpenSSL signs with each but the third all the same, by a `d` that is its own.
 */
export function rsaKeysOverTheirModulus(): { what: string; key: RsaNumbers }[] {
  const own = rsaNumbers(rsaParts(1024));
  const long = (): Buffer => oddNumber(128);
  return [
    { what: "two primes a byte longer each", key: { ...own, p: oddNumber(65), q: oddNumber(65) } },
    { what: "a first prime as long as the modulus", key: { ...own, p: long() } },
    {
      what: "every private number as long as the modulus",
      key: rsaNumbersAsLongAsTheirModulus(own),
    },
    {
      what: "three further primes as long as the modulus",
      key: withFurtherPrimes(own, 3, 128),
    },
    {
      what: "a list under the tag 0x10 of three further primes as long as the modulus",
      key: { ...withFurtherPrimes(own, 3, 128), listTag: LIST_OF_A_SEQUENCES_NUMBER },
    },
    {
      what: "a further prime of three bytes, one over the bound",
      key: withFurtherPrimes(own, 1, 3),
    },
  ];
}

/**
 * `own` with `count` primes of `bytes` bytes behind its first two, which are no longer its own: beside its
 * own OpenSSL makes no signature.
 */
function withFurtherPrimes(own: RsaNumbers, count: number, bytes: number): RsaNumbers {
  const further = Array.from({ length: count }, () => ({
    r: oddNumber(bytes),
    d: oddNumber(bytes),
    t: Buffer.from([3]),
  }));
  return { ...own, p: oddNumber(own.p.length), q: oddNumber(own.q.length), further };
}

export function rsaNumbersAsLongAsTheirModulus(own: RsaParts): RsaNumbers {
  const [d, p, q, dP, dQ, iqmp] = Array.from({ length: 6 }, () => oddNumber(own.n.length));
  return { n: own.n, e: own.e, d, p, q, dP, dQ, iqmp } as RsaNumbers;
}

/** RSA keys within that bound, each of which OpenSSL signs with; `length` as {@link RSA_PEM_FORMS} takes it. */
export function rsaKeysWithinTheirModulus(): { what: string; key: RsaNumbers; length?: number }[] {
  const own = rsaNumbers(rsaParts(1024));
  const ofPrimes = (p: number, q: number): RsaNumbers =>
    rsaNumbers(rsaPartsOfPrimes(primeOf(p), primeOf(q), 65537n));
  const unequal = ofPrimes(768, 256);
  return [
    { what: "a sound key", key: own },
    { what: "a sound key of primes of 513 bits, at the bound", key: ofPrimes(513, 513) },
    { what: "a sound key of primes of 768 and 256 bits", key: unequal },
    { what: "a sound key of three primes", key: rsaNumbersOfThreePrimes() },
    {
      what: "a list under the tag 0x10 with a sound key's third prime",
      key: { ...rsaNumbersOfThreePrimes(), listTag: LIST_OF_A_SEQUENCES_NUMBER },
    },
    { what: "a sound key, zero bytes in front of each number", key: own, length: own.n.length },
    { what: "a first prime a byte longer, at the bound", key: { ...own, p: oddNumber(65) } },
    {
      what: "a further prime of two bytes, at the bound",
      key: withFurtherPrimes(own, 1, 2),
    },
    { what: "d itself in place of its two remainders", key: { ...own, dP: own.d, dQ: own.d } },
    {
      what: "a coefficient a byte longer than the first of two unequal primes",
      key: {
        ...unequal,
        iqmp: longerThan(8 * unequal.p.length, unequal.iqmp, numberOf(unequal.p)),
      },
    },
  ];
}

function rsaNumbersOfThreePrimes(): RsaNumbers {
  const [p, q, r] = [primeOf(344), primeOf(341), primeOf(341)] as [bigint, bigint, bigint];
  const two = rsaPartsOfPrimes(p, q, 65537n);
  const d = inverse(65537n, (p - 1n) * (q - 1n) * (r - 1n));
  const further = [{ r, d: d % (r - 1n), t: inverse(p * q, r) }].map((prime) => ({
    r: bytesOf(prime.r),
    d: bytesOf(prime.d),
    t: bytesOf(prime.t),
  }));
  return { ...rsaNumbers({ ...two, n: bytesOf(p * q * r), d: bytesOf(d) }), further };
}

function modulo(value: Buffer, primeLessOneOf: Buffer): Buffer {
  const rest =
    BigInt(`0x${value.toString("hex")}`) % (BigInt(`0x${primeLessOneOf.toString("hex")}`) - 1n);
  const hex = rest.toString(16);
  return Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex");
}

/** The parts of an ed25519 key pair made at run time. */
export interface Ed25519Parts {
  seed: Buffer;
  publicKey: Buffer;
}

export function ed25519Parts(): Ed25519Parts {
  const jwk = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
  return {
    seed: Buffer.from(jwk.d as string, "base64url"),
    publicKey: Buffer.from(jwk.x as string, "base64url"),
  };
}

/** The PKCS#8 forms of an ed25519 key that carry a public part; each names `publicField`. */
export const ED25519_FORMS_WITH_PART = {
  "as RFC 8410 writes it": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)),
  "behind attributes, in the long form": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), element(0xa0, FRIENDLY_NAME), publicKeyField(publicField)),
  "in a constructed field": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), element(0xa1, bits(publicField))),
  "behind a key in an indefinite length": (
    own: Ed25519Parts,
    publicField = own.publicKey,
  ): string =>
    pkcs8(
      integer(V2),
      sequence(OID_ED25519),
      openElement(0x24, octets(octets(own.seed))),
      publicKeyField(publicField),
    ),
  "with a byte behind its end": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pem(
      "PRIVATE KEY",
      Buffer.concat([
        sequence(...ed25519Fields(V2, own), publicKeyField(publicField)),
        Buffer.alloc(1),
      ]),
    ),
  "behind a header": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pem(
      "PRIVATE KEY",
      sequence(...ed25519Fields(V2, own), publicKeyField(publicField)),
      "a: b\nc-d\n\n",
    ),
  "in front of another BEGIN line": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)).replace(
      "-----END",
      "-----BEGIN X-----\n-----END",
    ),
  "with a NUL behind its label": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)).replace(
      "KEY-----\n",
      "KEY\0 of a name-----\n",
    ),
  "with a NUL in its base64": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)).replace(
      /\n(.{8})/,
      "\n$1\0 -- a line's rest\n",
    ),
  "with an END line cut by a NUL ahead of its own": (
    own: Ed25519Parts,
    publicField = own.publicKey,
  ): string =>
    pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)).replace(
      "-----END",
      "-----END \0\n-----END",
    ),
  "behind a header that begins with a NUL": (
    own: Ed25519Parts,
    publicField = own.publicKey,
  ): string =>
    pem(
      "PRIVATE KEY",
      sequence(...ed25519Fields(V2, own), publicKeyField(publicField)),
      `${"\0 a line node reads nothing of\n".repeat(4)}\n`,
    ),
  "on the line of its label": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)).replace(
      "KEY-----\n",
      `KEY-----${" ".repeat(NODE_LINE_BYTES - "-----BEGIN PRIVATE KEY-----".length)}`,
    ),
  "behind a block that holds no key": (own: Ed25519Parts, publicField = own.publicKey): string =>
    NO_KEY_PEM + pkcs8(...ed25519Fields(V2, own), publicKeyField(publicField)),
  "behind attributes with a tag of two bytes": (
    own: Ed25519Parts,
    publicField = own.publicKey,
  ): string =>
    pkcs8(...ed25519Fields(V2, own), TWO_BYTE_TAG_ATTRIBUTES, publicKeyField(publicField)),
  "under a tag of two bytes": (own: Ed25519Parts, publicField = own.publicKey): string =>
    pkcs8(...ed25519Fields(V2, own), longTagged(publicKeyField(publicField))),
} as const;

/** The PKCS#8 forms of an ed25519 key without a public part. */
export const ED25519_FORMS_WITHOUT_PART = {
  "as node writes it": (own: Ed25519Parts): string => pkcs8(...ed25519Fields(V1, own)),
  "of the version with one": (own: Ed25519Parts): string => pkcs8(...ed25519Fields(V2, own)),
  "with attributes": (own: Ed25519Parts): string =>
    pkcs8(...ed25519Fields(V1, own), element(0xa0, FRIENDLY_NAME)),
  "with its key in an indefinite length": (own: Ed25519Parts): string =>
    pkcs8(integer(V1), sequence(OID_ED25519), openElement(0x24, octets(octets(own.seed)))),
} as const;

/** A PKCS#8 that node reads from a text and refuses as bytes: an empty set of attributes, its outer length left open. */
export function ed25519PemOfEmptyAttributes(own: Ed25519Parts): string {
  return pem(
    "PRIVATE KEY",
    openElement(0x30, ...ed25519Fields(V2, own), element(0xa0), publicKeyField(own.publicKey)),
  );
}

/** A PKCS#8 that node takes and the loader does not read: its public part, the key's own, in two pieces. */
export function ed25519PemOfPartInPieces(own: Ed25519Parts): string {
  const pieces = [own.publicKey.subarray(0, 16), own.publicKey.subarray(16)].map(bits);
  return pkcs8(...ed25519Fields(V2, own), element(0xa1, ...pieces));
}

/** An ed25519 key's PKCS#8 with one of its tags in the long form, and its algorithm's identifier with a length of two bytes. */
export const ED25519_LONG_FORMS = {
  "its outer tag": (own: Ed25519Parts): string =>
    pem("PRIVATE KEY", longTagged(sequence(...ed25519Fields(V1, own)))),
  "its algorithm's tag": (own: Ed25519Parts): string =>
    pkcs8(integer(V1), longTagged(sequence(OID_ED25519)), octets(octets(own.seed))),
  "its identifier's tag": (own: Ed25519Parts): string =>
    pkcs8(integer(V1), sequence(longTagged(OID_ED25519)), octets(octets(own.seed))),
  "its identifier's length": (own: Ed25519Parts): string =>
    pkcs8(integer(V1), sequence(longLength(OID_ED25519)), octets(octets(own.seed))),
  "its key's tag": (own: Ed25519Parts): string =>
    pkcs8(integer(V1), sequence(OID_ED25519), longTagged(octets(octets(own.seed)))),
} as const;

/** The same with its version's tag in the long form, which node reads from a text and refuses as DER. */
export function ed25519PemOfLongVersionTag(own: Ed25519Parts): string {
  return pkcs8(longTagged(integer(V1)), sequence(OID_ED25519), octets(octets(own.seed)));
}

/** `der`, a PKCS#8 without attributes, filled by one to `bytes` bytes, more than 2^8 and less than 2^16. */
export function pkcs8OfLength(der: Buffer, bytes: number): Buffer {
  const fields = (derChildren(der, 0) as DerTlv[]).map(({ start, end }) =>
    der.subarray(start, end),
  );
  const of = (filling: number): Buffer =>
    sequence(
      ...fields,
      element(
        0xa0,
        sequence(
          Buffer.from("06092a864886f70d010914", "hex"),
          element(0x31, element(0x0c, Buffer.alloc(filling, 0x61))),
        ),
      ),
    );
  return of(bytes - (of(bytes - 100).length - (bytes - 100)));
}

export function ed25519PemOfLength(own: Ed25519Parts, bytes: number): string {
  return pem("PRIVATE KEY", pkcs8OfLength(sequence(...ed25519Fields(V1, own)), bytes));
}

/**
 * An RSA key of 16384 bits, in no time: its primes are those of the 8192-bit groups of RFC 3526 § 7
 * and RFC 7919 § A.5, so the key is nobody's secret.
 */
export function rsa16384Parts(): RsaParts {
  const spare = 64n;
  let e = 0n;
  for (let term = 1n << (8062n + spare), k = 1n; term > 0n; term /= k, k += 1n) e += term;
  const ffdhe8192 = (1n << 8192n) - (1n << 8128n) + (((e >> spare) + 10965728n) << 64n) - 1n;
  const modp8192 = BigInt(`0x${createDiffieHellmanGroup("modp18").getPrime("hex")}`);
  return rsaPartsOfPrimes(modp8192, ffdhe8192, 65537n);
}

/**
 * An RSA key whose d has its top bit set: its primes are those of the 6144-bit and the 2048-bit group
 * of RFC 3526 § 6 and § 3, so the key is nobody's secret and its d the same at each run. Of the keys
 * node makes one in forty has such a d, since OpenSSL takes it below lcm(p − 1, q − 1): a search for
 * one can outlast a row's limit.
 */
export function rsaPartsOfTopBit(): RsaParts {
  const [p, q] = ["modp17", "modp14"].map((group) =>
    BigInt(`0x${createDiffieHellmanGroup(group).getPrime("hex")}`),
  ) as [bigint, bigint];
  return rsaPartsOfPrimes(p, q, 65537n);
}

/** `identifier`, an OBJECT IDENTIFIER of a one-byte length, with that length in two bytes. */
export function longLength(identifier: Buffer): Buffer {
  return Buffer.concat([identifier.subarray(0, 1), Buffer.from([0x81]), identifier.subarray(1)]);
}

/** `pkcs8` with its algorithm's identifier replaced; by default its own, its length in two bytes. */
export function withIdentifier(pkcs8: Buffer, other?: Buffer): Buffer {
  const children = (der: Buffer): Buffer[] =>
    (derChildren(der, 0) as DerTlv[]).map(({ start, end }) => der.subarray(start, end));
  const [version, algorithm, ...others] = children(pkcs8) as [Buffer, Buffer];
  const [identifier, ...parameters] = children(algorithm) as [Buffer];
  return sequence(version, sequence(other ?? longLength(identifier), ...parameters), ...others);
}

/**
 * PKCS#8 keys of an identifier outside the reader's list: one that names no algorithm, and the two
 * under which node takes a key with its older reader alone.
 */
export function unlistedPkcs8Keys(): { what: string; der: Buffer }[] {
  const pkcs8Of = (key: KeyObject): Buffer => key.export({ type: "pkcs8", format: "der" });
  const ec = pkcs8Of(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
  const rsa = pkcs8Of(generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey);
  return [
    { what: "an unknown algorithm", der: withIdentifier(rsa, Buffer.from("06022b01", "hex")) },
    {
      what: "the identifier 2.5.8.1.1",
      der: withIdentifier(rsa, Buffer.from("060455080101", "hex")),
    },
    { what: "SM2's identifier beside another curve", der: withIdentifier(ec, OID_SM2) },
  ];
}

function ed25519Fields(version: Buffer, own: Ed25519Parts): Buffer[] {
  return [integer(version), sequence(OID_ED25519), octets(octets(own.seed))];
}

/**
 * The prime, the subprime and the generator of DSA keys of three standard sizes, public values, DER in
 * base64: the subprime has 160 bits at 1024, 256 at the others. Made once with OpenSSL 3.5.3,
 * `openssl dsaparam -outform DER <bits> <subprime bits>`: node's own generation looks for new ones at
 * each key, for seconds at 3072 bits.
 */
const DSA_PARAMETERS = {
  1024:
    "MIIBHgKBgQDyt9KKMQgxhkuCPZah5nudyXU6JBiBpHZKml+r6E4QpXXEa16oLT+xIiIKsbp7SXfqBYa68xJxhsip" +
    "ArlbUEPRdF2S3MnE0/6EtXtxYIlhguyxImM/iYCF+Aj0F/A7dVUyJSrI7R7strxyz6d7BLXzOPzdKkGSq+Wyvdt5" +
    "O5nl6QIVANqHfgpIqb6qNFpnimdYTdIjkua1AoGAU3+T7ePEG5By52rsA1ul4OJINOzFZNqJCjpzPCtyLjA6oSug" +
    "8Ijgy8FW0YTHy1K7R3obp+7J1fnQV9oovfX1xDiSF6bUddn95IaI8vJKsYbnWVKxm5ip0eZA8wwrHKgdGcmXoaTF" +
    "LCM/n7HCUcSkx7qG+IgYMQTTILERdw+E1WI=",
  2048:
    "MIICLAKCAQEA9aFYncpHq30uE7uI7l/PFMwvtJHtkkKXT51qO1ESLbNeCOcOFrnZdm01TTOxqNbEjLCxKJAYlJWk" +
    "w7Ow6SPbLKrtcdlgBL9LvqCYNVMRq797iO53AYiQieni3MCz5MibPqaZ58OuyTmV9SQqRp89DkCfGtAhxjt3dQNM" +
    "YNA/RcncWAkmApLtFtp4YtjDC5HaVDdzU7+Tk6hEZqyEJVxbYG99aAxL3xcWQZxQ6hRjW9mMyIwJrcr2Bfdb7ApS" +
    "6i1mgPfEHZXCbEQ1qkUcPSAbxTyN8sIsvUqFCxR5QygCPqiKDtnKDZWsUF21aEZpc8sE9FUtxoNRN9x7zttDii9c" +
    "jwIhAPZGD0jLH33HwNdxOCCZQHM3bx7mq6Uekr9gJDwKgHTzAoIBAD70k9bODUwtPM4J16DmhWcb9GMUqw5nrNrs" +
    "Lz0DolFvMwnqFXmCsZXyNppKi+CEwjNfaINbH9ePAPN5agO7rM5Wc8Y+cgzjYjaqZwsN/V+0Ky2JvZi3GSn+lgjH" +
    "X1MjKq9dkX8tP/WGtLgOBWPoD0mh45ElwIGRmIa5wMf+oLJDRWSO7+5aeEAYms6P2U/BnHX2ChjarYx0XbeUh67X" +
    "K252aKl5xYZLacJFCOLLRZSCESnDEnnuenUnkoo8c1wc67jdl8ZQuwVIy2OSMy2eqYZegB15IVnCqy5wjyWQUybx" +
    "FCSsk79QPPeSJw6VYdYpQFGJYjnzZ2xMvD8NheVe/S0=",
  3072:
    "MIIDLAKCAYEA713yUvIQunzcQUvpc+MPPRorORpUWLT1d6jJrk33N6lxGBJh6p8FdQGEzUTTQkX39lGmHlUERxoX" +
    "byra2ipZa6flHaUNZwCBKHsrhNt0S5c+kYe9CHZkgLRHbTdAgt+BUjRHkrsEa1/OltX6xD4LipRTcldCPBlLUylt" +
    "K9nGdsqmg9okZUFoCXEC5bvGlaiMjvYKVrrqhdjpaiFcfq17EFy+onvlii2hw0NpdA9zv6Xrcsm8KG1nqrP5UbU4" +
    "8LT0b2i5nZ8Y2Gn9bLwWmmS6pO3AvwUL2KUyOsDf2uWtV9/lT1KAi9bqpF0061IdIwF562xTmCYJcfewYWsm1sJQ" +
    "C6+HLe8F+AuvsSRVMjlrna1b/K2PuSjCXZVUOXTIXPN0vS8forkrNeJSwVH3U+ZwLqthL4RCNASUFMFkfwr5fp7j" +
    "+n2/alAvSRdxkj+Zb/ygzZUT++h9M8b5h4WD/zB0e1Zz6si6v8mkyvs9JaUmrK8MSEIPna+7fMMtE6qzcaVFAiEA" +
    "msdYSRONTibJm41Z30cKJExrwGdcpnOEBiEbUXFsIKcCggGAOvV3Uol2VtYudNAI6d5J9bhVWiP2bXEiPdFoS0Dc" +
    "z1TXYxcaHD77wiV0pfVW2Vjr0uMdkVY+VLeJ6/i9Yi1h4EcTRPvFbkbmXR/NU7KldPkvUVZs4nVRu3oBkLNa1Bjl" +
    "ynxThBdeqAbp/emgQVqR6pxFuS1wYok7hWPH2ocwDexB/ONRLKhNvEQ6nttxYSoqJJkH26aDMkBm2wMP2ovxKFKD" +
    "MQwTSsvYC7FHcg8gyAU1JInw/4jFaAO1Bfz+LNdSUG5pcuraEgRx9UNwbRnSYU2nyzVuvd487rdaArNwPif6AjKF" +
    "lUmdvcL68CuOBX0UXayKgzKQ+9YYdSqwB4T7Z9Sx3vBYLJiAslcCzkWYjIib+Csa7CS77QrDFxiIqYNhG22PHhl8" +
    "E3mfQFNYpoDqOx96ObFA7fseUL99NEPSAmvleEXRI+knxdCZL7c1D0/HaQz4T1tsN4ChuvZdyzSdeNXTOedbtwRS" +
    "SKkBOW/9fR7G6S9M+xAlHKCSwIlMYkOi",
} as const;

/**
 * A DSA key pair of a private value drawn at each call, on {@link DSA_PARAMETERS}. The value is as long
 * as the subprime and below it, so that the key's PKCS#8 has one length at each call.
 */
export function dsaPair(bits: keyof typeof DSA_PARAMETERS): {
  privateKey: KeyObject;
  publicKey: KeyObject;
} {
  const parameters = Buffer.from(DSA_PARAMETERS[bits], "base64");
  const [, q] = derChildren(parameters, 0) as [DerTlv, DerTlv, DerTlv];
  // The subprime's first bit is set, behind a zero byte: a value with that bit clear is below it.
  const secret = randomBytes(q.end - q.contentStart - 1);
  secret[0] = ((secret[0] as number) & 0x7f) | 0x40;
  const der = sequence(integer(V1), sequence(OID_DSA, parameters), octets(integer(secret)));
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

/** A DSA key as OpenSSL wrote one before PKCS#8, six INTEGERs, of the PKCS#8 and the SubjectPublicKeyInfo of the same key. */
export function olderDsaKey(pkcs8Der: Buffer, spki: Buffer): Buffer {
  const children = (der: Buffer, start: number): Buffer[] =>
    (derChildren(der, start) as DerTlv[]).map(({ start: from, end }) => der.subarray(from, end));
  const [, algorithm, secret] = children(pkcs8Der, 0) as [Buffer, Buffer, Buffer];
  const [, group] = children(algorithm, 0) as [Buffer, Buffer];
  const [, shown] = children(spki, 0) as [Buffer, Buffer];
  const contentOf = (der: Buffer): Buffer => {
    const [first] = derChildren(sequence(der), 0) as [DerTlv];
    return sequence(der).subarray(first.contentStart);
  };
  return sequence(
    integer(V1),
    ...children(group, 0),
    contentOf(shown).subarray(1),
    contentOf(secret),
  );
}

/** A Diffie-Hellman key on a DSA key's group as X9.42 has it (RFC 3279 § 2.3.3): p, g and q where DSA has p, q and g. */
export function x942DhPkcs8(dsaPkcs8: Buffer): Buffer {
  const child = (start: number, index: number): DerTlv =>
    (derChildren(dsaPkcs8, start) as DerTlv[])[index] as DerTlv;
  const bytes = ({ start, end }: DerTlv): Buffer => dsaPkcs8.subarray(start, end);
  const group = child(child(0, 1).start, 1).start;
  const [p, q, g] = [0, 1, 2].map((index) => bytes(child(group, index))) as [
    Buffer,
    Buffer,
    Buffer,
  ];
  return sequence(bytes(child(0, 0)), sequence(OID_X942_DH, sequence(p, g, q)), bytes(child(0, 2)));
}
