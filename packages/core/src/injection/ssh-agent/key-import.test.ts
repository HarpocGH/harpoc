import {
  createCipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ErrorCode, MAX_PEM_TEXT_BYTES } from "@harpoc/shared";
import { ecKeyOfScalar, expectAbsent, expectVaultError, longScalarKey } from "@harpoc/test-utils";
import { describe, expect, it, vi } from "vitest";
import {
  armor,
  compositeContainer,
  compositeParts,
  container,
  CURVES,
  ecdsaContainer,
  ecdsaParts,
  NISTP256_POINT,
  rsaContainer,
  rsaParts,
} from "../__fixtures__/openssh-containers.js";
import { analyzeKeyMaterial, assertOpensshKeyLoads, decryptKeyForImport } from "./key-import.js";
import { loadPrivateKey } from "./key-loader.js";
import { writeMpint, writeString, writeUint32 } from "./ssh-wire.js";

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, createPrivateKey: vi.fn(actual.createPrivateKey) };
});

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "ssh");
const readFixture = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");
const UNENCRYPTED_FIXTURES = readdirSync(FIXTURES)
  .filter((name) => !name.endsWith(".pub") && name !== "ed25519_enc")
  .sort();
const HYBRID_FIXTURE = "mldsa44_ed25519_openssh";

const PASSPHRASE = "correct horse battery";
const CHALLENGE = Buffer.from("harpoc key-import challenge");
const WRONG_PASSPHRASE = "wrong-passphrase";
const ARMOR_MARKER = "BEGIN";

function encryptedPkcs8(type: "rsa" | "ed25519" | "ec"): { privateKey: string; publicKey: string } {
  const encoding = {
    privateKeyEncoding: {
      type: "pkcs8" as const,
      format: "pem" as const,
      cipher: "aes-256-cbc",
      passphrase: PASSPHRASE,
    },
    publicKeyEncoding: { type: "spki" as const, format: "pem" as const },
  };
  if (type === "rsa") return generateKeyPairSync("rsa", { modulusLength: 2048, ...encoding });
  if (type === "ec") return generateKeyPairSync("ec", { namedCurve: "prime256v1", ...encoding });
  return generateKeyPairSync("ed25519", encoding);
}

function encryptedLegacyPem(): { privateKey: string; publicKey: string } {
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: {
      type: "pkcs1",
      format: "pem",
      cipher: "aes-128-cbc",
      passphrase: PASSPHRASE,
    },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
}

describe("analyzeKeyMaterial — classification", () => {
  it("classifies encrypted PKCS#8 (rsa, ed25519, ec)", () => {
    for (const type of ["rsa", "ed25519", "ec"] as const) {
      expect(analyzeKeyMaterial(encryptedPkcs8(type).privateKey)).toBe("encrypted-pkcs8");
    }
  });

  it("classifies encrypted legacy PEM (Proc-Type: 4,ENCRYPTED)", () => {
    const { privateKey } = encryptedLegacyPem();
    expect(privateKey).toContain("Proc-Type: 4,ENCRYPTED");
    expect(analyzeKeyMaterial(privateKey)).toBe("encrypted-legacy-pem");
  });

  it("classifies an encrypted OpenSSH container", () => {
    expect(analyzeKeyMaterial(readFixture("ed25519_enc"))).toBe("encrypted-openssh");
  });

  it("classifies unencrypted keys of every supported shape", () => {
    const pkcs8 = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    }).privateKey;
    expect(analyzeKeyMaterial(pkcs8)).toBe("unencrypted-key");
    expect(analyzeKeyMaterial(readFixture("rsa_pem"))).toBe("unencrypted-key");
    expect(analyzeKeyMaterial(readFixture("ecdsa256_pem"))).toBe("unencrypted-key");
    expect(analyzeKeyMaterial(readFixture("ed25519_openssh"))).toBe("unencrypted-key");
    expect(analyzeKeyMaterial(readFixture("rsa_openssh"))).toBe("unencrypted-key");
    expect(analyzeKeyMaterial(readFixture(HYBRID_FIXTURE))).toBe("unencrypted-key");
  });

  it("classifies non-key values as not-a-key", () => {
    expect(analyzeKeyMaterial("sk-abc123def456")).toBe("not-a-key");
    expect(analyzeKeyMaterial('{"token":"xyz"}')).toBe("not-a-key");
    expect(analyzeKeyMaterial("")).toBe("not-a-key");
    expect(analyzeKeyMaterial("QUJDREVGRw==")).toBe("not-a-key");
    expect(analyzeKeyMaterial("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----")).toBe(
      "not-a-key",
    );
  });

  it("classifies an OpenSSH armor around garbage as not-a-key", () => {
    const garbage = `-----BEGIN OPENSSH PRIVATE KEY-----\n${Buffer.from("not a container").toString("base64")}\n-----END OPENSSH PRIVATE KEY-----`;
    expect(analyzeKeyMaterial(garbage)).toBe("not-a-key");
  });

  it("classifies a truncated OpenSSH container (magic only) as not-a-key", () => {
    const truncated = `-----BEGIN OPENSSH PRIVATE KEY-----\n${Buffer.from("openssh-key-v1\0").toString("base64")}\n-----END OPENSSH PRIVATE KEY-----`;
    expect(analyzeKeyMaterial(truncated)).toBe("not-a-key");
  });
});

const FAKE_CERT = "-----BEGIN CERTIFICATE-----\nMIIBfakecertbody\n-----END CERTIFICATE-----\n";

describe("analyzeKeyMaterial — bundles", () => {
  it("classifies cert + encrypted PKCS#8 as encrypted-key-bundle (either order)", () => {
    const { privateKey } = encryptedPkcs8("rsa");
    expect(analyzeKeyMaterial(`${FAKE_CERT}${privateKey}`)).toBe("encrypted-key-bundle");
    expect(analyzeKeyMaterial(`${privateKey}${FAKE_CERT}`)).toBe("encrypted-key-bundle");
  });

  it("classifies cert + encrypted legacy PEM as encrypted-key-bundle", () => {
    const { privateKey } = encryptedLegacyPem();
    expect(analyzeKeyMaterial(`${FAKE_CERT}${privateKey}`)).toBe("encrypted-key-bundle");
  });

  it("two encrypted keys in one file are a bundle too", () => {
    const a = encryptedPkcs8("rsa").privateKey;
    const b = encryptedPkcs8("ed25519").privateKey;
    expect(analyzeKeyMaterial(`${a}${b}`)).toBe("encrypted-key-bundle");
  });

  it("control: a lone encrypted key is NOT a bundle", () => {
    expect(analyzeKeyMaterial(encryptedPkcs8("rsa").privateKey)).toBe("encrypted-pkcs8");
    expect(analyzeKeyMaterial(encryptedLegacyPem().privateKey)).toBe("encrypted-legacy-pem");
  });

  it("control: cert + unencrypted key stays unencrypted-key (imports verbatim)", () => {
    const plain = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    }).privateKey;
    expect(analyzeKeyMaterial(`${FAKE_CERT}${plain}`)).toBe("unencrypted-key");
  });
});

describe("import classifier and use-time loader guard agree", () => {
  it("every encrypted-classified PEM specimen is refused by loadPrivateKey with the re-import recovery", () => {
    const specimens = [
      encryptedPkcs8("rsa").privateKey,
      encryptedPkcs8("ed25519").privateKey,
      encryptedPkcs8("ec").privateKey,
      encryptedLegacyPem().privateKey,
    ];
    for (const pem of specimens) {
      expect(analyzeKeyMaterial(pem)).toMatch(/^encrypted-/);
      expect(() => loadPrivateKey(pem)).toThrowError(/re-import/);
    }
  });

  it("every unencrypted specimen loads (no drift on the accept side)", () => {
    for (const name of [
      "rsa_pem",
      "ecdsa256_pem",
      "ed25519_openssh",
      "rsa_openssh",
      HYBRID_FIXTURE,
    ]) {
      const pem = readFixture(name);
      expect(analyzeKeyMaterial(pem)).toBe("unencrypted-key");
      expect(() => loadPrivateKey(pem)).not.toThrow();
    }
  });
});

const MAGIC = Buffer.from("openssh-key-v1\0", "binary");
const TRUNCATED = armor(MAGIC);
const NO_BASE64_FRONTS = ["#", "!!!", "::"];
const BASE64_FRONTS = [
  { what: "a comment line of words", front: "# my key" },
  { what: "a line of words", front: "deploy notes" },
  { what: "a certificate block", front: FAKE_CERT.trimEnd() },
];

interface Specimen {
  what: string;
  pem: () => string;
  /** The loader refuses it for its public copies, so node is handed no key. */
  copies?: true;
}

const REFUSED_BY_THE_LOADER: Specimen[] = [
  { what: "an armor around bytes that are no container", pem: () => armor(Buffer.from("junk")) },
  { what: "a container cut behind its magic", pem: () => TRUNCATED },
  { what: "an encrypted container", pem: () => readFixture("ed25519_enc") },
  {
    what: "a container of two identities",
    pem: () =>
      armor(
        Buffer.concat([
          MAGIC,
          writeString("none"),
          writeString("none"),
          writeString(""),
          writeUint32(2),
          writeString(""),
          writeString(""),
        ]),
      ),
  },
  { what: "an ssh-dss key", pem: () => container(writeString("ssh-dss")) },
  { what: "a FIDO key", pem: () => container(writeString("sk-ssh-ed25519@openssh.com")) },
  {
    what: "a hybrid key whose two copies name another key's public part",
    pem: () => {
      const { publicPart } = compositeParts();
      return compositeContainer(compositeParts(), {
        publicSection: publicPart,
        publicField: publicPart,
      });
    },
  },
  {
    what: "an ECDSA key of a curve without support",
    pem: () =>
      container(
        writeString("ecdsa-sha2-nistp256"),
        writeString("secp256k1"),
        writeString(NISTP256_POINT),
        writeMpint(Buffer.from("2a", "hex")),
      ),
  },
  {
    what: "an RSA key whose public section names the modulus of another key",
    pem: () => rsaContainer(rsaParts(), { publicSection: { n: rsaParts().n } }),
    copies: true,
  },
  {
    what: "an RSA key whose private section names the modulus of another key",
    pem: () => rsaContainer(rsaParts(), { n: rsaParts().n }),
    copies: true,
  },
  {
    what: "an RSA key whose two copies name the modulus of another key",
    pem: () => {
      const n = rsaParts().n;
      return rsaContainer(rsaParts(), { publicSection: { n }, n });
    },
    copies: true,
  },
  {
    what: "an RSA key whose two copies name another exponent",
    pem: () => {
      const e = Buffer.from([3]);
      return rsaContainer(rsaParts(), { publicSection: { e }, e });
    },
    copies: true,
  },
  ...CURVES.flatMap((curve): Specimen[] => [
    {
      what: `an ECDSA ${curve} key whose public section names another key's point`,
      pem: () => ecdsaContainer(ecdsaParts(curve), { publicSection: ecdsaParts(curve).point }),
      copies: true,
    },
    {
      what: `an ECDSA ${curve} key whose private section names another key's point`,
      pem: () => ecdsaContainer(ecdsaParts(curve), { point: ecdsaParts(curve).point }),
      copies: true,
    },
    {
      what: `an ECDSA ${curve} key whose two copies name another key's point`,
      pem: () => {
        const point = ecdsaParts(curve).point;
        return ecdsaContainer(ecdsaParts(curve), { publicSection: point, point });
      },
      copies: true,
    },
  ]),
];

describe("assertOpensshKeyLoads — the import refuses what the use-time loader refuses", () => {
  it.each(REFUSED_BY_THE_LOADER)("$what is refused as the loader refuses it", async (specimen) => {
    const pem = specimen.pem();
    const loader = await expectVaultError(() => loadPrivateKey(pem), ErrorCode.SSH_AGENT_FAILED);
    vi.mocked(createPrivateKey).mockClear();

    const err = await expectVaultError(
      () => assertOpensshKeyLoads(pem),
      ErrorCode.SSH_AGENT_FAILED,
    );

    expect(err.message).toBe(loader.message);
    if (specimen.copies) expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
  });

  it.each([
    { what: "white space", lead: "\r\n \t" },
    { what: "a byte order mark", lead: "\uFEFF" },
  ])("$what in front of the armor is trimmed: the container is judged", async ({ lead }) => {
    await expectVaultError(
      () => assertOpensshKeyLoads(`${lead}${TRUNCATED}\n`),
      ErrorCode.SSH_AGENT_FAILED,
    );
  });

  it("the cap is judged on the text as it is stored, white space around the key counted: at 262144 bytes the import passes and the stored text loads, at one more each refuses it in the same words", async () => {
    const own = readFixture("ed25519_openssh");
    for (const pad of [own.padEnd.bind(own), own.padStart.bind(own)]) {
      const stored = pad(MAX_PEM_TEXT_BYTES);
      expect(assertOpensshKeyLoads(stored)).toBeUndefined();
      expect(loadPrivateKey(stored).publicKeyBlob).toEqual(loadPrivateKey(own).publicKeyBlob);

      const over = pad(MAX_PEM_TEXT_BYTES + 1);
      const loader = await expectVaultError(() => loadPrivateKey(over), ErrorCode.SSH_AGENT_FAILED);
      const err = await expectVaultError(
        () => assertOpensshKeyLoads(over),
        ErrorCode.SSH_AGENT_FAILED,
      );

      expect(err.message).toBe(loader.message);
      expect(err.message).toContain("over 262144 bytes");
    }
  });

  it("every ssh-keygen fixture that is not encrypted, eight of them, passes: an OpenSSH container is loaded once, node handed one private key of it, two of the hybrid key, and a PEM key is not judged", () => {
    expect(UNENCRYPTED_FIXTURES).toHaveLength(8);
    for (const name of UNENCRYPTED_FIXTURES) {
      vi.mocked(createPrivateKey).mockClear();

      expect(assertOpensshKeyLoads(readFixture(name)), name).toBeUndefined();

      const perLoad = name === HYBRID_FIXTURE ? 2 : 1;
      expect(vi.mocked(createPrivateKey).mock.calls.length, name).toBe(
        name.endsWith("_openssh") ? perLoad : 0,
      );
    }
  });

  it.each([
    { what: "an RSA key", pem: () => rsaContainer(rsaParts()) },
    ...CURVES.map((curve) => ({
      what: `an ECDSA ${curve} key`,
      pem: () => ecdsaContainer(ecdsaParts(curve)),
    })),
  ])("$what whose two copies are its private part's passes and hands nothing out", ({ pem }) => {
    expect(assertOpensshKeyLoads(pem())).toBeUndefined();
  });

  it.each(NO_BASE64_FRONTS)(
    "a container the loader refuses behind %s, which the classifier reads as an unencrypted OpenSSH key, is refused as the loader refuses it",
    async (front) => {
      const foreign = ecdsaContainer(ecdsaParts("nistp256"), {
        publicSection: ecdsaParts("nistp256").point,
      });
      const text = `${front}\n${foreign}\n`;
      expect(analyzeKeyMaterial(text)).toBe("unencrypted-key");
      const loader = await expectVaultError(() => loadPrivateKey(text), ErrorCode.SSH_AGENT_FAILED);

      const err = await expectVaultError(
        () => assertOpensshKeyLoads(text),
        ErrorCode.SSH_AGENT_FAILED,
      );

      expect(err.message).toBe(loader.message);
    },
  );

  it.each(NO_BASE64_FRONTS)(
    "a container the loader takes behind %s, which the classifier reads as an unencrypted OpenSSH key, passes: it is loaded once",
    (front) => {
      const text = `${front}\n${readFixture("ed25519_openssh")}`;
      expect(analyzeKeyMaterial(text)).toBe("unencrypted-key");
      vi.mocked(createPrivateKey).mockClear();

      expect(assertOpensshKeyLoads(text)).toBeUndefined();

      expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(1);
    },
  );

  it.each(BASE64_FRONTS)(
    "a container the loader takes behind $what is a plain value to the classifier and is not judged, though the loader refuses that text",
    async ({ front }) => {
      const text = `${front}\n${readFixture("ed25519_openssh")}`;
      expect(analyzeKeyMaterial(text)).toBe("not-a-key");
      await expectVaultError(() => loadPrivateKey(text), ErrorCode.SSH_AGENT_FAILED);
      vi.mocked(createPrivateKey).mockClear();

      expect(assertOpensshKeyLoads(text)).toBeUndefined();

      expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
    },
  );

  it.each([
    {
      what: "a value that names the armor behind other text",
      text: () => `deploy notes\n${TRUNCATED}\n`,
    },
    {
      what: "a container cut behind its magic behind a line that holds no base64 character",
      text: () => `#\n${TRUNCATED}\n`,
    },
    { what: "an encrypted PKCS#8 key", text: () => encryptedPkcs8("ed25519").privateKey },
    { what: "an encrypted legacy PEM key", text: () => encryptedLegacyPem().privateKey },
    { what: "a value that is no key", text: () => "sk-abc123def456" },
    { what: "an empty value", text: () => "" },
  ])("$what is not judged: the loader is not run on it", ({ text }) => {
    const value = text();
    vi.mocked(createPrivateKey).mockClear();

    expect(assertOpensshKeyLoads(value)).toBeUndefined();

    expect(vi.mocked(createPrivateKey)).toHaveBeenCalledTimes(0);
  });
});

/** An unencrypted SEC1 text in PEM's older encryption, by hand: node writes no key of too long a scalar. */
function encryptedByHand(sec1Pem: string): string {
  const iv = randomBytes(16);
  const key = createHash("md5").update(PASSPHRASE).update(iv.subarray(0, 8)).digest();
  const cipher = createCipheriv("aes-128-cbc", key, iv);
  const der = Buffer.from(sec1Pem.replace(/-----[^-]+-----/g, ""), "base64");
  const body = Buffer.concat([cipher.update(der), cipher.final()]).toString("base64");
  const headers = `Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${iv.toString("hex").toUpperCase()}`;
  const lines = (body.match(/.{1,64}/g) as string[]).join("\n");
  return `-----BEGIN EC PRIVATE KEY-----\n${headers}\n\n${lines}\n-----END EC PRIVATE KEY-----\n`;
}

describe("decryptKeyForImport — roundtrip", () => {
  it.each(["rsa", "ed25519", "ec"] as const)(
    "decrypts an encrypted PKCS#8 %s key to a use-time-loadable PEM",
    (type) => {
      const { privateKey, publicKey } = encryptedPkcs8(type);
      const pem = decryptKeyForImport(privateKey, PASSPHRASE);
      const pemText = pem.toString("utf8");

      expect(pemText.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
      expect(pemText.includes("ENCRYPTED")).toBe(false);
      expect(analyzeKeyMaterial(pemText)).toBe("unencrypted-key");

      // Parses without a passphrase and still matches the original public key.
      const decrypted = createPrivateKey(pemText);
      expect(createPublicKey(decrypted).export({ format: "pem", type: "spki" })).toBe(publicKey);

      // The use-time loader accepts the output and the key signs verifiably.
      const loaded = loadPrivateKey(pemText);
      expect(loaded.publicKeyBlob.length).toBeGreaterThan(0);
      const digest = type === "ed25519" ? null : "sha256";
      const sig = cryptoSign(digest, CHALLENGE, decrypted);
      expect(cryptoVerify(digest, CHALLENGE, createPublicKey(publicKey), sig)).toBe(true);
    },
  );

  it("decrypts an encrypted legacy PEM through the same call", () => {
    const { privateKey, publicKey } = encryptedLegacyPem();
    const pem = decryptKeyForImport(privateKey, PASSPHRASE);
    const decrypted = createPrivateKey(pem.toString("utf8"));
    expect(createPublicKey(decrypted).export({ format: "pem", type: "spki" })).toBe(publicKey);
    expect(() => loadPrivateKey(pem.toString("utf8"))).not.toThrow();
  });

  it("decrypts CRLF-normalized input (Windows-edited key file)", () => {
    const { privateKey } = encryptedPkcs8("ed25519");
    const crlf = privateKey.replace(/\n/g, "\r\n");
    expect(() => decryptKeyForImport(crlf, PASSPHRASE)).not.toThrow();
  });
});

describe("decryptKeyForImport — rejection", () => {
  it("throws KEY_PASSPHRASE_INVALID on a wrong passphrase, leaking nothing", async () => {
    const { privateKey } = encryptedPkcs8("ed25519");
    const err = await expectVaultError(
      () => decryptKeyForImport(privateKey, "wrong-passphrase"),
      ErrorCode.KEY_PASSPHRASE_INVALID,
    );
    expectAbsent(err.message, WRONG_PASSPHRASE);
    expectAbsent(err.message, ARMOR_MARKER);
  });

  it.each(["P-256", "P-384", "P-521"])(
    "an encrypted key whose scalar is longer than its curve is refused as corrupted, its sound twin decrypted: %s",
    async (namedCurve) => {
      const { privateKey } = generateKeyPairSync("ec", {
        namedCurve,
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      const sound = encryptedByHand(ecKeyOfScalar(privateKey, (scalar) => scalar, "SEC1"));
      const decrypted = decryptKeyForImport(sound, PASSPHRASE);
      expect(analyzeKeyMaterial(decrypted.toString("utf8"))).toBe("unencrypted-key");

      const err = await expectVaultError(
        () => decryptKeyForImport(encryptedByHand(longScalarKey(privateKey, "SEC1")), PASSPHRASE),
        ErrorCode.KEY_PASSPHRASE_INVALID,
      );
      expect(err.message).toBe(
        "Could not decrypt the private key: wrong passphrase or corrupted key material",
      );
    },
  );

  it("throws KEY_PASSPHRASE_INVALID on material that is not a decryptable key", async () => {
    await expectVaultError(
      () => decryptKeyForImport("not a key at all", PASSPHRASE),
      ErrorCode.KEY_PASSPHRASE_INVALID,
    );
  });
});
