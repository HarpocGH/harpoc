import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { ErrorCode, MAX_PEM_TEXT_BYTES, VaultError } from "@harpoc/shared";
import { analyzeKeyMaterial } from "@harpoc/core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  MAX_SECRET_FILE_BYTES,
  readSecretValueFromFile,
  resolveSecretValue,
} from "./secret-value.js";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import {
  KEYGEN_FIXTURES,
  OPENSSH_MAGIC,
  coreSshFixturePath,
  opensshArmor,
  opensshEd25519Key,
} from "../__fixtures__/openssh-key.js";

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, analyzeKeyMaterial: vi.fn(actual.analyzeKeyMaterial) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, readFileSync: vi.fn(actual.readFileSync) };
});

const MARKER = "zq-foreign-text-marker";
const PASSPHRASE = "correct horse battery";
const TYPED_PASSPHRASE = "sentinel-passphrase-xyz";
const NOT_LOADED =
  "The OpenSSH private key is not stored: the vault cannot load it (malformed or truncated, or of a kind the vault does not take), so no SSH use of it would work.";
const NOT_LOADED_WAY_ROUND =
  "The OpenSSH private key is not stored: the vault cannot load it (malformed or truncated, or of a kind the vault does not take), so no SSH use of it would work. --no-decrypt stores it as it is.";
const NOT_LOADED_AT_PROMPT =
  "The OpenSSH private key is not stored: the vault cannot load it (malformed or truncated, or of a kind the vault does not take), so no SSH use of it would work. The prompt reads one line: give the key's file with --from-file.";
const OVER_THE_CAP =
  "The OpenSSH private key is not stored: its text is over 262144 bytes (white space and other blocks counted), the most the vault loads, so no SSH use of it would work.";

let tempDir: string;

beforeEach(() => {
  tempDir = join(tmpdir(), `harpoc-sv-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
});

afterEach(() => {
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function writeTemp(name: string, content: string | Buffer): string {
  const path = join(tempDir, name);
  writeFileSync(path, content);
  return path;
}

function encryptedPkcs8Ed25519(): { privateKey: string; publicKey: string } {
  return generateKeyPairSync("ed25519", {
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
      cipher: "aes-256-cbc",
      passphrase: PASSPHRASE,
    },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
}

function endedInput(): PassThrough {
  const input = new PassThrough();
  input.end();
  return input;
}

function sink(): PassThrough {
  return new PassThrough();
}

describe("readSecretValueFromFile", () => {
  it("returns file bytes exactly (multi-line PEM survives)", () => {
    const pem = "-----BEGIN PRIVATE KEY-----\nline1\nline2\n-----END PRIVATE KEY-----\n";
    const path = writeTemp("key.pem", pem);
    expect(readSecretValueFromFile(path).toString("utf8")).toBe(pem);
  });

  it("rejects a missing file with a clean message", () => {
    expect(() => readSecretValueFromFile(join(tempDir, "nope.pem"))).toThrow(/Cannot read file/);
  });

  it("rejects a directory", () => {
    expect(() => readSecretValueFromFile(tempDir)).toThrow(/Cannot read file/);
  });

  it("rejects an empty file", () => {
    const path = writeTemp("empty", "");
    expect(() => readSecretValueFromFile(path)).toThrow("Secret value cannot be empty.");
  });

  it("rejects a file over the 1 MiB cap", () => {
    const path = writeTemp("big.bin", Buffer.alloc(MAX_SECRET_FILE_BYTES + 1));
    expect(() => readSecretValueFromFile(path)).toThrow(/1 MiB/);
  });

  it("a file that vanishes between its check and its read is INVALID_INPUT naming the path, never node's text", async () => {
    const path = writeTemp("vanishing.txt", "value");
    vi.mocked(readFileSync).mockImplementationOnce(() => {
      rmSync(path);
      throw Object.assign(new Error(MARKER), { code: "ENOENT" });
    });

    const err = await expectVaultError(
      () => readSecretValueFromFile(path),
      ErrorCode.INVALID_INPUT,
    );
    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(`Cannot read file: ${path}`);
    expect(err.details).toBeUndefined();
    expect(err.cause).toBeUndefined();
  });
});

describe("resolveSecretValue — acquisition", () => {
  it("uses the file without consulting the prompt", async () => {
    const path = writeTemp("v.txt", "plain-api-key");
    // An already-ended input would resolve any prompt to "" and error out,
    // so success proves the prompt was never consulted.
    const value = await resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    expect(value.toString("utf8")).toBe("plain-api-key");
  });

  it("prompts when no file is given", async () => {
    const input = new PassThrough();
    const p = resolveSecretValue({ input, output: sink() });
    input.write("typed-value\n");
    expect((await p).toString("utf8")).toBe("typed-value");
  });

  it("rejects an empty prompted value", async () => {
    await expect(resolveSecretValue({ input: endedInput(), output: sink() })).rejects.toThrow(
      "Secret value cannot be empty.",
    );
  });

  it("passes a non-key value through byte-exact without any passphrase prompt", async () => {
    const path = writeTemp("v.txt", "sk-abc123");
    const value = await resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    expect(value.toString("utf8")).toBe("sk-abc123");
  });

  it("pins the gap --from-file closes: the prompt path keeps only the first PEM line", async () => {
    const input = new PassThrough();
    const p = resolveSecretValue({ input, output: sink() });
    input.write(
      "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n",
    );
    expect((await p).toString("utf8")).toBe("-----BEGIN PRIVATE KEY-----");
  });

  it("passes an unencrypted key through byte-exact", async () => {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const path = writeTemp("plain.pem", privateKey);
    const value = await resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    expect(value.toString("utf8")).toBe(privateKey);
  });

  it("never stringifies a value that carries no PEM armor (no analyze call, no string copy)", async () => {
    vi.mocked(analyzeKeyMaterial).mockClear();
    const path = writeTemp("plain.txt", "sk-abc123-no-armor");
    const value = await resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    expect(value.toString("utf8")).toBe("sk-abc123-no-armor");
    expect(analyzeKeyMaterial).toHaveBeenCalledTimes(0);
  });

  it("still analyzes armored input", async () => {
    vi.mocked(analyzeKeyMaterial).mockClear();
    const path = writeTemp(
      "armored.pem",
      "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
    );
    await resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() }).catch(
      () => undefined,
    );
    expect(analyzeKeyMaterial).toHaveBeenCalledTimes(1);
  });
});

describe("resolveSecretValue — decrypt at import", () => {
  it("decrypts an encrypted PKCS#8 key with the prompted passphrase", async () => {
    const { privateKey, publicKey } = encryptedPkcs8Ed25519();
    const path = writeTemp("enc.pem", privateKey);

    const input = new PassThrough();
    const p = resolveSecretValue({ fromFile: path, input, output: sink() });
    input.write(`${PASSPHRASE}\n`);
    const value = await p;

    const pemText = value.toString("utf8");
    expect(pemText.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
    const decrypted = createPrivateKey(pemText);
    expect(createPublicKey(decrypted).export({ format: "pem", type: "spki" })).toBe(publicKey);
  });

  it("decrypts an encrypted legacy PEM through the same path", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: {
        type: "pkcs1",
        format: "pem",
        cipher: "aes-128-cbc",
        passphrase: PASSPHRASE,
      },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const path = writeTemp("legacy.pem", privateKey);

    const input = new PassThrough();
    const p = resolveSecretValue({ fromFile: path, input, output: sink() });
    input.write(`${PASSPHRASE}\n`);
    const value = await p;

    const decrypted = createPrivateKey(value.toString("utf8"));
    expect(createPublicKey(decrypted).export({ format: "pem", type: "spki" })).toBe(publicKey);
  });

  it("propagates KEY_PASSPHRASE_INVALID on a wrong passphrase", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const path = writeTemp("enc.pem", privateKey);

    const input = new PassThrough();
    const p = resolveSecretValue({ fromFile: path, input, output: sink() });
    input.write("wrong-passphrase\n");
    await expect(p).rejects.toMatchObject({ code: ErrorCode.KEY_PASSPHRASE_INVALID });
  });

  it("rejects an empty passphrase without writing anything", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const path = writeTemp("enc.pem", privateKey);
    await expect(
      resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() }),
    ).rejects.toThrow("Key passphrase cannot be empty.");
  });

  it("refuses an encrypted OpenSSH key before any passphrase prompt", async () => {
    // Minimal openssh-key-v1 container: magic + length-prefixed cipher name.
    const magic = Buffer.from("openssh-key-v1\0", "binary");
    const cipher = Buffer.from("aes256-ctr", "utf8");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(cipher.length);
    const body = Buffer.concat([magic, len, cipher]).toString("base64");
    const opensshEnc = `-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----`;
    const path = writeTemp("enc_openssh", opensshEnc);

    // An ended input would turn a passphrase prompt into the empty-passphrase
    // error, so getting ENCRYPTED_KEY_UNSUPPORTED proves no prompt happened.
    const p = resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    await expect(p).rejects.toMatchObject({ code: ErrorCode.ENCRYPTED_KEY_UNSUPPORTED });
    await expect(p).rejects.toThrow(/ssh-keygen -p -m PKCS8 -f <copy>.+ssh-keygen -p -f <copy>/);
  });

  it("stores the encrypted blob verbatim under --no-decrypt", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const path = writeTemp("enc.pem", privateKey);
    const value = await resolveSecretValue({
      fromFile: path,
      noDecrypt: true,
      input: endedInput(),
      output: sink(),
    });
    expect(value.toString("utf8")).toBe(privateKey);
  });

  it("refuses a cert + encrypted-key bundle before any passphrase prompt", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const bundle = `-----BEGIN CERTIFICATE-----\nMIIBfakecertbody\n-----END CERTIFICATE-----\n${privateKey}`;
    const path = writeTemp("bundle.pem", bundle);

    // An ended input would turn a passphrase prompt into the empty-passphrase
    // error, so getting KEY_BUNDLE_UNSUPPORTED proves no prompt happened —
    // pre-fix, this decrypted the key and silently dropped the certificate.
    const p = resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    await expect(p).rejects.toMatchObject({ code: ErrorCode.KEY_BUNDLE_UNSUPPORTED });
    await expect(p).rejects.toThrow(/--no-decrypt/);
  });

  it("stores a bundle byte-exact under --no-decrypt", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const bundle = `-----BEGIN CERTIFICATE-----\nMIIBfakecertbody\n-----END CERTIFICATE-----\n${privateKey}`;
    const path = writeTemp("bundle.pem", bundle);
    const value = await resolveSecretValue({
      fromFile: path,
      noDecrypt: true,
      input: endedInput(),
      output: sink(),
    });
    expect(value.toString("utf8")).toBe(bundle);
  });

  it("control: cert + unencrypted key passes through byte-exact (no refusal, no prompt)", async () => {
    const plain = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    }).privateKey;
    const bundle = `-----BEGIN CERTIFICATE-----\nMIIBfakecertbody\n-----END CERTIFICATE-----\n${plain}`;
    const path = writeTemp("plain-bundle.pem", bundle);
    const value = await resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() });
    expect(value.toString("utf8")).toBe(bundle);
  });

  it("never leaks the passphrase into the thrown error", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const path = writeTemp("enc.pem", privateKey);
    const input = new PassThrough();
    const p = resolveSecretValue({ fromFile: path, input, output: sink() });
    input.write("sentinel-passphrase-xyz\n");
    const err = await p.then(
      () => {
        throw new Error("should reject");
      },
      (e: unknown) => e as Error,
    );
    expectAbsent(err.message, TYPED_PASSPHRASE);
  });
});

describe("resolveSecretValue — an unencrypted OpenSSH key the use-time loader refuses", () => {
  const refused: { what: string; key: () => string }[] = [
    {
      what: "an armor around bytes that are no container",
      key: () => opensshArmor(Buffer.from("no container, 24 bytes  ")),
    },
    { what: "a container cut behind its magic", key: () => opensshArmor(OPENSSH_MAGIC) },
    {
      what: "a container whose public section names another key",
      key: () => opensshEd25519Key({ foreignPublicSection: true }),
    },
    {
      what: "such a container behind a line that holds no base64 character",
      key: () => `#\n${opensshEd25519Key({ foreignPublicSection: true })}`,
    },
  ];

  it.each(refused)(
    "refuses $what INVALID_INPUT in the import's own words, the value wiped",
    async ({ key }) => {
      const file = key();
      const path = writeTemp("id_key", file);
      vi.mocked(readFileSync).mockClear();

      const err = await expectVaultError(
        () =>
          resolveSecretValue({
            fromFile: path,
            hasImportFlags: true,
            input: endedInput(),
            output: sink(),
          }),
        ErrorCode.INVALID_INPUT,
      );

      expectAbsent(err.message, file.split("\n").at(-3) as string, "the message");
      expect(err.message).toBe(NOT_LOADED_WAY_ROUND);
      expect(err.details).toBeUndefined();
      expect(err.cause).toBeUndefined();
      const read = vi.mocked(readFileSync).mock.results.map((result) => result.value as Buffer);
      expect(read.map((bytes) => [bytes.length, allZero(bytes)])).toEqual([[file.length, true]]);
    },
  );

  it.each(refused)("stores $what byte for byte under --no-decrypt", async ({ key }) => {
    const bytes = Buffer.from(key(), "utf8");
    const path = writeTemp("id_key", bytes);

    const value = await resolveSecretValue({
      fromFile: path,
      noDecrypt: true,
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

    expect(value.equals(bytes)).toBe(true);
  });

  it("stores a container the loader takes byte for byte", async () => {
    const bytes = Buffer.from(opensshEd25519Key(), "utf8");
    const path = writeTemp("id_ed25519", bytes);

    const value = await resolveSecretValue({
      fromFile: path,
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

    expect(value.equals(bytes)).toBe(true);
  });

  it("stores a container the loader takes behind a line that holds no base64 character byte for byte", async () => {
    const bytes = Buffer.from(`#\n${opensshEd25519Key()}`, "utf8");
    const path = writeTemp("id_ed25519", bytes);

    const value = await resolveSecretValue({
      fromFile: path,
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

    expect(value.equals(bytes)).toBe(true);
  });

  it("stores a container the loader takes behind text that holds a base64 character byte for byte, as before: the import reads a plain value, which no SSH use loads", async () => {
    const bytes = Buffer.from(`deploy notes\n${opensshEd25519Key()}`, "utf8");
    const path = writeTemp("notes.txt", bytes);

    const value = await resolveSecretValue({
      fromFile: path,
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

    expect(value.equals(bytes)).toBe(true);
  });

  it.each(KEYGEN_FIXTURES)("stores core's ssh-keygen fixture %s byte for byte", async (name) => {
    const path = coreSshFixturePath(name);

    const value = await resolveSecretValue({
      fromFile: path,
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

    expect(value.equals(readFileSync(path))).toBe(true);
  });

  it("names no --no-decrypt where the command has none", async () => {
    const path = writeTemp("id_key", opensshArmor(OPENSSH_MAGIC));

    const err = await expectVaultError(
      () => resolveSecretValue({ fromFile: path, input: endedInput(), output: sink() }),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toBe(NOT_LOADED);
  });

  it("stores a value that names the armor behind other text byte for byte, as before", async () => {
    const bytes = Buffer.from(`deploy notes\n${opensshArmor(OPENSSH_MAGIC)}`, "utf8");
    const path = writeTemp("notes.txt", bytes);

    const value = await resolveSecretValue({
      fromFile: path,
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

    expect(value.equals(bytes)).toBe(true);
  });

  it("an OpenSSH container beside an encrypted PKCS#8 key keeps KEY_BUNDLE_UNSUPPORTED, in front of the loader's check", async () => {
    const bundle = `${opensshArmor(OPENSSH_MAGIC)}${encryptedPkcs8Ed25519().privateKey}`;
    const path = writeTemp("bundle.pem", bundle);

    await expectVaultError(
      () =>
        resolveSecretValue({
          fromFile: path,
          hasImportFlags: true,
          input: endedInput(),
          output: sink(),
        }),
      ErrorCode.KEY_BUNDLE_UNSUPPORTED,
    );
  });

  it("a prompted line that begins with the armor is refused in words that name --from-file, not --no-decrypt", async () => {
    const input = new PassThrough();
    const pending = resolveSecretValue({ hasImportFlags: true, input, output: sink() });
    input.write("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n");

    const err = await expectVaultError(() => pending, ErrorCode.INVALID_INPUT);

    expect(err.message).toBe(NOT_LOADED_AT_PROMPT);
  });

  it("a prompted line that begins with the armor names no flag where the command has none", async () => {
    const input = new PassThrough();
    const pending = resolveSecretValue({ input, output: sink() });
    input.write("-----BEGIN OPENSSH PRIVATE KEY-----\n");

    const err = await expectVaultError(() => pending, ErrorCode.INVALID_INPUT);

    expect(err.message).toBe(NOT_LOADED);
  });
});

describe("resolveSecretValue — an OpenSSH key whose text is over the loader's cap", () => {
  const spacedTo = (text: string, bytes: number): Buffer => Buffer.from(text.padEnd(bytes, " "));

  const importOf = (content: Buffer): Promise<Buffer> =>
    resolveSecretValue({
      fromFile: writeTemp("id_key", content),
      hasImportFlags: true,
      input: endedInput(),
      output: sink(),
    });

  const over: { what: string; behind: (key: string) => Buffer }[] = [
    {
      what: "blanks behind it, a byte over the cap",
      behind: (key) => spacedTo(key, MAX_PEM_TEXT_BYTES + 1),
    },
    {
      what: "100 000 bytes behind it, none UTF-8",
      // Each is three bytes of the text that the loader is handed, and one of the file.
      behind: (key) => Buffer.concat([Buffer.from(key), Buffer.alloc(100_000, 0xff)]),
    },
  ];

  it.each(over)(
    "refuses a sound key with $what in words that name the limit and no way round, the value wiped",
    async ({ behind }) => {
      const key = opensshEd25519Key();
      const content = behind(key);
      vi.mocked(readFileSync).mockClear();

      const err = await expectVaultError(() => importOf(content), ErrorCode.INVALID_INPUT);

      expectAbsent(err.message, key.split("\n").at(1) as string, "the message");
      expect(err.message).toBe(OVER_THE_CAP);
      expect(err.details).toBeUndefined();
      expect(err.cause).toBeUndefined();
      const read = vi.mocked(readFileSync).mock.results.map((result) => result.value as Buffer);
      expect(read.map((bytes) => [bytes.length, allZero(bytes)])).toEqual([[content.length, true]]);
    },
  );

  it("a prompted line over the cap that begins with the armor is refused in the same words, no flag among them", async () => {
    const input = new PassThrough();
    const pending = resolveSecretValue({ hasImportFlags: true, input, output: sink() });
    input.write(`-----BEGIN OPENSSH PRIVATE KEY-----${"A".repeat(MAX_PEM_TEXT_BYTES)}\n`);

    const err = await expectVaultError(() => pending, ErrorCode.INVALID_INPUT);

    expect(err.message).toBe(OVER_THE_CAP);
  });

  it("a malformed key at the cap keeps the words for a key that does not load and the way round", async () => {
    const content = spacedTo(opensshArmor(OPENSSH_MAGIC), MAX_PEM_TEXT_BYTES);

    const err = await expectVaultError(() => importOf(content), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe(NOT_LOADED_WAY_ROUND);
  });

  const stored: { what: string; content: () => Buffer }[] = [
    {
      what: "a sound key at the cap",
      content: () => spacedTo(opensshEd25519Key(), MAX_PEM_TEXT_BYTES),
    },
    {
      what: "a PEM key a byte over it",
      content: () =>
        spacedTo(
          generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }),
          MAX_PEM_TEXT_BYTES + 1,
        ),
    },
    {
      what: "a text a byte over it, the armor inside",
      content: () =>
        spacedTo(`deploy notes\n${opensshArmor(OPENSSH_MAGIC)}`, MAX_PEM_TEXT_BYTES + 1),
    },
  ];

  it.each(stored)("stores $what byte for byte, as before", async ({ content }) => {
    const bytes = content();

    const value = await importOf(bytes);

    expect(value.equals(bytes)).toBe(true);
  });
});

describe("the input refusals are INVALID_INPUT, their messages unchanged", () => {
  const refusals: { label: string; refusal: () => { call: () => unknown; message: string } }[] = [
    {
      label: "a missing file",
      refusal: () => {
        const missing = join(tempDir, "nope.pem");
        return {
          call: () => readSecretValueFromFile(missing),
          message: `Cannot read file: ${missing}`,
        };
      },
    },
    {
      label: "a directory",
      refusal: () => ({
        call: () => readSecretValueFromFile(tempDir),
        message: `Cannot read file: ${tempDir}`,
      }),
    },
    {
      label: "a file over the 1 MiB cap",
      refusal: () => {
        const oversize = writeTemp("big.bin", Buffer.alloc(MAX_SECRET_FILE_BYTES + 1));
        return {
          call: () => readSecretValueFromFile(oversize),
          message: `File exceeds the 1 MiB secret-value limit: ${oversize}`,
        };
      },
    },
    {
      label: "an empty file",
      refusal: () => {
        const empty = writeTemp("empty", "");
        return {
          call: () => readSecretValueFromFile(empty),
          message: "Secret value cannot be empty.",
        };
      },
    },
    {
      label: "an empty prompted value",
      refusal: () => ({
        call: () => resolveSecretValue({ input: endedInput(), output: sink() }),
        message: "Secret value cannot be empty.",
      }),
    },
    {
      label: "an empty key passphrase",
      refusal: () => {
        const encrypted = writeTemp("enc.pem", encryptedPkcs8Ed25519().privateKey);
        return {
          call: () =>
            resolveSecretValue({ fromFile: encrypted, input: endedInput(), output: sink() }),
          message: "Key passphrase cannot be empty.",
        };
      },
    },
  ];

  it.each(refusals)("refuses $label", async ({ refusal }) => {
    const { call, message } = refusal();
    const err = await expectVaultError(call, ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(message);
  });
});

describe("resolveSecretValue — vault-error passthrough", () => {
  it("propagates a VaultError instance unchanged", async () => {
    const { privateKey } = encryptedPkcs8Ed25519();
    const path = writeTemp("enc.pem", privateKey);
    const input = new PassThrough();
    const p = resolveSecretValue({ fromFile: path, input, output: sink() });
    input.write("wrong\n");
    await expect(p).rejects.toBeInstanceOf(VaultError);
  });
});
