import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { allZero } from "@harpoc/test-utils";

const { mockEngine, mockResolveSecretValue } = vi.hoisted(() => ({
  mockEngine: {
    listSecrets: vi.fn(),
    createSecret: vi.fn(),
    setSecretValue: vi.fn(),
    rotateSecret: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
  mockResolveSecretValue: vi.fn(),
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn(),
}));

vi.mock("../../utils/secret-value.js", () => ({
  resolveSecretValue: mockResolveSecretValue,
}));

import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { registerSecretSetCommand } from "./set.js";
import { registerSecretRotateCommand } from "./rotate.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";
import { coreSshFixturePath } from "../../__fixtures__/openssh-key.js";

const loadEngineMock = vi.mocked(loadUnlockedEngine);

let spies: CliSpies;

beforeEach(() => {
  vi.clearAllMocks();
  loadEngineMock.mockResolvedValue(mockEngine as never);
  mockEngine.listSecrets.mockReturnValue([]);
  mockEngine.createSecret.mockResolvedValue({ handle: "secret://k", name: "k" });
  mockEngine.rotateSecret.mockResolvedValue(undefined);
  mockResolveSecretValue.mockResolvedValue(Buffer.from("resolved-value", "utf8"));
  // set.ts/rotate.ts read process.env.HARPOC_TOKEN as a fallback; this suite's
  // mockEngine has no verifyToken, and spyCli() removes an ambient one. The exit
  // stub returns: these cases assert what happened before the refusal's exit.
  spies = spyCli();
  spies.exitSpy.mockImplementation(() => undefined as never);
});

afterEach(() => {
  spies.restore();
});

const run = buildCli(
  (program) => {
    const secret = program.command("secret");
    registerSecretSetCommand(secret);
    registerSecretRotateCommand(secret);
  },
  ["secret"],
);

describe("secret set/rotate — sealed vault fails before the value is resolved", () => {
  beforeEach(() => {
    loadEngineMock.mockRejectedValue(VaultError.vaultLocked());
  });

  it("set: a sealed vault never consults the value/passphrase prompt", async () => {
    await run(["set", "k", "--from-file", "/nonexistent/key.pem"]);
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    // Pre-fix, resolveSecretValue ran (and could prompt for a passphrase,
    // leaving decrypted key material unwiped) before the engine load threw.
    expect(mockResolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("rotate: a sealed vault never consults the value/passphrase prompt", async () => {
    await run(["rotate", "secret://k", "--from-file", "/nonexistent/key.pem"]);
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(mockResolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("control: an unlocked vault resolves the value and stores it", async () => {
    loadEngineMock.mockResolvedValue(mockEngine as never);
    await run(["set", "k"]);
    expect(mockResolveSecretValue).toHaveBeenCalledTimes(1);
    expect(mockEngine.createSecret).toHaveBeenCalledWith(
      expect.objectContaining({ name: "k", value: expect.any(Buffer) }),
      undefined,
    );
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });
});

describe("secret set/rotate — value wiped even when the engine call throws", () => {
  it("set: the resolved buffer is zeroed after createSecret rejects", async () => {
    const value = Buffer.from("super-secret-material", "utf8");
    mockResolveSecretValue.mockResolvedValue(value);
    mockEngine.createSecret.mockRejectedValue(
      new VaultError(ErrorCode.DUPLICATE_SECRET, "duplicate"),
    );

    await run(["set", "k"]);

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(allZero(value)).toBe(true);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("rotate: the resolved buffer is zeroed after rotateSecret rejects", async () => {
    const value = Buffer.from("rotated-secret-material", "utf8");
    mockResolveSecretValue.mockResolvedValue(value);
    mockEngine.rotateSecret.mockRejectedValue(
      new VaultError(ErrorCode.SECRET_NOT_FOUND, "missing"),
    );

    await run(["rotate", "secret://k"]);

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(allZero(value)).toBe(true);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("control: the success path wipes too", async () => {
    const value = Buffer.from("stored-secret-material", "utf8");
    mockResolveSecretValue.mockResolvedValue(value);

    await run(["set", "k"]);

    expect(mockEngine.createSecret).toHaveBeenCalledTimes(1);
    expect(allZero(value)).toBe(true);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });
});

describe("secret set — type validation precedes any prompt", () => {
  it("an invalid --type fails before the value is resolved", async () => {
    await run(["set", "k", "--type", "not-a-type"]);
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(mockResolveSecretValue).toHaveBeenCalledTimes(0);
    expect(loadEngineMock).toHaveBeenCalledTimes(0);
  });
});

describe("secret set — the --type refusal is an INVALID_INPUT envelope under --json", () => {
  beforeEach(() => {
    spies.exitSpy.mockImplementation(() => {
      throw new Error("process.exit");
    });
  });

  it("an invalid --type prints the INVALID_INPUT envelope, its message unchanged", async () => {
    await expect(run(["set", "k", "--type", "not-a-type", "--json"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "INVALID_INPUT",
          message: 'Invalid secret type: "not-a-type". Valid: api_key, oauth_token, certificate',
        }),
      ],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(mockResolveSecretValue).toHaveBeenCalledTimes(0);
    expect(loadEngineMock).toHaveBeenCalledTimes(0);
  });
});

// getting-started documents `secret set --type`
// with its valid values and `--json`; the invalid value is pinned above.
describe("secret set — a valid --type and --json", () => {
  it("--type certificate reaches createSecret as the secret's type", async () => {
    await run(["set", "k", "--type", "certificate"]);
    expect(mockEngine.createSecret).toHaveBeenCalledTimes(1);
    expect(mockEngine.createSecret).toHaveBeenCalledWith(
      { name: "k", type: "certificate", project: undefined, value: expect.any(Buffer) },
      undefined,
    );
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("--json prints the engine's create result as one JSON document, not the OK line", async () => {
    const created = { handle: "secret://k", status: "created", message: "Secret created" };
    mockEngine.createSecret.mockResolvedValueOnce(created);
    await run(["set", "k", "--json"]);
    expect(JSON.parse(spies.stdout())).toEqual(created);
    expect(spies.stderr()).toBe("");
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });
});

describe("secret set/rotate — --no-decrypt and --from-file Commander mapping", () => {
  // The classic Commander negation trap: `--no-decrypt` materializes as
  // options.decrypt === false, NOT options.noDecrypt. Reading the wrong
  // property would silently decrypt anyway — pinned against real Commander.
  it("set: --no-decrypt reaches resolveSecretValue as noDecrypt: true", async () => {
    await run(["set", "k", "--no-decrypt"]);
    expect(mockResolveSecretValue).toHaveBeenCalledWith(
      expect.objectContaining({ noDecrypt: true }),
    );
  });

  it("set: the default decrypts at import (noDecrypt: false)", async () => {
    await run(["set", "k"]);
    expect(mockResolveSecretValue).toHaveBeenCalledWith(
      expect.objectContaining({ noDecrypt: false }),
    );
  });

  it("rotate: --no-decrypt reaches resolveSecretValue as noDecrypt: true", async () => {
    await run(["rotate", "secret://k", "--no-decrypt"]);
    expect(mockResolveSecretValue).toHaveBeenCalledWith(
      expect.objectContaining({ noDecrypt: true }),
    );
  });

  it("rotate: the default decrypts at import (noDecrypt: false)", async () => {
    await run(["rotate", "secret://k"]);
    expect(mockResolveSecretValue).toHaveBeenCalledWith(
      expect.objectContaining({ noDecrypt: false }),
    );
  });

  it.each([
    ["set", ["set", "k"]],
    ["set --no-decrypt", ["set", "k", "--no-decrypt"]],
    ["rotate", ["rotate", "secret://k"]],
    ["rotate --no-decrypt", ["rotate", "secret://k", "--no-decrypt"]],
  ])(
    "%s tells resolveSecretValue that the command has --from-file and --no-decrypt",
    async (_label, args) => {
      await run(args);
      expect(mockResolveSecretValue.mock.calls).toEqual([
        [expect.objectContaining({ hasImportFlags: true })],
      ]);
    },
  );

  it("both commands forward the --from-file path verbatim", async () => {
    await run(["set", "k", "--from-file", "C:/keys/id.pem"]);
    expect(mockResolveSecretValue).toHaveBeenCalledWith(
      expect.objectContaining({ fromFile: "C:/keys/id.pem" }),
    );
    mockResolveSecretValue.mockClear();
    await run(["rotate", "secret://k", "--from-file", "C:/keys/id.pem"]);
    expect(mockResolveSecretValue).toHaveBeenCalledWith(
      expect.objectContaining({ fromFile: "C:/keys/id.pem" }),
    );
  });
});

describe("secret set/rotate --from-file: a key's algorithm and class on standard error", () => {
  const keygen = (name: Parameters<typeof coreSshFixturePath>[0]): string =>
    readFileSync(coreSshFixturePath(name), "utf8");
  const pkcs8Ed25519 = generateKeyPairSync("ed25519").privateKey.export({
    type: "pkcs8",
    format: "pem",
  }) as string;

  const COMMANDS = [
    { command: "set", args: ["set", "k"], ok: "OK: Secret 'k' created (secret://k)" },
    { command: "rotate", args: ["rotate", "secret://k"], ok: "OK: Secret rotated (secret://k)" },
  ];
  const underEachCommand = <T extends object>(cases: T[]) =>
    COMMANDS.flatMap((command) => cases.map((one) => ({ ...command, ...one })));

  /** The bytes the engine was handed at each call, copied then: the command wipes its own after it. */
  let stored: Buffer[];

  beforeEach(() => {
    stored = [];
    mockEngine.createSecret.mockImplementation(async ({ value }: { value: Uint8Array }) => {
      stored.push(Buffer.from(value));
      return { handle: "secret://k", name: "k" };
    });
    const store = async (_handle: string, value: Uint8Array): Promise<void> => {
      stored.push(Buffer.from(value));
    };
    mockEngine.setSecretValue.mockImplementation(store);
    mockEngine.rotateSecret.mockImplementation(store);
  });

  it.each(
    underEachCommand([
      {
        key: "an Ed25519 key in an OpenSSH container",
        text: keygen("ed25519_openssh"),
        line: "Key: Ed25519 (flagged)",
      },
      { key: "an Ed25519 key in PKCS#8", text: pkcs8Ed25519, line: "Key: Ed25519 (flagged)" },
      {
        key: "a P-256 key in SEC1",
        text: keygen("ecdsa256_pem"),
        line: "Key: EC P-256 (flagged)",
      },
      {
        key: "a P-384 key in an OpenSSH container",
        text: keygen("ecdsa384_openssh"),
        line: "Key: EC P-384 (classical)",
      },
      {
        key: "an RSA key in PKCS#1",
        text: keygen("rsa_pem"),
        line: "Key: RSA 2048 (flagged)",
      },
      {
        key: "a hybrid key",
        text: keygen("mldsa44_ed25519_openssh"),
        line: "Key: ML-DSA-44 + Ed25519 (post-quantum)",
      },
    ]),
  )(
    "$command prints one line for $key and stores the file's bytes",
    async ({ args, ok, text, line }) => {
      const value = Buffer.from(text, "utf8");
      mockResolveSecretValue.mockResolvedValue(value);

      await run([...args, "--from-file", "id"]);

      expect(spies.errorSpy.mock.calls).toEqual([[line], [ok]]);
      expect(spies.stdout()).toBe("");
      expect(stored.map((bytes) => bytes.equals(Buffer.from(text, "utf8")))).toEqual([true]);
      expect(allZero(value)).toBe(true);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    },
  );

  it.each(
    underEachCommand([
      { value: "a text that is no key", text: "no key", flags: ["--from-file", "v"] },
      {
        value: "a text that begins as a key and is none",
        text: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        flags: ["--from-file", "v"],
      },
      {
        value: "an OpenSSH container under --no-decrypt",
        text: keygen("ed25519_openssh"),
        flags: ["--from-file", "v", "--no-decrypt"],
      },
      {
        value: "a PEM key under --no-decrypt",
        text: pkcs8Ed25519,
        flags: ["--from-file", "v", "--no-decrypt"],
      },
      { value: "a value given at the prompt", text: pkcs8Ed25519, flags: [] },
    ]),
  )("$command prints no such line for $value", async ({ args, ok, text, flags }) => {
    mockResolveSecretValue.mockResolvedValue(Buffer.from(text, "utf8"));

    await run([...args, ...flags]);

    expect(spies.errorSpy.mock.calls).toEqual([[ok]]);
    expect(spies.stdout()).toBe("");
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it.each(COMMANDS)(
    "$command makes no string, which nothing could zero, of a value without a key nor of any under --no-decrypt",
    async ({ args }) => {
      const values = ["no key", pkcs8Ed25519].map((text) => Buffer.from(text, "utf8"));
      const [plain, key] = values.map((value) => vi.spyOn(value, "toString"));

      mockResolveSecretValue.mockResolvedValueOnce(values[0]).mockResolvedValueOnce(values[1]);
      await run([...args, "--from-file", "v"]);
      await run([...args, "--from-file", "v", "--no-decrypt"]);

      expect(mockResolveSecretValue).toHaveBeenCalledTimes(2);
      expect(plain).toHaveBeenCalledTimes(0);
      expect(key).toHaveBeenCalledTimes(0);
    },
  );

  it("set prints the line for the value of a pending secret too", async () => {
    mockEngine.listSecrets.mockReturnValue([
      { handle: "secret://k", status: "pending", type: "api_key" },
    ]);
    mockResolveSecretValue.mockResolvedValue(Buffer.from(pkcs8Ed25519, "utf8"));

    await run(["set", "k", "--from-file", "id"]);

    expect(stored.map((bytes) => bytes.equals(Buffer.from(pkcs8Ed25519, "utf8")))).toEqual([true]);
    expect(mockEngine.setSecretValue).toHaveBeenCalledTimes(1);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Key: Ed25519 (flagged)"],
      ["OK: Secret 'k' value set (secret://k)"],
    ]);
  });

  it("set --json prints the line on standard error, and on standard output the result as it was", async () => {
    const created = { handle: "secret://k", status: "created", message: "Secret created" };
    mockEngine.createSecret.mockResolvedValueOnce(created);
    mockResolveSecretValue.mockResolvedValue(Buffer.from(pkcs8Ed25519, "utf8"));

    await run(["set", "k", "--from-file", "id", "--json"]);

    expect(spies.stdout()).toBe(JSON.stringify(created, null, 2));
    expect(spies.errorSpy.mock.calls).toEqual([["Key: Ed25519 (flagged)"]]);
  });

  it("set --json prints the line ahead of the envelope where the store refuses the value, and nothing on standard output", async () => {
    mockEngine.createSecret.mockRejectedValue(
      new VaultError(ErrorCode.DUPLICATE_SECRET, "Secret already exists: k"),
    );
    mockResolveSecretValue.mockResolvedValue(Buffer.from(pkcs8Ed25519, "utf8"));

    await run(["set", "k", "--from-file", "id", "--json"]);

    expect(spies.stdout()).toBe("");
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Key: Ed25519 (flagged)"],
      [JSON.stringify({ error: "DUPLICATE_SECRET", message: "Secret already exists: k" })],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
  });

  it.each(COMMANDS)(
    "$command prints the line ahead of the store's own refusal",
    async ({ args }) => {
      const refusal = new VaultError(ErrorCode.SECRET_NOT_FOUND, "missing");
      mockEngine.createSecret.mockRejectedValue(refusal);
      mockEngine.rotateSecret.mockRejectedValue(refusal);
      mockResolveSecretValue.mockResolvedValue(Buffer.from(pkcs8Ed25519, "utf8"));

      await run([...args, "--from-file", "id"]);

      expect(spies.errorSpy.mock.calls).toEqual([["Key: Ed25519 (flagged)"], ["Error: missing"]]);
    },
  );
});
