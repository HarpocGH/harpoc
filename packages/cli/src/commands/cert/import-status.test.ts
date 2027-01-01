import { createPrivateKey } from "node:crypto";
import { mkdirSync, readFileSync, readSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";

const { mockEngine, mockPromptHidden } = vi.hoisted(() => ({
  mockEngine: {
    importCertificate: vi.fn(),
    getCertificateStatus: vi.fn(),
    verifyToken: vi.fn(),
    auditScopeRefusal: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
  mockPromptHidden: vi.fn(),
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  resolveSecretId: vi.fn().mockResolvedValue("secret-id-1"),
}));

// Only the prompt is faked: resolveSecretValue itself stays real, so the
// encrypted-key path exercises the actual analyze -> prompt -> decrypt chain.
vi.mock("../../utils/prompt.js", () => ({ promptHidden: mockPromptHidden }));

// Spy wrapper around the real implementation — the returned buffer has to be
// observable to assert it was wiped after the engine handoff.
vi.mock("../../utils/secret-value.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/secret-value.js")>();
  return { ...actual, resolveSecretValue: vi.fn(actual.resolveSecretValue) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    readFileSync: vi.fn(actual.readFileSync),
    readSync: vi.fn(actual.readSync),
  };
});

import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { resolveSecretValue } from "../../utils/secret-value.js";
import { readPemFile, registerCertImportCommand } from "./import.js";
import { registerCertStatusCommand } from "./status.js";
import { buildCli, spyCli, tokenFixture, type CliSpies } from "../../__fixtures__/cli-harness.js";
import { OPENSSH_MAGIC, opensshArmor, opensshEd25519Key } from "../../__fixtures__/openssh-key.js";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";

const FIXTURES = fileURLToPath(new URL("../../__fixtures__/certs/", import.meta.url));
const KEY_PATH = join(FIXTURES, "rsa-key.pem");
const CERT_PATH = join(FIXTURES, "rsa-cert.pem");
const EC_CERT_PATH = join(FIXTURES, "ec-cert.pem");
const KEY_PEM = readFileSync(KEY_PATH, "utf8");
const CERT_PEM = readFileSync(CERT_PATH, "utf8");
const EC_CERT_PEM = readFileSync(EC_CERT_PATH, "utf8");
const KEY_PASSPHRASE = "testpass";
/** The head of an encrypted `openssh-key-v1` container: its magic and its cipher's name. */
const ENCRYPTED_CONTAINER_HEAD = Buffer.concat([
  OPENSSH_MAGIC,
  Buffer.from("\x00\x00\x00\x0aaes256-ctr", "latin1"),
]);

/** Fixture subject/SAN: CN=fixture.example.com, valid 2026-08-16 -> 2036-08-13. */
const STATUS = {
  secret_id: "secret-id-1",
  subject: "CN=fixture.example.com",
  issuer: "CN=fixture.example.com",
  not_before: 1_787_000_000_000,
  not_after: 2_102_000_000_000,
  auto_renew: true,
  renewal_status: "ok" as const,
  key_algorithm: "RSA 2048",
  key_class: "flagged" as const,
};

let tempDir: string;
let spies: CliSpies;

const run = buildCli(
  (program) => {
    const cert = program.command("cert").description("Manage certificate secrets");
    registerCertImportCommand(cert);
    registerCertStatusCommand(cert);
  },
  ["cert"],
);
const PEM_ARMOR = "PRIVATE KEY";

/** The buffer resolveSecretValue handed the command, for wipe assertions. */
async function resolvedKeyBuffer(): Promise<Buffer> {
  const result = vi.mocked(resolveSecretValue).mock.results[0];
  if (result === undefined || result.type !== "return") throw new Error("no resolved value");
  return (await result.value) as Buffer;
}

function writeTemp(name: string, contents: string): string {
  const path = join(tempDir, name);
  writeFileSync(path, contents);
  return path;
}

/** A file that stats as a regular file and then fails each read; every other file is read. */
function unreadable(name: string, contents: string): string {
  const path = writeTemp(name, contents);
  const read = vi.mocked(readFileSync).getMockImplementation() as typeof readFileSync;
  vi.mocked(readFileSync).mockImplementation(((...args: Parameters<typeof readFileSync>) => {
    if (args[0] === path) throw new Error("EACCES");
    return read(...args);
  }) as typeof readFileSync);
  return path;
}

beforeEach(() => {
  vi.clearAllMocks();
  tempDir = join(tmpdir(), `harpoc-cert-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });

  vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
  mockEngine.importCertificate.mockResolvedValue({
    handle: "secret://web",
    secretId: "secret-id-1",
  });
  mockEngine.getCertificateStatus.mockReturnValue(STATUS);
  mockEngine.verifyToken.mockReturnValue(tokenFixture());
  mockPromptHidden.mockResolvedValue(KEY_PASSPHRASE);

  spies = spyCli();
});

afterEach(() => {
  spies.restore();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("cert import", () => {
  it("imports a key/certificate pair and reports the handle", async () => {
    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);

    expect(mockEngine.importCertificate).toHaveBeenCalledWith(
      "web",
      KEY_PEM,
      {
        certificatePem: expect.stringContaining("BEGIN CERTIFICATE") as string,
        chainPem: undefined,
        autoRenew: undefined,
        renewBeforeDays: 30,
      },
      undefined,
      undefined,
    );
    expect(spies.logSpy).toHaveBeenCalledWith(expect.stringContaining("secret://web"));
    expect(spies.logSpy).toHaveBeenCalledWith(expect.stringContaining("imported"));
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("--json prints exactly the handle record", async () => {
    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--json"]);

    const printed = JSON.parse(spies.logSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(printed).toEqual({ handle: "secret://web" });
  });

  it("forwards --project and --renew-before-days", async () => {
    await run([
      "import",
      "web",
      "--key",
      KEY_PATH,
      "--cert",
      CERT_PATH,
      "--project",
      "team-a",
      "--renew-before-days",
      "14",
    ]);

    expect(mockEngine.importCertificate).toHaveBeenCalledWith(
      "web",
      KEY_PEM,
      expect.objectContaining({ renewBeforeDays: 14 }),
      "team-a",
      undefined,
    );
  });

  it("no longer accepts --auto-renew (auto_renew is ACME-only)", async () => {
    await expect(
      run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--auto-renew"]),
    ).rejects.toThrow("unknown option '--auto-renew'");

    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("splits a bundled certificate file into leaf and chain", async () => {
    const bundle = writeTemp("bundle.pem", `${CERT_PEM}\n${EC_CERT_PEM}`);

    await run(["import", "web", "--key", KEY_PATH, "--cert", bundle]);

    const opts = mockEngine.importCertificate.mock.calls[0]?.[2] as {
      certificatePem: string;
      chainPem?: string;
    };
    expect(opts.certificatePem.match(/BEGIN CERTIFICATE/g)).toHaveLength(1);
    expect(opts.certificatePem.trim()).toBe(CERT_PEM.trim());
    expect(opts.chainPem?.trim()).toBe(EC_CERT_PEM.trim());
  });

  it("an explicit --chain file wins over a chain carried by the bundle", async () => {
    const bundle = writeTemp("bundle.pem", `${CERT_PEM}\n${CERT_PEM}`);
    const chain = writeTemp("chain.pem", EC_CERT_PEM);

    await run(["import", "web", "--key", KEY_PATH, "--cert", bundle, "--chain", chain]);

    const opts = mockEngine.importCertificate.mock.calls[0]?.[2] as { chainPem?: string };
    expect(opts.chainPem?.trim()).toBe(EC_CERT_PEM.trim());
  });

  it("prompts once for the passphrase of an encrypted key and stores it decrypted", async () => {
    const encrypted = createPrivateKey(KEY_PEM)
      .export({
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: KEY_PASSPHRASE,
      })
      .toString();
    expect(encrypted).toContain("BEGIN ENCRYPTED PRIVATE KEY");
    const encryptedPath = writeTemp("enc-key.pem", encrypted);

    await run(["import", "web", "--key", encryptedPath, "--cert", CERT_PATH]);

    expect(mockPromptHidden).toHaveBeenCalledTimes(1);
    expect(mockPromptHidden).toHaveBeenCalledWith("Key passphrase: ", undefined, undefined);
    const storedKey = mockEngine.importCertificate.mock.calls[0]?.[1] as string;
    expect(storedKey.includes("ENCRYPTED")).toBe(false);
    expect(storedKey).toContain("BEGIN PRIVATE KEY");
    // Same key material, just unwrapped: it still matches the certificate.
    expect(createPrivateKey(storedKey).export({ type: "pkcs8", format: "pem" })).toBe(
      createPrivateKey(KEY_PEM).export({ type: "pkcs8", format: "pem" }),
    );
  });

  it("a wrong passphrase fails with KEY_PASSPHRASE_INVALID and writes nothing", async () => {
    const encrypted = createPrivateKey(KEY_PEM)
      .export({
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: KEY_PASSPHRASE,
      })
      .toString();
    const encryptedPath = writeTemp("enc-key.pem", encrypted);
    mockPromptHidden.mockResolvedValue("wrong");

    await expect(
      run(["import", "web", "--key", encryptedPath, "--cert", CERT_PATH]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("KEY_PASSPHRASE_INVALID"));
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it.each<[string, () => string]>([
    ["a container the key loader takes", () => opensshEd25519Key()],
    ["a container cut behind its magic", () => opensshArmor(OPENSSH_MAGIC)],
    ["an encrypted container", () => opensshArmor(ENCRYPTED_CONTAINER_HEAD)],
    ["a container behind the certificate's own PEM key", () => `${KEY_PEM}${opensshEd25519Key()}`],
    [
      "a container in front of the certificate's own PEM key",
      () => `${opensshEd25519Key()}${KEY_PEM}`,
    ],
  ])("an OpenSSH key file is refused once, before the vault opens: %s", async (_label, key) => {
    const keyPath = writeTemp("id_key", key());

    await expect(run(["import", "web", "--key", keyPath, "--cert", CERT_PATH])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: [INVALID_INPUT] cert import --key: the file holds an OpenSSH private key; give the certificate's key as PEM (PKCS#8, PKCS#1 or SEC1)",
      ],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockPromptHidden).toHaveBeenCalledTimes(0);
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
  });

  it.each<{ what: string; file: () => string; refusal: string }>([
    {
      what: "a missing file",
      file: () => join(tempDir, "missing_key"),
      refusal: "Cannot read file",
    },
    { what: "a directory", file: () => tempDir, refusal: "Cannot read file" },
    {
      what: "a file that fails to read",
      file: () => {
        vi.mocked(readSync).mockImplementation(() => {
          throw new Error("EIO");
        });
        return unreadable("id_key", KEY_PEM);
      },
      refusal: "Cannot read file",
    },
    {
      what: "an OpenSSH key file over the 1 MiB cap",
      file: () => writeTemp("id_big", `${opensshEd25519Key()}${"\n".repeat(1024 * 1024)}`),
      refusal: "File exceeds the 1 MiB secret-value limit",
    },
  ])(
    "the look before the vault says nothing of $what: a sealed vault and a token's refusal come first, the import's own refusal last",
    async ({ file, refusal }) => {
      const keyPath = file();
      const argv = ["import", "web", "--key", keyPath, "--cert", CERT_PATH];

      try {
        vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());
        await expect(run(argv)).rejects.toThrow("process.exit");
        mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));
        await expect(run([...argv, "--token", "jwt-value"])).rejects.toThrow("process.exit");
        await expect(run(argv)).rejects.toThrow("process.exit");
      } finally {
        vi.mocked(loadUnlockedEngine).mockReset();
        vi.mocked(readFileSync).mockReset();
        vi.mocked(readSync).mockReset();
      }

      expect(spies.errorSpy.mock.calls).toEqual([
        ["Error: Vault is locked. Run 'harpoc unlock' first."],
        ["Error: [ACCESS_DENIED] Access denied: Token lacks permission: create"],
        [`Error: [INVALID_INPUT] ${refusal}: ${keyPath}`],
      ]);
      expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
    },
  );

  it("the look before the vault zeroes the bytes it read, of a file it refuses and of one it passes on, and leaves the file's offset where it stands", async () => {
    const container = opensshEd25519Key();
    const openssh = writeTemp("id_key", container);

    await expect(run(["import", "web", "--key", openssh, "--cert", CERT_PATH])).rejects.toThrow(
      "process.exit",
    );
    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);

    const { calls, results } = vi.mocked(readSync).mock;
    expect(results.map((result) => result.value as number)).toEqual([
      container.length,
      KEY_PEM.length,
    ]);
    expect(calls.map((call) => allZero(call[1] as Buffer))).toEqual([true, true]);
    expect(calls.map((call) => (call as unknown[])[4])).toEqual([0, 0]);
  });

  it("an unencrypted key never prompts", async () => {
    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);
    expect(mockPromptHidden).toHaveBeenCalledTimes(0);
  });

  it("zeroes the resolved key buffer after the engine handoff", async () => {
    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);

    const buffer = await resolvedKeyBuffer();
    expect(buffer.length).toBeGreaterThan(0);
    expect(allZero(buffer)).toBe(true);
  });

  it("zeroes the resolved key buffer even when the engine rejects", async () => {
    mockEngine.importCertificate.mockRejectedValue(VaultError.certPrivateKeyMismatch());

    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH])).rejects.toThrow(
      "process.exit",
    );

    const buffer = await resolvedKeyBuffer();
    expect(allZero(buffer)).toBe(true);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("never echoes key material to stdout or stderr", async () => {
    const keyBody = KEY_PEM.split("\n")[1] as string;
    expect(keyBody.length).toBeGreaterThan(16);

    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);

    const written = [...spies.logSpy.mock.calls, ...spies.errorSpy.mock.calls].flat().join("\n");
    expectAbsent(written, keyBody);
    expectAbsent(written, PEM_ARMOR);
  });

  it("a missing --cert is refused by commander", async () => {
    await expect(run(["import", "web", "--key", KEY_PATH])).rejects.toThrow(
      /required option '--cert/,
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a missing --key is refused by commander", async () => {
    await expect(run(["import", "web", "--cert", CERT_PATH])).rejects.toThrow(
      /required option '--key/,
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an out-of-range --renew-before-days fails before the vault is opened", async () => {
    await expect(
      run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--renew-before-days", "4000"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid renew-before-days "4000"'),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--renew-before-days above the engine's 365 ceiling is refused before the vault is opened", async () => {
    await expect(
      run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--renew-before-days", "366"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid renew-before-days "366"'),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an empty --key is refused instead of falling through to the hidden prompt", async () => {
    // resolveSecretValue guards on truthiness, so an empty path reads as "no
    // file given" and would silently wait for a human to type the key.
    await expect(run(["import", "web", "--key", "", "--cert", CERT_PATH])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--key requires a path"));
    expect(mockPromptHidden).toHaveBeenCalledTimes(0);
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an empty --cert is refused up front", async () => {
    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", ""])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--cert requires a path"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an empty --chain is refused rather than silently ignored", async () => {
    await expect(
      run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--chain", ""]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--chain requires a path"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a directory given as --cert is refused, not read", async () => {
    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", tempDir])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Cannot read certificate file"),
    );
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("a certificate file over the 1 MiB cap is refused before it is read", async () => {
    const oversize = writeTemp("huge.pem", "x".repeat(1024 * 1024 + 1));

    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", oversize])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("certificate file exceeds the 1 MiB limit"),
    );
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("an empty certificate file is refused", async () => {
    const empty = writeTemp("empty.pem", "   \n");

    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", empty])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("certificate file is empty"),
    );
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("an unreadable certificate file fails before the key is imported or prompted", async () => {
    await expect(
      run(["import", "web", "--key", KEY_PATH, "--cert", join(tempDir, "missing.pem")]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Cannot read certificate file"),
    );
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
    expect(mockPromptHidden).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("a certificate file with no PEM block is refused by the manager", async () => {
    const garbage = writeTemp("garbage.pem", "not a certificate\n");

    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", garbage])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("CERT_INVALID"));
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("a sealed vault fails before the key is imported", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());

    await expect(run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Vault is locked"));
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("a token without 'create' is refused before any PEM is read", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));

    await expect(
      run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--token", "jwt-value"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Token lacks permission: create"),
    );
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("ACCESS_DENIED"));
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("a token with 'create' imports and attributes the audit rows to its principal", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["create"] }));

    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH, "--token", "jwt-value"]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(1);
    // Parity with `secret set`: without this the secret.create and
    // cert.issue rows are NULL-principal, i.e. indistinguishable from the
    // trusted local path.
    expect(mockEngine.importCertificate.mock.calls[0]?.[4]).toEqual({
      principal_type: "agent",
      principal_id: "agent-1",
      token_id: "jti-1",
      token_expires_at: 2_000_000_000_000,
      interface: "cli",
    });
  });

  it("passes no caller on the trusted local path, keeping the rows NULL-principal", async () => {
    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);

    expect(mockEngine.importCertificate.mock.calls[0]?.[4]).toBeUndefined();
  });

  it("an ambient HARPOC_TOKEN is honoured when --token is absent", async () => {
    process.env.HARPOC_TOKEN = "ambient-jwt";
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["create"] }));

    await run(["import", "web", "--key", KEY_PATH, "--cert", CERT_PATH]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("ambient-jwt");
  });
});

/** A certificate file that stats as a regular file and then fails to read. */
function unreadableCertificate(): string {
  return unreadable("unreadable.pem", CERT_PEM);
}

describe("cert import — the input refusals are INVALID_INPUT envelopes under --json", () => {
  afterEach(() => {
    vi.mocked(readFileSync).mockReset();
  });

  const refusals: {
    label: string;
    refusal: () => { flags: string[]; message: string; readPath?: string };
  }[] = [
    {
      label: "an empty --key",
      refusal: () => ({
        flags: ["--key", "", "--cert", CERT_PATH],
        message: "--key requires a path to a private key PEM file.",
      }),
    },
    {
      label: "an empty --cert",
      refusal: () => ({
        flags: ["--key", KEY_PATH, "--cert", ""],
        message: "--cert requires a path to a certificate PEM file.",
      }),
    },
    {
      label: "an empty --chain",
      refusal: () => ({
        flags: ["--key", KEY_PATH, "--cert", CERT_PATH, "--chain", ""],
        message: "--chain requires a path to a chain PEM file, or omit it entirely.",
      }),
    },
    {
      label: "an OpenSSH key file",
      refusal: () => ({
        flags: ["--key", writeTemp("id_key", opensshEd25519Key()), "--cert", CERT_PATH],
        message:
          "cert import --key: the file holds an OpenSSH private key; give the certificate's key as PEM (PKCS#8, PKCS#1 or SEC1)",
      }),
    },
    {
      label: "a missing certificate file",
      refusal: () => {
        const missing = join(tempDir, "missing.pem");
        return {
          flags: ["--key", KEY_PATH, "--cert", missing],
          message: `Cannot read certificate file: ${missing}`,
        };
      },
    },
    {
      label: "a certificate file that fails to read",
      refusal: () => {
        const unreadable = unreadableCertificate();
        return {
          flags: ["--key", KEY_PATH, "--cert", unreadable],
          message: `Cannot read certificate file: ${unreadable}`,
          readPath: unreadable,
        };
      },
    },
    {
      label: "a certificate file over the 1 MiB cap",
      refusal: () => {
        const oversize = writeTemp("huge.pem", "x".repeat(1024 * 1024 + 1));
        return {
          flags: ["--key", KEY_PATH, "--cert", oversize],
          message: `The certificate file exceeds the 1 MiB limit: ${oversize}`,
        };
      },
    },
    {
      label: "an empty certificate file",
      refusal: () => {
        const empty = writeTemp("empty.pem", "   \n");
        return {
          flags: ["--key", KEY_PATH, "--cert", empty],
          message: `The certificate file is empty: ${empty}`,
        };
      },
    },
  ];

  it.each(refusals)("refuses $label, its message unchanged", async ({ refusal }) => {
    const { flags, message, readPath } = refusal();

    await expect(run(["import", "web", ...flags, "--json"])).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "INVALID_INPUT", message })],
    ]);
    if (readPath !== undefined) {
      expect(vi.mocked(readFileSync)).toHaveBeenCalledWith(readPath, "utf8");
    }
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(resolveSecretValue).toHaveBeenCalledTimes(0);
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
  });
});

describe("readPemFile — the refusals are INVALID_INPUT, their messages unchanged", () => {
  afterEach(() => {
    vi.mocked(readFileSync).mockReset();
  });

  const refusals: {
    label: string;
    refusal: () => { path: string; message: string; readPath?: string };
  }[] = [
    {
      label: "a missing file",
      refusal: () => {
        const missing = join(tempDir, "missing.pem");
        return { path: missing, message: `Cannot read chain file: ${missing}` };
      },
    },
    {
      label: "a file that fails to read",
      refusal: () => {
        const unreadable = unreadableCertificate();
        return {
          path: unreadable,
          message: `Cannot read chain file: ${unreadable}`,
          readPath: unreadable,
        };
      },
    },
    {
      label: "a file over the 1 MiB cap",
      refusal: () => {
        const oversize = writeTemp("huge.pem", "x".repeat(1024 * 1024 + 1));
        return { path: oversize, message: `The chain file exceeds the 1 MiB limit: ${oversize}` };
      },
    },
    {
      label: "an empty file",
      refusal: () => {
        const empty = writeTemp("empty.pem", "   \n");
        return { path: empty, message: `The chain file is empty: ${empty}` };
      },
    },
  ];

  it.each(refusals)("refuses $label", async ({ refusal }) => {
    const { path, message, readPath } = refusal();
    const err = await expectVaultError(() => readPemFile(path, "chain"), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(message);
    if (readPath !== undefined) {
      expect(vi.mocked(readFileSync)).toHaveBeenCalledWith(readPath, "utf8");
    }
  });
});

describe("cert import — the PEM reads stay after the vault and the token check", () => {
  it("a locked vault reports VAULT_LOCKED before a missing certificate file", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());
    try {
      await expect(
        run(["import", "web", "--key", KEY_PATH, "--cert", join(tempDir, "missing.pem"), "--json"]),
      ).rejects.toThrow("process.exit");

      expect(spies.errorSpy.mock.calls).toEqual([
        [JSON.stringify({ error: "VAULT_LOCKED", message: "Vault is locked" })],
      ]);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    } finally {
      vi.mocked(loadUnlockedEngine).mockReset();
      vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
    }
  });

  it("a token without 'create' reports ACCESS_DENIED before a missing certificate file", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));

    await expect(
      run([
        "import",
        "web",
        "--key",
        KEY_PATH,
        "--cert",
        join(tempDir, "missing.pem"),
        "--token",
        "jwt-value",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "ACCESS_DENIED",
          message: "Access denied: Token lacks permission: create",
        }),
      ],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

describe("cert status", () => {
  it("prints the certificate record", async () => {
    await run(["status", "secret://web"]);

    expect(mockEngine.getCertificateStatus).toHaveBeenCalledWith(
      "secret-id-1",
      undefined,
      "secret://web",
    );
    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain("Subject");
    expect(printed).toContain("CN=fixture.example.com");
    expect(printed).toContain("Issuer");
    expect(printed).toContain("Not before");
    expect(printed).toContain("Not after");
    expect(printed).toContain("Auto renew");
    expect(printed).toContain("Renewal status");
    expect(printed).toContain("ok");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("the record shows Key algorithm and Key class", async () => {
    await run(["status", "secret://web"]);
    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toMatch(/^Key algorithm\s+RSA 2048$/m);
    expect(printed).toMatch(/^Key class\s+flagged$/m);

    spies.logSpy.mockClear();
    mockEngine.getCertificateStatus.mockReturnValue({
      ...STATUS,
      key_algorithm: null,
      key_class: null,
    });
    await run(["status", "secret://web"]);
    const unread = spies.logSpy.mock.calls.flat().join("\n");
    expect(unread).toMatch(/^Key algorithm\s+-$/m);
    expect(unread).toMatch(/^Key class\s+-$/m);
  });

  it("renders the validity window as formatted timestamps, not epoch millis", async () => {
    await run(["status", "secret://web"]);

    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain(new Date(STATUS.not_after).toISOString().slice(0, 10));
    expect(printed).not.toContain(String(STATUS.not_after));
  });

  it("renders a certificate with no stored chain metadata", async () => {
    mockEngine.getCertificateStatus.mockReturnValue({
      ...STATUS,
      issuer: null,
      not_before: null,
      not_after: null,
      auto_renew: false,
      renewal_status: "no_certificate",
    });

    await run(["status", "secret://web"]);

    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain("no_certificate");
    expect(printed).toMatch(/Not after\s+-/);
  });

  it("--json prints the exact CertificateStatus", async () => {
    await run(["status", "secret://web", "--json"]);

    const printed = JSON.parse(spies.logSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(printed).toEqual(STATUS);
  });

  it("a token with 'read' scope succeeds and attributes the call", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));

    await run(["status", "secret://web", "--token", "jwt-value"]);

    expect(mockEngine.getCertificateStatus).toHaveBeenCalledWith(
      "secret-id-1",
      {
        principal_type: "agent",
        principal_id: "agent-1",
        token_id: "jti-1",
        token_expires_at: 2_000_000_000_000,
        interface: "cli",
      },
      "secret://web",
    );
  });

  it("a rotate-only token is denied with ACCESS_DENIED before the engine read", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["rotate"] }));

    await expect(run(["status", "secret://web", "--token", "jwt-value"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("ACCESS_DENIED"));
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Token lacks permission: read"),
    );
    expect(mockEngine.getCertificateStatus).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("a sealed vault renders the unlock guidance and exits 1", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());

    await expect(run(["status", "secret://web"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Vault is locked"));
  });

  it("--json renders an engine refusal as a JSON error envelope", async () => {
    mockEngine.getCertificateStatus.mockImplementation(() => {
      throw VaultError.certInvalid("no stored certificate");
    });

    await expect(run(["status", "secret://web", "--json"])).rejects.toThrow("process.exit");

    const envelope = JSON.parse(spies.errorSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(envelope.error).toBe("CERT_INVALID");
  });
});
