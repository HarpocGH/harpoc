import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SecretType } from "@harpoc/shared";
import { EphemeralSshAgent, VaultEngine } from "@harpoc/core";
import { createEngine, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { resolveSecretValue } from "../../utils/secret-value.js";
import { registerSecretRotateCommand } from "./rotate.js";
import { buildCli, spyCli } from "../../__fixtures__/cli-harness.js";
import { opensshEd25519Key } from "../../__fixtures__/openssh-key.js";

/**
 * Full decrypt-at-import chain (thesis §4.5.7): encrypted key file →
 * resolveSecretValue (passphrase prompt, in-memory decrypt) → engine storage →
 * use-time EphemeralSshAgent. Plus the at-rest invariant: the passphrase never
 * reaches the vault process's persistence layer.
 */

const TEST_PASSWORD = "test-password-123";
const PASSPHRASE = "sentinel-passphrase-do-not-persist";
const NOT_LOADED_WAY_ROUND =
  "The OpenSSH private key is not stored: the vault cannot load it (malformed or truncated, or of a kind the vault does not take), so no SSH use of it would work. --no-decrypt stores it as it is.";

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-imp-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });
  await engine.initVault(TEST_PASSWORD);
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("encrypted SSH key import — end to end", () => {
  it("imports an encrypted PKCS#8 key and serves it through the ephemeral agent", async () => {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: {
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: PASSPHRASE,
      },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const keyFile = join(tempDir, "id_ed25519_enc.pem");
    writeFileSync(keyFile, privateKey);

    const input = new PassThrough();
    const pending = resolveSecretValue({ fromFile: keyFile, input, output: new PassThrough() });
    input.write(`${PASSPHRASE}\n`);
    const value = await pending;

    const created = await engine.createSecret({
      name: "deploy-key",
      type: SecretType.API_KEY,
      value,
    });

    const stored = await engine.getSecretValue(created.handle);
    const storedPem = Buffer.from(stored).toString("utf8");

    // Stored form is the decrypted PKCS#8 PEM — parses without a passphrase.
    expect(storedPem.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
    expect(() => createPrivateKey(storedPem)).not.toThrow();

    // The exact use_secret path: the ephemeral agent loads the stored value.
    const agent = await EphemeralSshAgent.start(storedPem);
    try {
      expect(agent).toBeTruthy();
    } finally {
      agent.dispose();
    }
  });

  it("never persists the passphrase: sentinel absent from db bytes in every encoding", async () => {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: {
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: PASSPHRASE,
      },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const keyFile = join(tempDir, "key.pem");
    writeFileSync(keyFile, privateKey);

    const input = new PassThrough();
    const pending = resolveSecretValue({ fromFile: keyFile, input, output: new PassThrough() });
    input.write(`${PASSPHRASE}\n`);
    const value = await pending;
    await engine.createSecret({ name: "scan-key", type: SecretType.API_KEY, value });

    const blobs: Buffer[] = [readFileSync(dbPath)];
    for (const suffix of ["-wal", "-shm"]) {
      if (existsSync(dbPath + suffix)) blobs.push(readFileSync(dbPath + suffix));
    }
    const haystack = Buffer.concat(blobs);

    const needles = [
      Buffer.from(PASSPHRASE, "utf8"),
      Buffer.from(Buffer.from(PASSPHRASE, "utf8").toString("base64"), "utf8"),
      Buffer.from(Buffer.from(PASSPHRASE, "utf8").toString("hex"), "utf8"),
      Buffer.from(PASSPHRASE, "utf16le"),
    ];
    for (const needle of needles) {
      expect(haystack.includes(needle)).toBe(false);
    }

    // Positive control: the same scan does find plaintext deliberately written to disk.
    const controlPath = join(tempDir, "control.txt");
    writeFileSync(controlPath, PASSPHRASE);
    expect(readFileSync(controlPath).includes(Buffer.from(PASSPHRASE, "utf8"))).toBe(true);
  });
});

describe("secret rotate --from-file — end to end", () => {
  it("rotating in a decrypted key stores parseable PKCS#8 (resolve → rotateSecret)", async () => {
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: {
        type: "pkcs8",
        format: "pem",
        cipher: "aes-256-cbc",
        passphrase: PASSPHRASE,
      },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const keyFile = join(tempDir, "rotate_enc.pem");
    writeFileSync(keyFile, privateKey);

    const created = await engine.createSecret({
      name: "rotate-me",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from("initial-value", "utf8")),
    });

    const input = new PassThrough();
    const pending = resolveSecretValue({ fromFile: keyFile, input, output: new PassThrough() });
    input.write(`${PASSPHRASE}\n`);
    const value = await pending;
    await engine.rotateSecret(created.handle, value);

    const stored = Buffer.from(await engine.getSecretValue(created.handle)).toString("utf8");
    expect(stored.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
    expect(() => createPrivateKey(stored)).not.toThrow();
    expect(Object.is(stored, privateKey)).toBe(false);
  });

  it("the real Commander rotate action replaces the stored value with the file bytes", async () => {
    const vaultDir = join(
      tmpdir(),
      `harpoc-rot-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(vaultDir, { recursive: true });
    // rotate.ts reads HARPOC_TOKEN as a fallback; spyCli() removes an ambient one,
    // which a real engine would verify as a foreign JWT and refuse. The exit stub
    // returns, so a refusal shows as the exitSpy call below.
    const spies = spyCli();
    spies.exitSpy.mockImplementation(() => undefined as never);
    try {
      const setup = createEngine(vaultDir);
      await setup.initVault(TEST_PASSWORD);
      const created = await setup.createSecret({
        name: "rot-key",
        type: SecretType.API_KEY,
        value: new Uint8Array(Buffer.from("old-value", "utf8")),
      });
      await setup.destroy();

      const plainKey = generateKeyPairSync("ed25519", {
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      }).privateKey;
      const keyFile = join(vaultDir, "new_key.pem");
      writeFileSync(keyFile, plainKey);

      const run = buildCli(
        (program) => registerSecretRotateCommand(program.command("secret")),
        ["--vault-dir", vaultDir, "secret", "rotate"],
      );
      await run([created.handle, "--from-file", keyFile]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);

      const verify = await loadUnlockedEngine(vaultDir);
      try {
        const stored = Buffer.from(await verify.getSecretValue(created.handle)).toString("utf8");
        expect(stored).toBe(plainKey);
      } finally {
        await verify.destroy();
      }
    } finally {
      spies.restore();
      rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 30_000);

  it("the real Commander rotate action refuses an OpenSSH key whose public section names another key and keeps the stored value, stores its bytes under --no-decrypt, and stores a key the loader takes, which the ephemeral agent serves", async () => {
    const vaultDir = join(
      tmpdir(),
      `harpoc-rot-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(vaultDir, { recursive: true });
    const spies = spyCli();
    spies.exitSpy.mockImplementation(() => undefined as never);
    try {
      const setup = createEngine(vaultDir);
      await setup.initVault(TEST_PASSWORD);
      const created = await setup.createSecret({
        name: "rot-key",
        type: SecretType.API_KEY,
        value: new Uint8Array(Buffer.from("old-value", "utf8")),
      });
      await setup.destroy();

      const foreign = Buffer.from(opensshEd25519Key({ foreignPublicSection: true }), "utf8");
      const foreignFile = join(vaultDir, "id_foreign");
      writeFileSync(foreignFile, foreign);
      const own = Buffer.from(opensshEd25519Key(), "utf8");
      const ownFile = join(vaultDir, "id_own");
      writeFileSync(ownFile, own);

      const run = buildCli(
        (program) => registerSecretRotateCommand(program.command("secret")),
        ["--vault-dir", vaultDir, "secret", "rotate"],
      );
      const stored = async (): Promise<Buffer> => {
        const verify = await loadUnlockedEngine(vaultDir);
        try {
          return Buffer.from(await verify.getSecretValue(created.handle));
        } finally {
          await verify.destroy();
        }
      };

      await run([created.handle, "--from-file", foreignFile]);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [`Error: [INVALID_INPUT] ${NOT_LOADED_WAY_ROUND}`],
      ]);
      expect((await stored()).equals(Buffer.from("old-value", "utf8"))).toBe(true);

      await run([created.handle, "--from-file", foreignFile, "--no-decrypt"]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(1);
      expect((await stored()).equals(foreign)).toBe(true);

      await run([created.handle, "--from-file", ownFile]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(1);
      const served = await stored();
      expect(served.equals(own)).toBe(true);
      const agent = await EphemeralSshAgent.start(served.toString("utf8"));
      try {
        expect(agent.publicKeyOpenssh.startsWith("ssh-ed25519 ")).toBe(true);
      } finally {
        agent.dispose();
      }
    } finally {
      spies.restore();
      rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 30_000);

  it("the real Commander rotate action refuses such a key behind a line that holds no base64 character and keeps the stored value, and stores a key the loader takes behind such a line, which the ephemeral agent serves", async () => {
    const vaultDir = join(
      tmpdir(),
      `harpoc-rot-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(vaultDir, { recursive: true });
    const spies = spyCli();
    spies.exitSpy.mockImplementation(() => undefined as never);
    try {
      const setup = createEngine(vaultDir);
      await setup.initVault(TEST_PASSWORD);
      const created = await setup.createSecret({
        name: "rot-key",
        type: SecretType.API_KEY,
        value: new Uint8Array(Buffer.from("old-value", "utf8")),
      });
      await setup.destroy();

      const foreignFile = join(vaultDir, "id_foreign_behind");
      writeFileSync(foreignFile, `#\n${opensshEd25519Key({ foreignPublicSection: true })}`);
      const own = Buffer.from(`#\n${opensshEd25519Key()}`, "utf8");
      const ownFile = join(vaultDir, "id_own_behind");
      writeFileSync(ownFile, own);

      const run = buildCli(
        (program) => registerSecretRotateCommand(program.command("secret")),
        ["--vault-dir", vaultDir, "secret", "rotate"],
      );
      const stored = async (): Promise<Buffer> => {
        const verify = await loadUnlockedEngine(vaultDir);
        try {
          return Buffer.from(await verify.getSecretValue(created.handle));
        } finally {
          await verify.destroy();
        }
      };

      await run([created.handle, "--from-file", foreignFile]);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [`Error: [INVALID_INPUT] ${NOT_LOADED_WAY_ROUND}`],
      ]);
      expect((await stored()).equals(Buffer.from("old-value", "utf8"))).toBe(true);

      await run([created.handle, "--from-file", ownFile]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(1);
      const served = await stored();
      expect(served.equals(own)).toBe(true);
      const agent = await EphemeralSshAgent.start(served.toString("utf8"));
      try {
        expect(agent.publicKeyOpenssh.startsWith("ssh-ed25519 ")).toBe(true);
      } finally {
        agent.dispose();
      }
    } finally {
      spies.restore();
      rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 30_000);
});
