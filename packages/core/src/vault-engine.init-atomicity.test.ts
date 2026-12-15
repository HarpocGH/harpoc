import { existsSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, VaultState } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import type { VaultEngineOptions } from "./vault-engine.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { databaseHoldsVault } from "./storage/vault-probe.js";
import { derivation } from "./__fixtures__/argon2-stub.js";
import { holdSlide, holdWrite, refuseSessionKeyProtector } from "./__fixtures__/engine-seams.js";
import { quiet } from "./__fixtures__/render-suite.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2HeldStub(importOriginal),
);

const INJECTED_TEXT = "injected setMeta failure";
const INJECTED = new Error(INJECTED_TEXT);
const UNLOCK_FAILED = "the unlock failed unexpectedly";
const PASSWORD = "password";
const OTHER_PASSWORD = "other-password";

let tempDir: string;
let options: VaultEngineOptions;
const engines: VaultEngine[] = [];

function openEngine(): VaultEngine {
  const engine = new VaultEngine(options);
  engines.push(engine);
  return engine;
}

function failOnMetaKey(key: string): void {
  const original = SqliteStore.prototype.setMeta;
  vi.spyOn(SqliteStore.prototype, "setMeta").mockImplementation(function (
    this: SqliteStore,
    metaKey: string,
    value: string,
  ) {
    if (metaKey === key) throw INJECTED;
    original.call(this, metaKey, value);
  });
}

/** `initVault` on `engine` answers INTERNAL_ERROR with its fixed text, no word of the injected error, and leaves no vault. */
async function expectFailedInit(engine: VaultEngine): Promise<void> {
  const err = await expectVaultError(() => engine.initVault(PASSWORD), ErrorCode.INTERNAL_ERROR);

  expect(err.message).toBe(UNLOCK_FAILED);
  expect(err.message).not.toContain(INJECTED_TEXT);
  expect(JSON.stringify(err.details ?? null)).not.toContain(INJECTED_TEXT);
  expect(String(err.cause)).not.toContain(INJECTED_TEXT);
  expect(databaseHoldsVault(options.dbPath)).toBe(false);
}

beforeEach(() => {
  derivation.reset();
  tempDir = join(tmpdir(), `harpoc-init-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  options = { dbPath: join(tempDir, "test.vault.db"), sessionPath: join(tempDir, "session.json") };
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const engine of engines.splice(0)) await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("initVault commits its metadata in one transaction", () => {
  it("a write failing after vault_id leaves no vault metadata behind", async () => {
    failOnMetaKey("wrapped_kek_iv");

    await expectFailedInit(openEngine());
    vi.restoreAllMocks();

    const store = new SqliteStore(options.dbPath);
    try {
      expect(store.getMeta("vault_id")).toBeUndefined();
      expect(store.getMeta("vault_version")).toBeUndefined();
      expect(store.getMeta("kdf_salt")).toBeUndefined();
      expect(store.getMeta("wrapped_kek")).toBeUndefined();
    } finally {
      store.close();
    }
  });

  it("a failed initialization can be retried on the same path and the vault then unlocks", async () => {
    failOnMetaKey("wrapped_audit_key_tag");
    await expectFailedInit(openEngine());
    vi.restoreAllMocks();

    const retry = openEngine();
    const { vaultId } = await retry.initVault("password");
    await retry.lock();

    const reopened = openEngine();
    await reopened.unlock("password");
    expect(reopened.getState()).toBe(VaultState.UNLOCKED);
    const store = new SqliteStore(options.dbPath);
    try {
      expect(store.getMeta("vault_id")).toBe(vaultId);
    } finally {
      store.close();
    }
  });

  it("the failed call closes the store it opened and leaves the engine sealed", async () => {
    const close = vi.spyOn(SqliteStore.prototype, "close");
    failOnMetaKey("wrapped_kek_tag");
    const engine = openEngine();

    await expectFailedInit(engine);

    expect(close).toHaveBeenCalledTimes(1);
    expect(engine.getState()).toBe(VaultState.SEALED);
  });
});

describe("initVault commits after its last test", () => {
  it("(a) a session write its protector refuses: SESSION_KEYSTORE_UNAVAILABLE, no vault in the database, no session file, and a fresh engine's initVault there succeeds", async () => {
    const engine = openEngine();
    refuseSessionKeyProtector(engine);

    await expectVaultError(
      () => engine.initVault(PASSWORD),
      ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    );

    expect(databaseHoldsVault(options.dbPath)).toBe(false);
    expect(existsSync(options.sessionPath)).toBe(false);
    const fresh = openEngine();
    await fresh.initVault(PASSWORD);
    expect(fresh.getState()).toBe(VaultState.UNLOCKED);
  });

  const WAITS = [
    ["its key derivation", () => derivation.hold()],
    ["its settle of a slide set on the field", (engine: VaultEngine) => holdSlide(engine)],
    ["its session write", (engine: VaultEngine) => holdWrite(engine)],
  ] as const;
  const SEALS = [
    ["lock()", (engine: VaultEngine) => engine.lock()],
    ["destroy()", (engine: VaultEngine) => engine.destroy()],
  ] as const;
  const GIVE_WAYS = WAITS.flatMap(([wait, hold]) =>
    SEALS.map(([seal, request]) => [wait, seal, hold, request] as const),
  );

  it.each(GIVE_WAYS)(
    "(b) held in %s, %s requested there: VAULT_LOCKED, no vault in the database, no session file, a fresh engine's initVault there succeeds, nothing unhandled",
    async (_, __, hold, request) => {
      const unhandled = vi.fn();
      process.on("unhandledRejection", unhandled);
      try {
        const engine = openEngine();
        const held = hold(engine);
        const initialising = quiet(engine.initVault(PASSWORD));
        let sealing: Promise<void>;
        try {
          await held.entered;
          sealing = request(engine);
        } finally {
          held.release();
        }

        await expectVaultError(() => initialising, ErrorCode.VAULT_LOCKED);
        await sealing;
        expect(databaseHoldsVault(options.dbPath)).toBe(false);
        expect(existsSync(options.sessionPath)).toBe(false);
        const fresh = openEngine();
        await fresh.initVault(PASSWORD);
        expect(fresh.getState()).toBe(VaultState.UNLOCKED);
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(unhandled).toHaveBeenCalledTimes(0);
      } finally {
        process.off("unhandledRejection", unhandled);
      }
    },
  );

  it("(c) two engines on one path, both held in their derivations and released together: one resolves, the other VAULT_ALREADY_EXISTS, and the vault opens with the winner's password alone, nothing unhandled", async () => {
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      const first = derivation.hold();
      const firstInit = quiet(openEngine().initVault(PASSWORD));
      await first.entered;
      const second = derivation.hold();
      const secondInit = quiet(openEngine().initVault(OTHER_PASSWORD));
      await second.entered;
      first.release();
      second.release();

      const [firstOutcome, secondOutcome] = await Promise.allSettled([firstInit, secondInit]);

      expect([firstOutcome.status, secondOutcome.status].sort()).toEqual(["fulfilled", "rejected"]);
      const firstWon = firstOutcome.status === "fulfilled";
      await expectVaultError(
        () => (firstWon ? secondInit : firstInit),
        ErrorCode.VAULT_ALREADY_EXISTS,
      );
      const reader = openEngine();
      await expectVaultError(
        () => reader.unlock(firstWon ? OTHER_PASSWORD : PASSWORD),
        ErrorCode.INVALID_PASSWORD,
      );
      await reader.unlock(firstWon ? PASSWORD : OTHER_PASSWORD);
      expect(reader.getState()).toBe(VaultState.UNLOCKED);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(unhandled).toHaveBeenCalledTimes(0);
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });
});
