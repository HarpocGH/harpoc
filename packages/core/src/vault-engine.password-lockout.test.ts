import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AAD_SESSION_KEK, AuditEventType, ErrorCode, VaultState } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { SessionManager } from "./session/session-manager.js";
import { VaultEngine } from "./vault-engine.js";
import type { VaultEngineOptions } from "./vault-engine.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { encryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import { derivation } from "./__fixtures__/argon2-stub.js";
import {
  holdSlide,
  holdWrite,
  nonReadAuditCount,
  refuseSessionKeyProtector,
  sealAtNextCall,
} from "./__fixtures__/engine-seams.js";
import { quiet } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2HeldStub(importOriginal),
);

vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

const changeHop = vi.hoisted(() => ({
  atSettle: undefined as (() => Promise<unknown>) | undefined,
}));

vi.mock("./crypto/key-hierarchy.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("./crypto/key-hierarchy.js")>();
  return {
    ...original,
    changePassword: async (...args: Parameters<typeof original.changePassword>) => {
      const atSettle = changeHop.atSettle;
      changeHop.atSettle = undefined;
      if (atSettle === undefined) return original.changePassword(...args);
      try {
        return await original.changePassword(...args);
      } finally {
        await atSettle();
      }
    },
  };
});

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;

beforeEach(() => {
  derivation.reset();
  tempDir = join(tmpdir(), `harpoc-ve-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });
});

// Every engine a case opens beside `engine` is destroyed here, on the failure
// path too, before its directory is removed (an open store is EBUSY on win32).
const secondEngines: VaultEngine[] = [];
function secondEngine(options: VaultEngineOptions): VaultEngine {
  const opened = new VaultEngine(options);
  secondEngines.push(opened);
  return opened;
}

afterEach(async () => {
  vi.restoreAllMocks();
  changeHop.atSettle = undefined;
  for (const opened of secondEngines.splice(0)) await opened.destroy();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("password change", () => {
  it("changes password and re-unlocks with new password", async () => {
    await engine.initVault("old-pass1");
    await engine.createSecret({
      name: "keep",
      type: "api_key",
      value: new Uint8Array(Buffer.from("secret-val")),
    });

    await engine.changePassword("old-pass1", "new-pass1");
    await engine.lock();

    const engine2 = secondEngine({ dbPath, sessionPath });
    await engine2.unlock("new-pass1");

    const value = await engine2.getSecretValue("secret://keep");
    expect(Buffer.from(value).toString()).toBe("secret-val");

    await engine2.destroy();
  });

  it("rejects change with wrong old password as INVALID_PASSWORD", async () => {
    await engine.initVault("correct-pass");

    await expectVaultError(
      () => engine.changePassword("wrong-pass", "new-pass1"),
      ErrorCode.INVALID_PASSWORD,
    );
  });

  it("wrong-old-password changePassword feeds the shared lockout counter", async () => {
    await engine.initVault("correct-pass");

    // 5 wrong changePassword attempts trip the lockout (same counter as unlock).
    for (let i = 0; i < 5; i++) {
      await expect(engine.changePassword("wrong-pass", "new-pass1")).rejects.toMatchObject({
        code: ErrorCode.INVALID_PASSWORD,
      });
    }

    await expect(engine.changePassword("wrong-pass", "new-pass1")).rejects.toMatchObject({
      code: ErrorCode.LOCKOUT_ACTIVE,
    });
  });

  it("changePassword and unlock share one lockout counter", async () => {
    await engine.initVault("correct-pass");

    // 3 wrong changePassword attempts + 2 wrong unlock attempts = 5 → lockout.
    for (let i = 0; i < 3; i++) {
      await expect(engine.changePassword("wrong", "new-pass1")).rejects.toMatchObject({
        code: ErrorCode.INVALID_PASSWORD,
      });
    }
    for (let i = 0; i < 2; i++) {
      await expect(engine.unlock("wrong")).rejects.toMatchObject({
        code: ErrorCode.INVALID_PASSWORD,
      });
    }

    await expect(engine.unlock("correct-pass")).rejects.toMatchObject({
      code: ErrorCode.LOCKOUT_ACTIVE,
    });
  });

  it("successful changePassword resets the lockout counter and leaves data intact", async () => {
    await engine.initVault("correct-pass");
    await engine.createSecret({
      name: "keep",
      type: "api_key",
      value: new Uint8Array(Buffer.from("secret-val")),
    });

    // A few wrong attempts, then a correct change.
    for (let i = 0; i < 3; i++) {
      await expectVaultError(
        () => engine.changePassword("wrong", "new-pass1"),
        ErrorCode.INVALID_PASSWORD,
      );
    }
    // Data survived the failed attempts (wrapped KEK untouched).
    const before = await engine.getSecretValue("secret://keep");
    expect(Buffer.from(before).toString()).toBe("secret-val");

    await engine.changePassword("correct-pass", "new-pass1");

    // Counter reset: 4 wrong unlocks after the reset must NOT lock out.
    await engine.lock();
    for (let i = 0; i < 4; i++) {
      const eng = secondEngine({ dbPath, sessionPath });
      await expect(eng.unlock("still-wrong")).rejects.toMatchObject({
        code: ErrorCode.INVALID_PASSWORD,
      });
      await eng.destroy();
    }
  });

  it("audits a wrong-old-password changePassword as success:false", async () => {
    await engine.initVault("correct-pass");
    await expectVaultError(
      () => engine.changePassword("wrong-pass", "new-pass1"),
      ErrorCode.INVALID_PASSWORD,
    );

    const events = engine.queryAudit();
    const denied = events.find(
      (e) => e.event_type === AuditEventType.VAULT_PASSWORD_CHANGE && e.success === false,
    );
    expect(denied).toMatchObject({
      success: false,
      secret_id: null,
      principal_type: null,
      detail: { error: ErrorCode.INVALID_PASSWORD },
    });
  });

  it("old password no longer works after change", async () => {
    await engine.initVault("old-pass1");
    await engine.changePassword("old-pass1", "new-pass1");
    await engine.lock();

    const engine2 = secondEngine({ dbPath, sessionPath });
    await expectVaultError(() => engine2.unlock("old-pass1"), ErrorCode.INVALID_PASSWORD);
    await engine2.destroy();
  });

  it("rejects weak new password on changePassword", async () => {
    await engine.initVault("password");

    await expectVaultError(
      () => engine.changePassword("password", "short"),
      ErrorCode.WEAK_PASSWORD,
    );
  });
});

describe("password change at a seal", () => {
  const PASSWORD = "change-pass1";
  const WRONG = "change-wrong1";
  const NEW_PASSWORD = "change-new1";

  /** What a password change writes, read from the file: the counter, the wrapped KEK, its rows. */
  function stored(): {
    failedAttempts: string | undefined;
    wrappedKek: string | undefined;
    changeRows: number;
  } {
    const store = new SqliteStore(dbPath);
    try {
      return {
        failedAttempts: store.getMeta("failed_attempts"),
        wrappedKek: store.getMeta("wrapped_kek"),
        changeRows: store.queryAuditLog({ eventType: AuditEventType.VAULT_PASSWORD_CHANGE }).length,
      };
    } finally {
      store.close();
    }
  }

  const SEALS: readonly { seal: string; during: () => Promise<unknown> }[] = [
    { seal: "a lock()", during: () => engine.lock() },
    { seal: "a synchronous seal", during: () => sealAtNextCall(engine) },
  ];

  describe("a lock during the first derivation ends VAULT_LOCKED with nothing written", () => {
    const OLD_PASSWORDS = [
      { old: "a wrong old password", oldPassword: WRONG },
      { old: "the right old password", oldPassword: PASSWORD },
    ];

    it.each(SEALS.flatMap((seal) => OLD_PASSWORDS.map((old) => ({ ...seal, ...old }))))(
      "$seal while $old derives: no second derivation, no failed_attempts change, no row, the wrapped KEK unchanged, the old password still unlocks",
      async ({ during, oldPassword }) => {
        await engine.initVault(PASSWORD);
        const before = stored();
        const begun = derivation.started();
        const held = derivation.hold();
        const changing = quiet(engine.changePassword(oldPassword, NEW_PASSWORD));
        let sealing: Promise<unknown>;
        try {
          await held.entered;
          sealing = during();
        } finally {
          held.release();
        }

        await sealing;
        await expectVaultError(() => changing, ErrorCode.VAULT_LOCKED);
        expect(derivation.started() - begun).toBe(1);
        expect(stored()).toEqual(before);
        await engine.unlock(PASSWORD);
        expect(engine.getState()).toBe(VaultState.UNLOCKED);
      },
    );
  });

  describe("a lock during the second derivation ends VAULT_LOCKED with nothing written", () => {
    it.each(SEALS)(
      "$seal while the new password derives: no row, the wrapped KEK unchanged, the old password still unlocks",
      async ({ during }) => {
        await engine.initVault(PASSWORD);
        const before = stored();
        const first = derivation.hold();
        const changing = quiet(engine.changePassword(PASSWORD, NEW_PASSWORD));
        let second: { entered: Promise<void>; release: () => void } | undefined;
        let sealing: Promise<unknown>;
        try {
          await first.entered;
          second = derivation.hold();
          first.release();
          await second.entered;
          sealing = during();
        } finally {
          first.release();
          second?.release();
        }

        await sealing;
        await expectVaultError(() => changing, ErrorCode.VAULT_LOCKED);
        expect(stored()).toEqual(before);
        await engine.unlock(PASSWORD);
        expect(engine.getState()).toBe(VaultState.UNLOCKED);
      },
    );
  });

  describe("a synchronous seal as key-hierarchy's change settles: the engine's own test ends it VAULT_LOCKED with nothing written", () => {
    it.each([
      { old: "the right old password", oldPassword: PASSWORD, test: "the test after the result" },
      {
        old: "a wrong old password",
        oldPassword: WRONG,
        test: "the catch test, before the count",
      },
    ])(
      "$old, $test: no failed_attempts change, no row, the wrapped KEK unchanged, the old password still unlocks",
      async ({ oldPassword }) => {
        await engine.initVault(PASSWORD);
        const before = stored();
        changeHop.atSettle = () => sealAtNextCall(engine);

        await expectVaultError(
          () => engine.changePassword(oldPassword, NEW_PASSWORD),
          ErrorCode.VAULT_LOCKED,
        );

        expect(changeHop.atSettle).toBeUndefined();
        expect(engine.getState()).toBe(VaultState.SEALED);
        expect(stored()).toEqual(before);
        await engine.unlock(PASSWORD);
        expect(engine.getState()).toBe(VaultState.UNLOCKED);
      },
    );
  });

  describe("a wrong old password counts and writes its row with the count first", () => {
    it("the failed_attempts write precedes the row's insert", async () => {
      await engine.initVault(PASSWORD);
      const order: string[] = [];
      const setMeta = SqliteStore.prototype.setMeta;
      vi.spyOn(SqliteStore.prototype, "setMeta").mockImplementation(function (
        this: SqliteStore,
        key: string,
        value: string,
      ) {
        if (key === "failed_attempts") order.push(`failed_attempts=${value}`);
        setMeta.call(this, key, value);
      });
      const insert = SqliteStore.prototype.insertAuditEvent;
      vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementation(function (
        this: SqliteStore,
        ...args: Parameters<SqliteStore["insertAuditEvent"]>
      ) {
        order.push("row");
        return insert.apply(this, args);
      });

      await expectVaultError(
        () => engine.changePassword(WRONG, NEW_PASSWORD),
        ErrorCode.INVALID_PASSWORD,
      );

      expect(order).toEqual(["failed_attempts=1", "row"]);
    });

    it("with the row's insert throwing, the guess stays counted: failed_attempts is 1", async () => {
      await engine.initVault(PASSWORD);
      vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementationOnce(() => {
        throw new Error("disk I/O error");
      });

      await expectUnwritten(() => engine.changePassword(WRONG, NEW_PASSWORD));

      expect(stored().failedAttempts).toBe("1");
    });
  });
});

describe("a password change's session write", () => {
  const PASSWORD = "change-pass1";
  const NEW_PASSWORD = "change-new1";
  const CHANGED_UNWRITTEN = "the password is changed; the session could not be written";

  const internals = (): {
    sessionManager: SessionManager;
    sessionId: string | null;
    sessionSlide: Promise<void> | null;
  } =>
    engine as unknown as {
      sessionManager: SessionManager;
      sessionId: string | null;
      sessionSlide: Promise<void> | null;
    };

  it("(f) refused by its session-key protector before its rename: SESSION_KEYSTORE_UNAVAILABLE, sealed, no session file, and a fresh engine loads none", async () => {
    await engine.initVault(PASSWORD);
    expect(existsSync(sessionPath)).toBe(true);
    refuseSessionKeyProtector(engine);

    await expectVaultError(
      () => engine.changePassword(PASSWORD, NEW_PASSWORD),
      ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    );

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(existsSync(sessionPath)).toBe(false);
    await expect(secondEngine({ dbPath, sessionPath }).loadSession()).resolves.toBe(false);
  });

  it("(g) rejecting after its rename: INTERNAL_ERROR with its fixed text, sealed, no session file, and a fresh engine loads none", async () => {
    await engine.initVault(PASSWORD);
    const manager = internals().sessionManager;
    const write = manager.writeSession.bind(manager);
    const written: boolean[] = [];
    vi.spyOn(manager, "writeSession").mockImplementationOnce(async (session) => {
      await write(session);
      written.push(existsSync(sessionPath));
      throw new Error("a warning callback threw");
    });

    const err = await expectVaultError(
      () => engine.changePassword(PASSWORD, NEW_PASSWORD),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).toBe(CHANGED_UNWRITTEN);
    expect(written).toEqual([true]);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(existsSync(sessionPath)).toBe(false);
    await expect(secondEngine({ dbPath, sessionPath }).loadSession()).resolves.toBe(false);
  });

  it("(h) held while a synchronous seal lands, then released: resolves, sealed, no session file, and the new password unlocks", async () => {
    await engine.initVault(PASSWORD);
    const held = holdWrite(engine);
    const changing = quiet(engine.changePassword(PASSWORD, NEW_PASSWORD));
    try {
      await held.entered;
      await sealAtNextCall(engine);
    } finally {
      held.release();
    }

    await expect(changing).resolves.toBeUndefined();

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(existsSync(sessionPath)).toBe(false);
    await engine.unlock(NEW_PASSWORD);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
  });

  it("(i) an old session's slide held while its session write settles it: resolves, the file on disk the new session's, the engine serving", async () => {
    await engine.initVault(PASSWORD);
    const old = internals().sessionId;
    const held = holdSlide(engine);
    const slide = internals().sessionSlide;
    const changing = quiet(engine.changePassword(PASSWORD, NEW_PASSWORD));
    try {
      await Promise.race([held.entered, changing.catch(() => undefined)]);
    } finally {
      held.release();
    }

    await expect(changing).resolves.toBeUndefined();
    await slide;

    const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as { session_id: string };
    expect(stored.session_id).toBe(internals().sessionId);
    expect(stored.session_id).not.toBe(old);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(engine.listSecrets()).toEqual([]);
  });

  it("(j) a synchronous seal while it settles an old session's slide: INTERNAL_ERROR with its fixed text, sealed, no session file, the new password unlocks, and no key reaches encrypt", async () => {
    await engine.initVault(PASSWORD);
    const held = holdSlide(engine);
    resetDecrypted();
    const changing = quiet(engine.changePassword(PASSWORD, NEW_PASSWORD));
    try {
      await held.entered;
      await sealAtNextCall(engine);
    } finally {
      held.release();
    }

    const err = await expectVaultError(() => changing, ErrorCode.INTERNAL_ERROR);

    expect(err.message).toBe(CHANGED_UNWRITTEN);
    expect(encryptedFor(AAD_SESSION_KEK)).toHaveLength(0);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(existsSync(sessionPath)).toBe(false);
    await engine.unlock(NEW_PASSWORD);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
  });

  it("(k) a lock() called while it settles an old session's slide: resolves, the lock waits for the write and erases the new file, sealed, no session file, the password change's row and after it the lock's, and the new password unlocks", async () => {
    await engine.initVault(PASSWORD);
    const held = holdSlide(engine);
    const changing = quiet(engine.changePassword(PASSWORD, NEW_PASSWORD));
    let locking: Promise<void>;
    try {
      await held.entered;
      locking = engine.lock();
    } finally {
      held.release();
    }

    await expect(changing).resolves.toBeUndefined();
    await locking;

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(existsSync(sessionPath)).toBe(false);
    const store = new SqliteStore(dbPath);
    try {
      expect(
        store
          .queryAuditLog()
          .map((row) => row.event_type)
          .filter(
            (type) =>
              type === AuditEventType.VAULT_PASSWORD_CHANGE || type === AuditEventType.VAULT_LOCK,
          )
          .reverse(),
      ).toEqual([AuditEventType.VAULT_PASSWORD_CHANGE, AuditEventType.VAULT_LOCK]);
    } finally {
      store.close();
    }
    await engine.unlock(NEW_PASSWORD);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
  });
});

describe("lockout mechanism", () => {
  it("triggers lockout after 5 failed unlock attempts", async () => {
    await engine.initVault("correct1");
    await engine.lock();

    for (let i = 0; i < 5; i++) {
      const eng = secondEngine({ dbPath, sessionPath });
      try {
        await eng.unlock("wrong123");
      } catch {
        // Expected INVALID_PASSWORD
      }
      await eng.destroy();
    }

    // 6th attempt should hit lockout
    const eng = secondEngine({ dbPath, sessionPath });
    await expectVaultError(() => eng.unlock("wrong123"), ErrorCode.LOCKOUT_ACTIVE);
    await eng.destroy();
  });

  it("lockout rejects even the correct password", async () => {
    await engine.initVault("correct1");
    await engine.lock();

    for (let i = 0; i < 5; i++) {
      const eng = secondEngine({ dbPath, sessionPath });
      try {
        await eng.unlock("wrong123");
      } catch {
        // Expected
      }
      await eng.destroy();
    }

    // Correct password during lockout should also fail
    const eng = secondEngine({ dbPath, sessionPath });
    await expectVaultError(() => eng.unlock("correct1"), ErrorCode.LOCKOUT_ACTIVE);
    await eng.destroy();
  });

  it("resets failed attempt counter on successful unlock", async () => {
    await engine.initVault("correct1");
    await engine.lock();

    // 4 failed attempts (just below threshold)
    for (let i = 0; i < 4; i++) {
      const eng = secondEngine({ dbPath, sessionPath });
      try {
        await eng.unlock("wrong123");
      } catch {
        // Expected
      }
      await eng.destroy();
    }

    // Successful unlock resets counter
    const eng = secondEngine({ dbPath, sessionPath });
    await eng.unlock("correct1");
    await eng.lock();
    await eng.destroy();

    // 4 more failed attempts should NOT trigger lockout (counter was reset)
    for (let i = 0; i < 4; i++) {
      const eng2 = secondEngine({ dbPath, sessionPath });
      try {
        await eng2.unlock("wrong123");
      } catch {
        // Expected
      }
      await eng2.destroy();
    }

    // 5th attempt should still succeed (total 4 since reset)
    const eng3 = secondEngine({ dbPath, sessionPath });
    try {
      await eng3.unlock("correct1");
      expect(eng3.getState()).toBe(VaultState.UNLOCKED);
    } finally {
      await eng3.destroy();
    }
  });
});

describe("lockout refusals in the audit trail", () => {
  it("writes one failed vault.password_change row when an active lockout refuses changePassword", async () => {
    await engine.initVault("correct-pass");
    for (let i = 0; i < 5; i++) {
      await expectVaultError(
        () => engine.changePassword("wrong-pass", "new-pass1"),
        ErrorCode.INVALID_PASSWORD,
      );
    }
    const before = nonReadAuditCount(engine);

    await expectVaultError(
      () => engine.changePassword("correct-pass", "new-pass1"),
      ErrorCode.LOCKOUT_ACTIVE,
    );

    const rows = engine.queryAudit();
    expect(nonReadAuditCount(engine)).toBe(before + 1);
    expect(rows[0]).toMatchObject({
      event_type: AuditEventType.VAULT_PASSWORD_CHANGE,
      success: false,
      secret_id: null,
      principal_type: null,
      principal_id: null,
      detail: { error: ErrorCode.LOCKOUT_ACTIVE },
    });
  });

  it("leaves no row when an active lockout refuses unlock (the locked engine holds no audit key)", async () => {
    await engine.initVault("correct-pass");
    for (let i = 0; i < 5; i++) {
      await expectVaultError(
        () => engine.changePassword("wrong-pass", "new-pass1"),
        ErrorCode.INVALID_PASSWORD,
      );
    }
    await engine.lock();
    const store = new SqliteStore(dbPath);
    try {
      const before = store.queryAuditLog().length;

      const locked = secondEngine({ dbPath, sessionPath });
      await expectVaultError(() => locked.unlock("correct-pass"), ErrorCode.LOCKOUT_ACTIVE);

      expect(store.queryAuditLog()).toHaveLength(before);
    } finally {
      store.close();
    }
  });
});
