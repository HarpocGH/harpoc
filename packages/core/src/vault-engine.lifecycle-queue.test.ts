import { existsSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import {
  AuditEventType,
  DEFAULT_SESSION_TTL_MS,
  ErrorCode,
  SecretType,
  VaultState,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { AuditLogger } from "./audit/audit-logger.js";
import { SessionManager } from "./session/session-manager.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { VaultEngine } from "./vault-engine.js";
import {
  holdSessionRead,
  liveKeys,
  registryOf,
  sealAtNextCall,
  seedLiveStdioEntry,
  useSessionManager,
} from "./__fixtures__/engine-seams.js";
import { allZero } from "./__fixtures__/buffers.js";
import { deferred } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const PASSWORD = "lifecycle-pass";
const HANDLE = "secret://held";
const STORED = "held-value";

interface Internals {
  kek: Uint8Array | null;
  jwtKey: Uint8Array | null;
  auditKey: Uint8Array | null;
  auditLogger: AuditLogger | null;
  store: SqliteStore | null;
  sessionId: string | null;
  sessionManager: SessionManager;
  sessionSlide: Promise<void> | null;
  sessionMonitorInterval: ReturnType<typeof setInterval> | null;
  lifecycle: Promise<void>;
  sessionMonitorTick(): Promise<void>;
}

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;

const at = (of: VaultEngine = engine): Internals => of as unknown as Internals;

beforeEach(() => {
  tempDir = join(tmpdir(), `harpoc-lq-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });
});

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

async function open(): Promise<string> {
  await engine.initVault(PASSWORD);
  await engine.createSecret({
    name: "held",
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from(STORED, "utf8")),
  });
  const secretId = await engine.resolveSecretId(HANDLE);
  await at().sessionSlide;
  return secretId;
}

/** A seeded child whose close waits for `release`: a `closeAll` over it holds its caller there. */
async function holdClose(
  secretId: string,
  of: VaultEngine = engine,
): Promise<{ closing: Promise<undefined>; release: () => void }> {
  const closing = deferred<undefined>();
  const gate = deferred<undefined>();
  await seedLiveStdioEntry(of, secretId, () => {
    closing.resolve(undefined);
    return gate.promise;
  });
  return { closing: closing.promise, release: () => gate.resolve(undefined) };
}

const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

function storedSessionId(): string {
  return (JSON.parse(readFileSync(sessionPath, "utf8")) as { session_id: string }).session_id;
}

function lockRows(): number {
  const store = new SqliteStore(dbPath);
  try {
    const row = store.db
      .prepare("SELECT COUNT(*) AS count FROM audit_log WHERE event_type = ?")
      .get(AuditEventType.VAULT_LOCK) as { count: number };
    return row.count;
  } finally {
    store.close();
  }
}

describe("a lifecycle method inside lock()'s wait", () => {
  const UNLOCKS: readonly (readonly [string, () => Promise<() => Promise<void>>])[] = [
    ["an unlock", async () => () => engine.unlock(PASSWORD)],
    [
      "an unlockWithKey",
      async () => {
        const key = await engine.enrollUnlockKey();
        return () => engine.unlockWithKey(key);
      },
    ],
  ];

  it.each(UNLOCKS)("%s inside lock()'s wait ends unlocked on live keys", async (_, prepare) => {
    const secretId = await open();
    const unlock = await prepare();
    const old = liveKeys(engine);
    const oldLogger = at().auditLogger as AuditLogger;
    const oldRegistry = registryOf(engine);
    const oldSessionId = at().sessionId;
    const held = await holdClose(secretId);
    const locking = engine.lock();
    await held.closing;

    const unlocking = unlock();
    held.release();
    await Promise.all([locking, unlocking]);

    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(Buffer.from(await engine.getSecretValue(HANDLE)).toString("utf8")).toBe(STORED);
    expect(old.map(allZero)).toEqual([true, true, true]);
    expect(oldLogger.sealed).toBe(true);
    expect(oldRegistry.get(secretId)).toBeUndefined();
    expect(at().sessionId).not.toBe(oldSessionId);
    expect(storedSessionId()).toBe(at().sessionId);
  });

  it("a loadSession inside lock()'s wait finds the session file erased: false, sealed, the old session wiped", async () => {
    const secretId = await open();
    const old = liveKeys(engine);
    const oldLogger = at().auditLogger as AuditLogger;
    const oldRegistry = registryOf(engine);
    const held = await holdClose(secretId);
    const reading = holdSessionRead(engine);
    const locking = engine.lock();
    let loading: Promise<boolean>;
    try {
      await held.closing;
      loading = engine.loadSession();
    } finally {
      held.release();
    }
    try {
      await locking;
    } finally {
      reading.release();
    }

    await expect(loading).resolves.toBe(false);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(old.map(allZero)).toEqual([true, true, true]);
    expect(oldLogger.sealed).toBe(true);
    expect(oldRegistry.get(secretId)).toBeUndefined();
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("a memory-mode loadSession inside lock()'s wait ends unlocked on live keys, the administrator's session file untouched", async () => {
    const secretId = await open();
    const daemon = new VaultEngine({ dbPath, sessionPath, sessionMode: "memory" });
    let release = (): void => undefined;
    try {
      expect(await daemon.loadSession()).toBe(true);
      const old = liveKeys(daemon);
      const oldLogger = at(daemon).auditLogger as AuditLogger;
      const oldRegistry = registryOf(daemon);
      const bytes = readFileSync(sessionPath);
      const { mtimeMs } = statSync(sessionPath);
      const manager = at(daemon).sessionManager;
      vi.spyOn(manager, "readSession").mockResolvedValueOnce(await manager.readSession());
      const held = await holdClose(secretId, daemon);
      release = held.release;
      const locking = daemon.lock();
      await held.closing;

      const loading = daemon.loadSession();
      // The file read beforehand and one flush: a load outside the queue would
      // install here, inside lock()'s wait, before the lock wipes.
      await flushed();
      held.release();
      const [, loaded] = await Promise.all([locking, loading]);

      expect(loaded).toBe(true);
      expect(daemon.getState()).toBe(VaultState.UNLOCKED);
      expect(Buffer.from(await daemon.getSecretValue(HANDLE)).toString("utf8")).toBe(STORED);
      expect(old.map(allZero)).toEqual([true, true, true]);
      expect(oldLogger.sealed).toBe(true);
      expect(oldRegistry.get(secretId)).toBeUndefined();
      expect(at(daemon).sessionId).toBeNull();
      expect(readFileSync(sessionPath).equals(bytes)).toBe(true);
      expect(statSync(sessionPath).mtimeMs).toBe(mtimeMs);
    } finally {
      release();
      await daemon.destroy();
    }
  });

  it("destroy() inside lock()'s wait: sealed, every buffer zero, the store closed once", async () => {
    const secretId = await open();
    const keys = liveKeys(engine);
    const close = vi.spyOn(at().store as SqliteStore, "close");
    const held = await holdClose(secretId);
    const locking = engine.lock();
    await held.closing;

    const destroying = engine.destroy();
    held.release();
    await Promise.all([locking, destroying]);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(close).toHaveBeenCalledTimes(1);
  });
});

describe("a closeAll that rejects still wipes", () => {
  const SEALS: readonly {
    seal: string;
    run: () => Promise<void>;
    text: string;
    after: (close: MockInstance) => void;
  }[] = [
    {
      seal: "lock()",
      run: () => engine.lock(),
      text: "the lock failed unexpectedly",
      after: () => expect(existsSync(sessionPath)).toBe(false),
    },
    {
      seal: "destroy()",
      run: () => engine.destroy(),
      text: "the shutdown failed unexpectedly",
      after: (close) => {
        expect(close).toHaveBeenCalledTimes(1);
        expect(at().store).toBeNull();
      },
    },
  ];

  it.each(SEALS)(
    "$seal: every key buffer zero, sealed, INTERNAL_ERROR with its fixed text, the steps after the wipe run",
    async ({ run, text, after }) => {
      await open();
      const keys = liveKeys(engine);
      const close = vi.spyOn(at().store as SqliteStore, "close");
      vi.spyOn(registryOf(engine), "closeAll").mockRejectedValue(new Error("closeAll failed"));

      const err = await expectVaultError(run, ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe(text);
      expect(keys.map(allZero)).toEqual([true, true, true]);
      expect(engine.getState()).toBe(VaultState.SEALED);
      after(close);
    },
  );

  it("the monitor's tick: every key buffer zero, sealed, the tick resolves, no unhandledRejection (fake timers)", async () => {
    vi.useFakeTimers();
    await open();
    const keys = liveKeys(engine);
    vi.spyOn(registryOf(engine), "closeAll").mockRejectedValue(new Error("closeAll failed"));
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);

      await expect(at().sessionMonitorTick()).resolves.toBeUndefined();

      expect(keys.map(allZero)).toEqual([true, true, true]);
      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(at().store).toBeNull();
      vi.useRealTimers();
      await flushed();
      expect(unhandled).not.toHaveBeenCalled();
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });
});

describe("a session erase that rejects", () => {
  it("lock(): INTERNAL_ERROR with its fixed text, every key buffer zero, sealed, the monitor stopped", async () => {
    await open();
    const keys = liveKeys(engine);
    expect(at().sessionMonitorInterval).not.toBeNull();
    vi.spyOn(at().sessionManager, "eraseSession").mockRejectedValueOnce(new Error("erase failed"));

    const err = await expectVaultError(() => engine.lock(), ErrorCode.INTERNAL_ERROR);

    expect(err.message).toBe("the lock failed unexpectedly");
    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(at().sessionMonitorInterval).toBeNull();
  });
});

describe("the vault.lock row", () => {
  it("a vault.lock row that cannot be written still seals", async () => {
    await open();
    const keys = liveKeys(engine);
    vi.spyOn(at().store as SqliteStore, "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("disk I/O error");
    });

    await expectUnwritten(() => engine.lock());

    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(engine.getState()).toBe(VaultState.SEALED);
  });

  it("lock() on a sealed file-mode engine removes a present session file and writes no vault.lock row", async () => {
    await open();
    await sealAtNextCall(engine);
    await at().lifecycle;
    expect(existsSync(sessionPath)).toBe(true);

    await engine.lock();

    expect(existsSync(sessionPath)).toBe(false);
    expect(lockRows()).toBe(0);
  });
});

describe("the session monitor in the queue", () => {
  it("a call during the monitor's closeAll is refused", async () => {
    const secretId = await open();
    const held = await holdClose(secretId);
    rmSync(sessionPath);
    const ticking = at().sessionMonitorTick();
    try {
      await held.closing;

      await expectVaultError(() => engine.getSecretInfo(HANDLE), ErrorCode.VAULT_LOCKED);
    } finally {
      held.release();
      await ticking;
    }
  });

  it("a tick behind a lock leaves the store open", async () => {
    await open();
    const store = at().store;
    const manager = at().sessionManager;
    const erase = manager.eraseSession.bind(manager);
    const erased = deferred<undefined>();
    const gate = deferred<undefined>();
    vi.spyOn(manager, "eraseSession").mockImplementation(async () => {
      const outcome = await erase();
      erased.resolve(undefined);
      await gate.promise;
      return outcome;
    });
    const locking = engine.lock();
    await erased.promise;

    const ticking = at().sessionMonitorTick();
    gate.resolve(undefined);
    await Promise.all([locking, ticking]);
    await engine.unlock(PASSWORD);

    expect(Object.is(at().store, store)).toBe(true);
  });
});

describe("a session-key protector that never answers", () => {
  it("a lock() behind a re-unlock held in protect completes: the unlock SESSION_KEYSTORE_UNAVAILABLE at the deadline, sealed, every key buffer zero", async () => {
    await open();
    const entered = deferred<undefined>();
    useSessionManager(
      engine,
      new SessionManager(sessionPath, {
        protector: {
          scheme: "dpapi",
          protect: () => {
            entered.resolve(undefined);
            return new Promise<Uint8Array>(() => undefined);
          },
          unprotect: () => new Promise<Uint8Array>(() => undefined),
        },
        protectorTimeoutMs: 50,
      }),
    );
    const old = liveKeys(engine);

    const unlocking = engine.unlock(PASSWORD);
    await entered.promise;
    const installed = liveKeys(engine);
    expect(installed.map(allZero)).toEqual([false, false, false]);
    const locking = engine.lock();

    await expectVaultError(() => unlocking, ErrorCode.SESSION_KEYSTORE_UNAVAILABLE);
    await expect(locking).resolves.toBeUndefined();
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect([...old, ...installed].map(allZero)).toEqual([true, true, true, true, true, true]);
  });
});

describe("the queue's order", () => {
  it("a turn that rejects does not stop the next", async () => {
    await open();
    const failing = engine.unlock("wrong");
    const locking = engine.lock();

    await expectVaultError(() => failing, ErrorCode.INVALID_PASSWORD);
    await expect(locking).resolves.toBeUndefined();
    expect(engine.getState()).toBe(VaultState.SEALED);
  });

  it("a lock that rejects does not stop the destroy behind it", async () => {
    await open();
    const close = vi.spyOn(at().store as SqliteStore, "close");
    vi.spyOn(registryOf(engine), "closeAll").mockRejectedValue(new Error("closeAll failed"));

    const locking = engine.lock();
    const destroying = engine.destroy();

    const err = await expectVaultError(() => locking, ErrorCode.INTERNAL_ERROR);
    expect(err.message).toBe("the lock failed unexpectedly");
    await expect(destroying).resolves.toBeUndefined();
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("two locks at once, a lock on a sealed engine, destroy twice: one vault.lock row, no rejection, the store closed once", async () => {
    await open();
    const close = vi.spyOn(at().store as SqliteStore, "close");

    await Promise.all([engine.lock(), engine.lock()]);
    await engine.lock();
    await Promise.all([engine.destroy(), engine.destroy()]);

    expect(close).toHaveBeenCalledTimes(1);
    expect(lockRows()).toBe(1);
  });
});
