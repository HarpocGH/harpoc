import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import {
  AAD_SESSION_AUDIT,
  AAD_SESSION_JWT,
  AAD_SESSION_KEK,
  AAD_UNLOCK_KEY_WRAP,
  AAD_VAULT_KEK,
  AAD_WRAPPED_AUDIT_KEY,
  AAD_WRAPPED_JWT_KEY,
  AuditEventType,
  ErrorCode,
  SecretType,
  VaultError,
  VaultState,
} from "@harpoc/shared";
import type { SessionFile } from "@harpoc/shared";
import { allZero, expectVaultError } from "@harpoc/test-utils";
import type { AuditLogger } from "./audit/audit-logger.js";
import { NoneSessionKeyProtector } from "./session/session-key-protector.js";
import { SessionManager } from "./session/session-manager.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { VaultEngine } from "./vault-engine.js";
import type { VaultEngineOptions } from "./vault-engine.js";
import { decryptedFor, encryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import { derivation } from "./__fixtures__/argon2-stub.js";
import {
  holdSessionRead,
  holdSlide,
  holdWrite,
  liveKeys,
  refuseSessionKeyProtector,
  sealAtNextCall,
  storeOf,
} from "./__fixtures__/engine-seams.js";
import { deferred, internals as internalsOf, quiet } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2HeldStub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

const PASSWORD = "install-pass1";
const WRONG = "install-wrong1";
const HANDLE = "secret://held";
const STORED = "held-value";
const UNLOCK_FAILED = "the unlock failed unexpectedly";
const FOREIGN_SESSION = '{"session_id":"administrator"}';
const OTHER_SESSION = "01890000-0000-7000-8000-00000000ffff";

/** Another process's live session file, one that parses: an erase by id reads it and keeps it. */
function foreignLiveSession(): string {
  const b64 = (text: string): string => Buffer.from(text).toString("base64");
  return JSON.stringify(
    SessionManager.createSessionData(
      OTHER_SESSION,
      "another-vault",
      b64("k"),
      b64("a"),
      b64("b"),
      b64("c"),
      b64("d"),
      b64("e"),
      b64("f"),
      b64("g"),
      b64("h"),
      b64("i"),
    ),
  );
}

interface Internals {
  kek: Uint8Array | null;
  jwtKey: Uint8Array | null;
  auditKey: Uint8Array | null;
  auditLogger: AuditLogger | null;
  sessionId: string | null;
  sessionExpiresAt: number | null;
  lastSessionSlideAt: number;
  sessionSlide: Promise<void> | null;
  sessionManager: SessionManager;
  initManagers(): void;
  sealExpired(): void;
  settleSessionSlide(): Promise<void>;
}

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;

const at = (of: VaultEngine = engine): Internals => internalsOf<Internals>(of);

beforeEach(() => {
  derivation.reset();
  resetDecrypted();
  tempDir = join(tmpdir(), `harpoc-inst-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });
});

// Every engine a case opens beside `engine` is destroyed here, on the failure
// path too, before its directory is removed (an open store is EBUSY on win32).
const secondEngines: VaultEngine[] = [];
function secondEngine(options: Partial<VaultEngineOptions>): VaultEngine {
  const opened = new VaultEngine({ dbPath, sessionPath, ...options });
  secondEngines.push(opened);
  return opened;
}

afterEach(async () => {
  vi.restoreAllMocks();
  for (const opened of secondEngines.splice(0)) await opened.destroy();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function readMeta(key: string): string | undefined {
  const store = new SqliteStore(dbPath);
  try {
    return store.getMeta(key);
  } finally {
    store.close();
  }
}

/** The session id of every row of `eventType`, oldest first, read on a store of its own; none before a database is. */
function sessionsOf(eventType: AuditEventType): (string | null)[] {
  if (!existsSync(dbPath)) return [];
  const store = new SqliteStore(dbPath);
  try {
    return store.db
      .prepare("SELECT session_id FROM audit_log WHERE event_type = ? ORDER BY id")
      .pluck()
      .all(eventType) as (string | null)[];
  } finally {
    store.close();
  }
}

/** An unlocked vault that holds one secret, its slide settled. */
async function initialised(): Promise<void> {
  await engine.initVault(PASSWORD);
  await engine.createSecret({
    name: "held",
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from(STORED, "utf8")),
  });
  await at().sessionSlide;
}

/** {@link initialised}, then locked: no session file, the store still open. */
async function locked(): Promise<void> {
  await initialised();
  await engine.lock();
}

/** {@link locked}, with an enrolled unlock key handed back. */
async function lockedWithKey(): Promise<Uint8Array> {
  await initialised();
  const key = await engine.enrollUnlockKey();
  await engine.lock();
  return key;
}

/** Each install's key buffers and store, taken as it hands them to its managers. */
function captureInstalls(): { keys: Uint8Array[]; store: SqliteStore }[] {
  const installs: { keys: Uint8Array[]; store: SqliteStore }[] = [];
  const build = at().initManagers.bind(engine);
  vi.spyOn(at(), "initManagers").mockImplementation(() => {
    installs.push({ keys: liveKeys(engine), store: storeOf(engine) });
    build();
  });
  return installs;
}

const OPENERS: readonly {
  install: string;
  open: () => Promise<() => Promise<unknown>>;
}[] = [
  {
    install: "unlock",
    open: async () => {
      await locked();
      return () => engine.unlock(PASSWORD);
    },
  },
  {
    install: "unlockWithKey",
    open: async () => {
      const key = await lockedWithKey();
      return () => engine.unlockWithKey(key);
    },
  },
  { install: "initVault", open: async () => () => engine.initVault(PASSWORD) },
];

const RE_UNLOCKS: readonly {
  install: string;
  open: () => Promise<() => Promise<void>>;
}[] = [
  {
    install: "unlock",
    open: async () => {
      await initialised();
      return () => engine.unlock(PASSWORD);
    },
  },
  {
    install: "unlockWithKey",
    open: async () => {
      await initialised();
      const key = await engine.enrollUnlockKey();
      return () => engine.unlockWithKey(key);
    },
  },
];

describe("a failed session write seals and leaves no file", () => {
  const FAILURES = [
    {
      failure: "SESSION_KEYSTORE_UNAVAILABLE",
      error: () => VaultError.sessionKeystoreUnavailable("dpapi", "helper timed out"),
      code: ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    },
    {
      failure: "a plain Error",
      error: () => new Error("disk full"),
      code: ErrorCode.INTERNAL_ERROR,
      text: UNLOCK_FAILED,
    },
  ];
  const CASES = OPENERS.flatMap((opener) => FAILURES.map((failure) => ({ ...opener, ...failure })));

  it.each(CASES)(
    "$install, the write failing with $failure: sealed while it ran and after, every key buffer zero, no session file, the store closed",
    async ({ open, error, code, text }) => {
      const run = await open();
      const writes: { state: VaultState; keys: Uint8Array[]; store: SqliteStore }[] = [];
      vi.spyOn(at().sessionManager, "writeSession").mockImplementationOnce(async () => {
        writes.push({
          state: engine.getState(),
          keys: liveKeys(engine),
          store: storeOf(engine),
        });
        throw error();
      });

      const err = await expectVaultError(run, code);

      if (text !== undefined) expect(err.message).toBe(text);
      expect(writes).toHaveLength(1);
      const [write] = writes as [(typeof writes)[number]];
      expect(write.state).toBe(VaultState.SEALED);
      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(write.keys.map(allZero)).toEqual([true, true, true]);
      expect(existsSync(sessionPath)).toBe(false);
      expect(storeOf(engine)).toBeNull();
      expect(write.store.db.open).toBe(false);
    },
  );
});

describe("a vault.unlock row that cannot be written", () => {
  it.each(OPENERS)("$install seals and erases the session file it wrote", async ({ open }) => {
    const run = await open();
    const installs = captureInstalls();
    const manager = at().sessionManager;
    const write = manager.writeSession.bind(manager);
    const written: boolean[] = [];
    vi.spyOn(manager, "writeSession").mockImplementationOnce(async (session) => {
      await write(session);
      written.push(existsSync(sessionPath));
    });
    vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("disk I/O error");
    });

    await expectUnwritten(run);

    expect(written).toEqual([true]);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(installs.flatMap((install) => install.keys).map(allZero)).toEqual([true, true, true]);
    expect(existsSync(sessionPath)).toBe(false);
    expect(storeOf(engine)).toBeNull();
  });
});

describe("a failed install leaves no session file of the session it began or ended", () => {
  it.each(OPENERS)(
    "(a) $install, its session write rejecting after its rename: INTERNAL_ERROR with its fixed text, sealed, no session file, and a fresh engine loads none",
    async ({ open }) => {
      const run = await open();
      const manager = at().sessionManager;
      const write = manager.writeSession.bind(manager);
      const written: boolean[] = [];
      vi.spyOn(manager, "writeSession").mockImplementationOnce(async (session) => {
        await write(session);
        written.push(existsSync(sessionPath));
        throw new Error("a warning callback threw");
      });

      const err = await expectVaultError(run, ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe(UNLOCK_FAILED);
      expect(written).toEqual([true]);
      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(existsSync(sessionPath)).toBe(false);
      await expect(secondEngine({}).loadSession()).resolves.toBe(false);
    },
  );

  it.each(RE_UNLOCKS)(
    "(b) $install over a live engine, its session-key protector refusing: SESSION_KEYSTORE_UNAVAILABLE, sealed, the old session's file gone, and a fresh engine loads none",
    async ({ open }) => {
      const run = await open();
      expect(existsSync(sessionPath)).toBe(true);
      refuseSessionKeyProtector(engine);

      await expectVaultError(run, ErrorCode.SESSION_KEYSTORE_UNAVAILABLE);

      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(existsSync(sessionPath)).toBe(false);
      await expect(secondEngine({}).loadSession()).resolves.toBe(false);
    },
  );

  it.each(RE_UNLOCKS)(
    "(c) $install over a live engine whose file a second manager replaced by a session of another id, its protector refusing: SESSION_KEYSTORE_UNAVAILABLE, that file byte-identical and still loading",
    async ({ open }) => {
      const run = await open();
      const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
      const other = new SessionManager(sessionPath, { protector: new NoneSessionKeyProtector() });
      await other.writeSession({ ...stored, session_id: OTHER_SESSION });
      const written = sessionDigest();
      refuseSessionKeyProtector(engine);

      await expectVaultError(run, ErrorCode.SESSION_KEYSTORE_UNAVAILABLE);

      expect(written).not.toBeNull();
      expect(sessionDigest()).toBe(written);
      await expect(secondEngine({}).loadSession()).resolves.toBe(true);
    },
  );

  it.each(RE_UNLOCKS)(
    "(d) $install over a live engine, a destroy() called while its write is held, the write then refused by its protector: SESSION_KEYSTORE_UNAVAILABLE, no session file, nothing unhandled",
    async ({ open }) => {
      const run = await open();
      refuseSessionKeyProtector(engine);
      const held = holdWrite(engine);
      const unhandled = vi.fn();
      process.on("unhandledRejection", unhandled);
      try {
        const unlocking = quiet(run());
        let destroying: Promise<void>;
        try {
          await held.entered;
          destroying = engine.destroy();
        } finally {
          held.release();
        }

        await expectVaultError(() => unlocking, ErrorCode.SESSION_KEYSTORE_UNAVAILABLE);
        await destroying;
        await new Promise<void>((resolve) => setImmediate(resolve));

        expect(unhandled).toHaveBeenCalledTimes(0);
        expect(engine.getState()).toBe(VaultState.SEALED);
        expect(existsSync(sessionPath)).toBe(false);
        await expect(secondEngine({}).loadSession()).resolves.toBe(false);
      } finally {
        process.off("unhandledRejection", unhandled);
      }
    },
  );
});

describe("an initVault whose session write fails leaves no vault", () => {
  it("its protector refusing: SESSION_KEYSTORE_UNAVAILABLE; then, with a working protector, an unlock there VAULT_NOT_FOUND and an initVault there resolves", async () => {
    refuseSessionKeyProtector(engine);

    await expectVaultError(
      () => engine.initVault(PASSWORD),
      ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    );

    const working = secondEngine({});
    await expectVaultError(() => working.unlock(PASSWORD), ErrorCode.VAULT_NOT_FOUND);
    await working.initVault(PASSWORD);
    expect(working.getState()).toBe(VaultState.UNLOCKED);
  });
});

describe("a loadSession that fails after its wipe", () => {
  it("its managers failing once: INTERNAL_ERROR with the fixed text, sealed, every key buffer zero, the store closed", async () => {
    await initialised();
    await engine.destroy();
    const installs: { keys: Uint8Array[]; store: SqliteStore }[] = [];
    vi.spyOn(at(), "initManagers").mockImplementationOnce(() => {
      installs.push({ keys: liveKeys(engine), store: storeOf(engine) });
      throw new Error("manager construction failed");
    });

    const err = await expectVaultError(() => engine.loadSession(), ErrorCode.INTERNAL_ERROR);

    expect(err.message).toBe(UNLOCK_FAILED);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(installs).toHaveLength(1);
    const [install] = installs as [(typeof installs)[number]];
    expect(install.keys.map(allZero)).toEqual([true, true, true]);
    expect(install.store.db.open).toBe(false);
    expect(storeOf(engine)).toBeNull();
  });
});

describe("a loadSession whose session decrypts in part", () => {
  it("an audit key whose tag fails: false, sealed, no store, the KEK and JWT key it decrypted zero", async () => {
    await initialised();
    await engine.destroy();
    const session = JSON.parse(readFileSync(sessionPath, "utf8")) as Record<string, string>;
    const tag = session["wrapped_audit_key_tag"] as string;
    session["wrapped_audit_key_tag"] = `${tag.startsWith("A") ? "B" : "A"}${tag.slice(1)}`;
    writeFileSync(sessionPath, JSON.stringify(session), "utf8");
    resetDecrypted();

    await expect(engine.loadSession()).resolves.toBe(false);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(storeOf(engine)).toBeNull();
    const decrypted = [...decryptedFor(AAD_SESSION_KEK), ...decryptedFor(AAD_SESSION_JWT)];
    expect(decrypted.length).toBe(2);
    expect(decrypted.map(allZero)).toEqual([true, true]);
  });
});

describe("a call during a re-unlock's session write is refused", () => {
  it.each(RE_UNLOCKS)(
    "$install over a live engine: VAULT_LOCKED while it writes, served after",
    async ({ open }) => {
      const run = await open();
      const held = holdWrite(engine);
      const unlocking = run();
      try {
        await held.entered;

        await expectVaultError(() => engine.getSecretInfo(HANDLE), ErrorCode.VAULT_LOCKED);
      } finally {
        held.release();
        await unlocking;
      }
      await expect(engine.getSecretInfo(HANDLE)).resolves.toMatchObject({ name: "held" });
    },
  );
});

/** An install started and held in a wait of its own: `release` lets it go on. */
interface HeldInstall {
  installing: Promise<unknown>;
  release: () => void;
}

/** Start `install` and answer once it waits in `hold`, or once it has settled without reaching it. */
async function heldIn(
  hold: { entered: Promise<unknown>; release: () => void },
  install: () => Promise<unknown>,
): Promise<HeldInstall> {
  const installing = quiet(install());
  await Promise.race([hold.entered, installing.catch(() => undefined)]);
  return { installing, release: hold.release };
}

/** {@link initialised} with an enrolled unlock key handed back, its slide settled. */
async function liveWithKey(): Promise<Uint8Array> {
  await initialised();
  const key = await engine.enrollUnlockKey();
  await at().sessionSlide;
  return key;
}

const unwrappedUnder = (kekAad: string) => (): Uint8Array[] => [
  ...decryptedFor(kekAad),
  ...decryptedFor(AAD_WRAPPED_JWT_KEY),
  ...decryptedFor(AAD_WRAPPED_AUDIT_KEY),
];
const sessionKeys = (): Uint8Array[] => [
  ...decryptedFor(AAD_SESSION_KEK),
  ...decryptedFor(AAD_SESSION_JWT),
  ...decryptedFor(AAD_SESSION_AUDIT),
];
const generatedKeys = (): Uint8Array[] => [
  ...encryptedFor(AAD_VAULT_KEK),
  ...encryptedFor(AAD_WRAPPED_JWT_KEY),
  ...encryptedFor(AAD_WRAPPED_AUDIT_KEY),
];

/** An install held in one of its waits, and where the give-way there stands. */
interface Held {
  entry: string;
  /** The engine holds a session when the install begins. */
  live: boolean;
  /** The wait follows the install's wipe: the give-way runs the install's failure path. */
  wipes: boolean;
  /** The session writes the install enters. */
  writes: number;
  /** Its session write replaces the file that stood, and its give-way erases it: none is left. */
  overwritesFile?: true;
  /** Every key buffer the install derived or unwrapped, by reference. */
  derived: () => Uint8Array[];
  /** Prepares the engine; the answer starts the install and holds it in the wait. */
  open: () => Promise<() => Promise<HeldInstall>>;
}

const HELD: readonly Held[] = [
  {
    entry: "unlock, held in its key derivation",
    live: false,
    wipes: false,
    writes: 0,
    derived: unwrappedUnder(AAD_VAULT_KEK),
    open: async () => {
      await locked();
      return () => heldIn(derivation.hold(), () => engine.unlock(PASSWORD));
    },
  },
  {
    entry: "unlock on an engine that holds no store, held in its key derivation",
    live: false,
    wipes: false,
    writes: 0,
    derived: unwrappedUnder(AAD_VAULT_KEK),
    open: async () => {
      await initialised();
      await engine.destroy();
      return () => heldIn(derivation.hold(), () => engine.unlock(PASSWORD));
    },
  },
  {
    entry: "unlock over a live engine, held in its key derivation",
    live: true,
    wipes: false,
    writes: 0,
    derived: unwrappedUnder(AAD_VAULT_KEK),
    open: async () => {
      await initialised();
      return () => heldIn(derivation.hold(), () => engine.unlock(PASSWORD));
    },
  },
  {
    entry: "unlock over a live engine, held in its settle of the old session's slide",
    live: true,
    wipes: true,
    writes: 0,
    derived: unwrappedUnder(AAD_VAULT_KEK),
    open: async () => {
      await initialised();
      return () => heldIn(holdSlide(engine), () => engine.unlock(PASSWORD));
    },
  },
  {
    entry: "unlock, held in its session write",
    live: false,
    wipes: true,
    writes: 1,
    derived: unwrappedUnder(AAD_VAULT_KEK),
    open: async () => {
      await locked();
      return () => heldIn(holdWrite(engine), () => engine.unlock(PASSWORD));
    },
  },
  {
    entry: "unlock over a live engine, held in its session write",
    live: true,
    wipes: true,
    writes: 1,
    overwritesFile: true,
    derived: unwrappedUnder(AAD_VAULT_KEK),
    open: async () => {
      await initialised();
      return () => heldIn(holdWrite(engine), () => engine.unlock(PASSWORD));
    },
  },
  {
    entry: "unlockWithKey over a live engine, held in its settle of the old session's slide",
    live: true,
    wipes: true,
    writes: 0,
    derived: unwrappedUnder(AAD_UNLOCK_KEY_WRAP),
    open: async () => {
      const key = await liveWithKey();
      return () => heldIn(holdSlide(engine), () => engine.unlockWithKey(key));
    },
  },
  {
    entry: "unlockWithKey, held in its session write",
    live: false,
    wipes: true,
    writes: 1,
    derived: unwrappedUnder(AAD_UNLOCK_KEY_WRAP),
    open: async () => {
      const key = await lockedWithKey();
      return () => heldIn(holdWrite(engine), () => engine.unlockWithKey(key));
    },
  },
  {
    entry: "unlockWithKey over a live engine, held in its session write",
    live: true,
    wipes: true,
    writes: 1,
    overwritesFile: true,
    derived: unwrappedUnder(AAD_UNLOCK_KEY_WRAP),
    open: async () => {
      const key = await liveWithKey();
      return () => heldIn(holdWrite(engine), () => engine.unlockWithKey(key));
    },
  },
  {
    entry: "initVault, held in its key derivation",
    live: false,
    wipes: false,
    writes: 0,
    derived: generatedKeys,
    open: async () => () => heldIn(derivation.hold(), () => engine.initVault(PASSWORD)),
  },
  {
    entry: "initVault, held in its settle of a slide set on the field",
    live: false,
    wipes: true,
    writes: 0,
    derived: generatedKeys,
    open: async () => () => heldIn(holdSlide(engine), () => engine.initVault(PASSWORD)),
  },
  {
    entry: "initVault, held in its session write",
    live: false,
    wipes: true,
    writes: 1,
    derived: generatedKeys,
    open: async () => () => heldIn(holdWrite(engine), () => engine.initVault(PASSWORD)),
  },
  {
    entry: "loadSession, held after its session read",
    live: false,
    wipes: false,
    writes: 0,
    derived: sessionKeys,
    open: async () => {
      await initialised();
      await engine.destroy();
      return () => {
        const { read, release } = holdSessionRead(engine);
        return heldIn({ entered: read, release }, () => engine.loadSession());
      };
    },
  },
  {
    entry: "loadSession over a live engine, held after its session read",
    live: true,
    wipes: false,
    writes: 0,
    derived: sessionKeys,
    open: async () => {
      await initialised();
      return () => {
        const { read, release } = holdSessionRead(engine);
        return heldIn({ entered: read, release }, () => engine.loadSession());
      };
    },
  },
  {
    entry: "loadSession over a live engine, held in its settle of the old session's slide",
    live: true,
    wipes: true,
    writes: 0,
    derived: sessionKeys,
    open: async () => {
      await initialised();
      return () => heldIn(holdSlide(engine), () => engine.loadSession());
    },
  },
];

const HELD_ROWS = HELD.map((held) => [held.entry, held] as const);

/** The session file's SHA-256, null where none is: compared on a red run without its bytes. */
function sessionDigest(): string | null {
  if (!existsSync(sessionPath)) return null;
  return createHash("sha256").update(readFileSync(sessionPath)).digest("hex");
}

/** Every store whose meta is read from here on, by reference. */
function storesRead(): Set<SqliteStore> {
  const read = new Set<SqliteStore>();
  const getMeta = SqliteStore.prototype.getMeta;
  vi.spyOn(SqliteStore.prototype, "getMeta").mockImplementation(function (
    this: SqliteStore,
    key: string,
  ) {
    read.add(this);
    return getMeta.call(this, key);
  });
  return read;
}

/**
 * Open `held`, start its install, request `seal` in the wait and release it: the install must
 * answer `VAULT_LOCKED` and the seal resolve. Answers what stood before the install began, the
 * session writes and synchronous seals it ran, and the stores it read.
 */
async function sealInWait(
  held: Held,
  seal: () => Promise<void>,
): Promise<{
  before: {
    store: SqliteStore | null;
    keys: Uint8Array[];
    logger: AuditLogger | null;
    sessionId: string | null;
    session: string | null;
    unlocks: (string | null)[];
    locks: (string | null)[];
  };
  writes: MockInstance;
  seals: MockInstance;
  stores: Set<SqliteStore>;
}> {
  const start = await held.open();
  const before = {
    store: storeOf(engine),
    keys: held.live ? liveKeys(engine) : [],
    logger: at().auditLogger,
    sessionId: at().sessionId,
    session: sessionDigest(),
    unlocks: sessionsOf(AuditEventType.VAULT_UNLOCK),
    locks: sessionsOf(AuditEventType.VAULT_LOCK),
  };
  resetDecrypted();
  const seals = vi.spyOn(at(), "sealExpired");
  const stores = storesRead();
  const { installing, release } = await start();
  let writes: MockInstance;
  let sealing: Promise<void>;
  try {
    writes = vi.spyOn(at().sessionManager, "writeSession");
    sealing = seal();
  } finally {
    release();
  }
  const [, sealed] = await Promise.allSettled([installing, sealing]);

  await expectVaultError(() => installing, ErrorCode.VAULT_LOCKED);
  expect(sealed.status).toBe("fulfilled");
  return { before, writes, seals, stores };
}

describe("a lock requested in a wait of an install makes it give way", () => {
  it.each(HELD_ROWS)(
    "%s: VAULT_LOCKED, sealed, every key buffer it derived zero, the store as the lock leaves it, no session file, no vault.unlock row",
    async (_, held) => {
      const { before, writes, seals, stores } = await sealInWait(held, () => engine.lock());

      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(held.derived().map(allZero)).toEqual([true, true, true]);
      expect(seals).toHaveBeenCalledTimes(held.wipes ? 1 : 0);
      expect(writes).toHaveBeenCalledTimes(held.writes);
      expect(sessionsOf(AuditEventType.VAULT_UNLOCK)).toEqual(before.unlocks);
      expect(existsSync(sessionPath)).toBe(false);
      const kept = held.wipes ? null : before.store;
      expect(Object.is(storeOf(engine), kept)).toBe(true);
      expect(kept?.db.open ?? true).toBe(true);
      expect([...stores].filter((store) => store !== kept).map((store) => store.db.open)).toEqual(
        [...stores].filter((store) => store !== kept).map(() => false),
      );
      expect(before.keys.map(allZero)).toEqual(held.live ? [true, true, true] : []);
      expect(before.logger?.sealed).toBe(held.live ? true : undefined);
      expect(sessionsOf(AuditEventType.VAULT_LOCK).slice(before.locks.length)).toEqual(
        held.live && !held.wipes ? [before.sessionId] : [],
      );
    },
  );
});

describe("a destroy() requested in a wait of an install makes it give way", () => {
  it.each(HELD_ROWS)(
    "%s: VAULT_LOCKED, sealed, every key buffer it derived zero, every store closed, the session file as the install found it or, where it wrote over it, none",
    async (_, held) => {
      const { before, writes, seals, stores } = await sealInWait(held, () => engine.destroy());

      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(held.derived().map(allZero)).toEqual([true, true, true]);
      expect(seals).toHaveBeenCalledTimes(held.wipes ? 1 : 0);
      expect(writes).toHaveBeenCalledTimes(held.writes);
      expect(sessionsOf(AuditEventType.VAULT_UNLOCK)).toEqual(before.unlocks);
      expect(sessionsOf(AuditEventType.VAULT_LOCK)).toEqual(before.locks);
      expect(storeOf(engine)).toBeNull();
      const opened = [...stores, ...(before.store === null ? [] : [before.store])];
      expect(opened.map((store) => store.db.open)).toEqual(opened.map(() => false));
      expect(before.keys.map(allZero)).toEqual(held.live ? [true, true, true] : []);
      expect(before.logger?.sealed).toBe(held.live ? true : undefined);
      const left = held.overwritesFile === true ? null : before.session;
      expect(sessionDigest()).toBe(left);
      await expect(secondEngine({}).loadSession()).resolves.toBe(left !== null);
    },
  );
});

/** Each install unheld, its engine prepared: the seal is called behind it in the same synchronous step. */
const IN_STEP: readonly (readonly [
  string,
  { derived: () => Uint8Array[]; open: () => Promise<() => Promise<unknown>> },
])[] = [
  [
    "unlock",
    {
      derived: unwrappedUnder(AAD_VAULT_KEK),
      open: async () => {
        await locked();
        return () => engine.unlock(PASSWORD);
      },
    },
  ],
  [
    "unlockWithKey",
    {
      derived: unwrappedUnder(AAD_UNLOCK_KEY_WRAP),
      open: async () => {
        const key = await lockedWithKey();
        return () => engine.unlockWithKey(key);
      },
    },
  ],
  ["initVault", { derived: generatedKeys, open: async () => () => engine.initVault(PASSWORD) }],
  [
    "loadSession",
    {
      derived: sessionKeys,
      open: async () => {
        await initialised();
        await engine.destroy();
        return () => engine.loadSession();
      },
    },
  ],
];

describe("a seal called in an install's own step, behind it, makes it give way", () => {
  it.each(IN_STEP)(
    "%s, then lock() with no wait between: VAULT_LOCKED, sealed, every key buffer it derived zero, no vault.unlock row, no session file",
    async (_, { derived, open }) => {
      const install = await open();
      const unlocks = sessionsOf(AuditEventType.VAULT_UNLOCK);
      resetDecrypted();

      const installing = quiet(install());
      const locking = engine.lock();

      await expectVaultError(() => installing, ErrorCode.VAULT_LOCKED);
      await locking;
      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(derived().map(allZero)).toEqual([true, true, true]);
      expect(sessionsOf(AuditEventType.VAULT_UNLOCK)).toEqual(unlocks);
      expect(existsSync(sessionPath)).toBe(false);
    },
  );

  it.each(IN_STEP)(
    "%s, then destroy() with no wait between: VAULT_LOCKED, sealed, every key buffer it derived zero, no vault.unlock row, the session file as before the call",
    async (_, { derived, open }) => {
      const install = await open();
      const unlocks = sessionsOf(AuditEventType.VAULT_UNLOCK);
      const session = sessionDigest();
      resetDecrypted();

      const installing = quiet(install());
      const destroying = engine.destroy();

      await expectVaultError(() => installing, ErrorCode.VAULT_LOCKED);
      await destroying;
      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(derived().map(allZero)).toEqual([true, true, true]);
      expect(sessionsOf(AuditEventType.VAULT_UNLOCK)).toEqual(unlocks);
      expect(sessionDigest()).toBe(session);
      await expect(secondEngine({}).loadSession()).resolves.toBe(session !== null);
    },
  );
});

describe("a seal requested around an install", () => {
  it("a wrong password with a lock behind it is still counted: INVALID_PASSWORD, one failed attempt in the file, sealed", async () => {
    await locked();
    const held = derivation.hold();
    const failing = quiet(engine.unlock(WRONG));
    let locking: Promise<void>;
    try {
      await held.entered;
      locking = engine.lock();
    } finally {
      held.release();
    }

    await expectVaultError(() => failing, ErrorCode.INVALID_PASSWORD);
    await locking;
    expect(readMeta("failed_attempts")).toBe("1");
    expect(engine.getState()).toBe(VaultState.SEALED);
  });

  it("a seal requested before an install begins does not stop it: lock() then unlock() started together, the unlock resolves, unlocked, a secret readable", async () => {
    await initialised();

    const locking = engine.lock();
    const unlocking = engine.unlock(PASSWORD);
    await Promise.all([locking, unlocking]);

    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(Buffer.from(await engine.getSecretValue(HANDLE)).toString("utf8")).toBe(STORED);
  });

  it("a lock requested once an unlock has passed its last test: the unlock resolves, the vault.lock row carries the unlock's session, sealed", async () => {
    await locked();
    const insert = SqliteStore.prototype.insertAuditEvent;
    let locking: Promise<void> | undefined;
    vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementation(function (
      this: SqliteStore,
      event: Parameters<SqliteStore["insertAuditEvent"]>[0],
      rowHmac: Uint8Array,
    ) {
      if (event.event_type === AuditEventType.VAULT_UNLOCK) locking ??= engine.lock();
      return insert.call(this, event, rowHmac);
    });

    await engine.unlock(PASSWORD);
    await locking;

    const unlocks = sessionsOf(AuditEventType.VAULT_UNLOCK);
    const locks = sessionsOf(AuditEventType.VAULT_LOCK);
    expect(locks.length).toBe(2);
    expect(unlocks.length).toBe(2);
    expect(locks.at(-1)).not.toBeNull();
    expect(locks.at(-1)).toBe(unlocks.at(-1));
    expect(engine.getState()).toBe(VaultState.SEALED);
  });

  it("initVault, a lock requested in its key derivation: the directory holds the database file the turn opened and no vault in it, no session file, and a second initVault there unlocks", async () => {
    const held = derivation.hold();
    const initialising = quiet(engine.initVault(PASSWORD));
    let locking: Promise<void>;
    try {
      await held.entered;
      locking = engine.lock();
    } finally {
      held.release();
    }

    await expectVaultError(() => initialising, ErrorCode.VAULT_LOCKED);
    await locking;
    expect(readdirSync(tempDir)).toEqual(["test.vault.db"]);
    expect(readMeta("vault_id")).toBeUndefined();

    await engine.initVault(PASSWORD);

    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(sessionsOf(AuditEventType.VAULT_UNLOCK).length).toBe(1);
  });
});

describe("an install still queued when a lock is called behind it", () => {
  it("unlockWithKey, the lock called while a failed unlock ahead of it derives: VAULT_LOCKED, nothing installed, the old buffers zero, one vault.lock row under the old session", async () => {
    await initialised();
    const old = liveKeys(engine);
    const oldSession = at().sessionId;
    const locksBefore = sessionsOf(AuditEventType.VAULT_LOCK);
    const installs = captureInstalls();
    const key = await engine.enrollUnlockKey();
    const { entered, release } = derivation.hold();
    const ahead = quiet(engine.unlock(WRONG));
    let installing: Promise<void>;
    let locking: Promise<void>;
    try {
      await entered;
      installing = quiet(engine.unlockWithKey(key));
      locking = engine.lock();
    } finally {
      release();
    }

    await expectVaultError(() => ahead, ErrorCode.INVALID_PASSWORD);
    await expectVaultError(() => installing, ErrorCode.VAULT_LOCKED);
    await locking;
    expect(installs).toHaveLength(0);
    expect(old.map(allZero)).toEqual([true, true, true]);
    expect(oldSession).not.toBeNull();
    expect(sessionsOf(AuditEventType.VAULT_LOCK).slice(locksBefore.length)).toEqual([oldSession]);
    expect(engine.getState()).toBe(VaultState.SEALED);
  });
});

describe("an old session's slide", () => {
  it("an old session's slide cannot write the new expiry: a slide answering null after a loadSession leaves the engine serving", async () => {
    await initialised();
    const slide = deferred<null>();
    vi.spyOn(at().sessionManager, "extendSession").mockReturnValueOnce(slide.promise);
    at().lastSessionSlideAt = 0;
    engine.listSecrets();
    const inFlight = at().sessionSlide;
    const settling = deferred<undefined>();
    const settle = at().settleSessionSlide.bind(engine);
    vi.spyOn(at(), "settleSessionSlide").mockImplementation(() => {
      settling.resolve(undefined);
      return settle();
    });

    const loading = engine.loadSession();
    await Promise.race([loading, settling.promise]);
    slide.resolve(null);
    await expect(loading).resolves.toBe(true);
    await inFlight;

    await expect(engine.getSecretInfo(HANDLE)).resolves.toMatchObject({ name: "held" });
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
  });

  it("an old session's slide cannot write the new expiry: a slide answering null during an unlock over a live engine leaves the engine serving", async () => {
    await initialised();
    const slide = deferred<null>();
    vi.spyOn(at().sessionManager, "extendSession").mockReturnValueOnce(slide.promise);
    at().lastSessionSlideAt = 0;
    engine.listSecrets();
    const inFlight = at().sessionSlide;
    const settling = deferred<undefined>();
    const settle = at().settleSessionSlide.bind(engine);
    vi.spyOn(at(), "settleSessionSlide").mockImplementation(() => {
      settling.resolve(undefined);
      return settle();
    });

    const unlocking = engine.unlock(PASSWORD);
    try {
      await Promise.race([unlocking, settling.promise]);
    } finally {
      slide.resolve(null);
    }
    await unlocking;
    await inFlight;

    await expect(engine.getSecretInfo(HANDLE)).resolves.toMatchObject({ name: "held" });
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
  });
});

describe("a synchronous seal inside an unlock's key derivation", () => {
  it("a right password met by a closed store unlocks on a store of its own", async () => {
    await initialised();
    const closed = storeOf(engine);
    const held = derivation.hold();
    const opening = quiet(engine.unlock(PASSWORD));
    try {
      await held.entered;
      await sealAtNextCall(engine);
    } finally {
      held.release();
    }

    await opening;

    expect(closed.db.open).toBe(false);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(Buffer.from(await engine.getSecretValue(HANDLE)).toString("utf8")).toBe(STORED);
  });

  it("a wrong key met by a closed store is counted", async () => {
    await initialised();
    const held = derivation.hold();
    const failing = quiet(engine.unlock(WRONG));
    try {
      await held.entered;
      await sealAtNextCall(engine);
    } finally {
      held.release();
    }

    await expectVaultError(() => failing, ErrorCode.INVALID_PASSWORD);
    expect(readMeta("failed_attempts")).toBe("1");
  });

  it("a wrong key met by a closed store whose database is gone: VAULT_NOT_FOUND, nothing created", async () => {
    await initialised();
    const held = derivation.hold();
    const failing = quiet(engine.unlock(WRONG));
    try {
      await held.entered;
      await sealAtNextCall(engine);
      rmSync(dbPath);
    } finally {
      held.release();
    }

    await expectVaultError(() => failing, ErrorCode.VAULT_NOT_FOUND);
    expect(existsSync(dbPath)).toBe(false);
    expect(engine.getState()).toBe(VaultState.SEALED);
  });

  it("a right password met by a closed store whose database is gone: VAULT_NOT_FOUND, sealed, nothing created", async () => {
    await initialised();
    const held = derivation.hold();
    const opening = quiet(engine.unlock(PASSWORD));
    try {
      await held.entered;
      await sealAtNextCall(engine);
      rmSync(dbPath);
    } finally {
      held.release();
    }

    await expectVaultError(() => opening, ErrorCode.VAULT_NOT_FOUND);
    expect(existsSync(dbPath)).toBe(false);
    expect(engine.getState()).toBe(VaultState.SEALED);
  });
});

describe("memory mode in the queue", () => {
  it("unlock, a call, lock, unlock beside a foreign session.json: its bytes and mtime unchanged, no session read, write or erase", async () => {
    await locked();
    writeFileSync(sessionPath, FOREIGN_SESSION, "utf8");
    const bytes = readFileSync(sessionPath);
    const { mtimeMs } = statSync(sessionPath);
    const daemon = secondEngine({ sessionMode: "memory" });
    const manager = at(daemon).sessionManager;
    const read = vi.spyOn(manager, "readSession");
    const readStored = vi.spyOn(manager, "readStoredSession");
    const write = vi.spyOn(manager, "writeSession");
    const erase = vi.spyOn(manager, "eraseSession");

    await daemon.unlock(PASSWORD);
    daemon.listSecrets();
    await daemon.lock();
    await daemon.unlock(PASSWORD);

    expect(daemon.getState()).toBe(VaultState.UNLOCKED);
    expect(readFileSync(sessionPath).equals(bytes)).toBe(true);
    expect(statSync(sessionPath).mtimeMs).toBe(mtimeMs);
    expect(read).toHaveBeenCalledTimes(0);
    expect(readStored).toHaveBeenCalledTimes(0);
    expect(write).toHaveBeenCalledTimes(0);
    expect(erase).toHaveBeenCalledTimes(0);
  });

  const DAEMON_SEALS = [
    ["lock()", (daemon: VaultEngine) => daemon.lock()],
    ["destroy()", (daemon: VaultEngine) => daemon.destroy()],
  ] as const;

  it.each(DAEMON_SEALS)(
    "an unlock held in its key derivation with %s behind it, beside a foreign session.json: VAULT_LOCKED, sealed, its bytes and mtime unchanged, no session write or erase",
    async (_, seal) => {
      await locked();
      writeFileSync(sessionPath, FOREIGN_SESSION, "utf8");
      const bytes = readFileSync(sessionPath);
      const { mtimeMs } = statSync(sessionPath);
      const daemon = secondEngine({ sessionMode: "memory" });
      const manager = at(daemon).sessionManager;
      const write = vi.spyOn(manager, "writeSession");
      const erase = vi.spyOn(manager, "eraseSession");
      const held = derivation.hold();
      const unlocking = quiet(daemon.unlock(PASSWORD));
      let sealing: Promise<void>;
      try {
        await held.entered;
        sealing = seal(daemon);
      } finally {
        held.release();
      }

      await expectVaultError(() => unlocking, ErrorCode.VAULT_LOCKED);
      await sealing;
      expect(daemon.getState()).toBe(VaultState.SEALED);
      expect(readFileSync(sessionPath).equals(bytes)).toBe(true);
      expect(statSync(sessionPath).mtimeMs).toBe(mtimeMs);
      expect(write).toHaveBeenCalledTimes(0);
      expect(erase).toHaveBeenCalledTimes(0);
    },
  );

  const FAILED_ROWS: readonly (readonly [
    string,
    () => Promise<(daemon: VaultEngine) => Promise<unknown>>,
  ])[] = [
    [
      "unlock",
      async () => {
        await locked();
        return (daemon) => daemon.unlock(PASSWORD);
      },
    ],
    ["initVault", async () => (daemon) => daemon.initVault(PASSWORD)],
  ];

  it.each(FAILED_ROWS)(
    "%s whose vault.unlock row cannot be written, beside a foreign session.json: its bytes and mtime unchanged, no erase",
    async (_, prepare) => {
      const install = await prepare();
      writeFileSync(sessionPath, foreignLiveSession(), "utf8");
      const bytes = readFileSync(sessionPath);
      const { mtimeMs } = statSync(sessionPath);
      const daemon = secondEngine({ sessionMode: "memory" });
      const erase = vi.spyOn(at(daemon).sessionManager, "eraseSession");
      const eraseIf = vi.spyOn(at(daemon).sessionManager, "eraseSessionIf");
      vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementationOnce(() => {
        throw new Error("disk I/O error");
      });

      await expectUnwritten(() => install(daemon));

      expect(daemon.getState()).toBe(VaultState.SEALED);
      expect(erase).toHaveBeenCalledTimes(0);
      expect(eraseIf).toHaveBeenCalledTimes(0);
      expect(existsSync(sessionPath)).toBe(true);
      expect(readFileSync(sessionPath).equals(bytes)).toBe(true);
      expect(statSync(sessionPath).mtimeMs).toBe(mtimeMs);
    },
  );

  it("a re-unlock over a live engine whose vault.unlock row cannot be written, beside another process's live session file: no erase tried, that file byte-identical and still loading", async () => {
    await initialised();
    const bytes = readFileSync(sessionPath);
    const { mtimeMs } = statSync(sessionPath);
    const daemon = secondEngine({ sessionMode: "memory" });
    await daemon.unlock(PASSWORD);
    const manager = at(daemon).sessionManager;
    const erase = vi.spyOn(manager, "eraseSession");
    const eraseIf = vi.spyOn(manager, "eraseSessionIf");
    vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("disk I/O error");
    });

    await expectUnwritten(() => daemon.unlock(PASSWORD));

    expect(daemon.getState()).toBe(VaultState.SEALED);
    expect(erase).toHaveBeenCalledTimes(0);
    expect(eraseIf).toHaveBeenCalledTimes(0);
    expect(readFileSync(sessionPath).equals(bytes)).toBe(true);
    expect(statSync(sessionPath).mtimeMs).toBe(mtimeMs);
    await expect(secondEngine({}).loadSession()).resolves.toBe(true);
  });
});

describe("two unlocks at once", () => {
  it("a wrong password and the right one started together: the guess counted before the reset, unlocked, one vault.unlock row beside the init's", async () => {
    await locked();
    const attempts: string[] = [];
    const setMeta = SqliteStore.prototype.setMeta;
    vi.spyOn(SqliteStore.prototype, "setMeta").mockImplementation(function (
      this: SqliteStore,
      key: string,
      value: string,
    ) {
      if (key === "failed_attempts") attempts.push(value);
      setMeta.call(this, key, value);
    });
    const held = derivation.hold();
    const failing = quiet(engine.unlock(WRONG));
    const opening = engine.unlock(PASSWORD);
    try {
      await held.entered;
      await new Promise<void>((resolve) => setImmediate(resolve));
    } finally {
      held.release();
    }

    await expectVaultError(() => failing, ErrorCode.INVALID_PASSWORD);
    await opening;
    expect(attempts).toEqual(["1", "0"]);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(engine.queryAudit({ eventType: AuditEventType.VAULT_UNLOCK })).toHaveLength(2);
  });
});

describe("the failed-attempt count of the right password after two wrong ones", () => {
  /** {@link locked}, then two wrong passwords counted. */
  async function twoGuesses(): Promise<void> {
    await locked();
    await expectVaultError(() => engine.unlock(WRONG), ErrorCode.INVALID_PASSWORD);
    await expectVaultError(() => engine.unlock(WRONG), ErrorCode.INVALID_PASSWORD);
    expect(readMeta("failed_attempts")).toBe("2");
  }

  const GIVE_WAYS = [
    ["its key derivation", () => derivation.hold()],
    ["its settle of a slide set on the field", () => holdSlide(engine)],
    ["its session write, at the test after it", () => holdWrite(engine)],
  ] as const;

  it.each(GIVE_WAYS)(
    "a lock requested in %s: VAULT_LOCKED, the count as it stood, nothing unhandled",
    async (_, hold) => {
      await twoGuesses();
      const unhandled = vi.fn();
      process.on("unhandledRejection", unhandled);
      try {
        const held = hold();
        const unlocking = quiet(engine.unlock(PASSWORD));
        let locking: Promise<void>;
        try {
          await held.entered;
          locking = engine.lock();
        } finally {
          held.release();
        }

        await expectVaultError(() => unlocking, ErrorCode.VAULT_LOCKED);
        await locking;
        expect(readMeta("failed_attempts")).toBe("2");
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(unhandled).toHaveBeenCalledTimes(0);
      } finally {
        process.off("unhandledRejection", unhandled);
      }
    },
  );

  it("an unlock that completes: the count reset, its vault.unlock row written", async () => {
    await twoGuesses();
    const unlocksBefore = sessionsOf(AuditEventType.VAULT_UNLOCK).length;

    await engine.unlock(PASSWORD);

    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(readMeta("failed_attempts")).toBe("0");
    const unlocks = sessionsOf(AuditEventType.VAULT_UNLOCK);
    expect(unlocks.length).toBe(unlocksBefore + 1);
    expect(unlocks.at(-1)).toBe(at().sessionId);
  });

  it("an unlock whose vault.unlock row cannot be written: the reset rolls back with the row, the count as it stood", async () => {
    await twoGuesses();
    vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("disk I/O error");
    });

    await expectUnwritten(() => engine.unlock(PASSWORD));

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(readMeta("failed_attempts")).toBe("2");
  });
});

describe("an unlock after destroy()", () => {
  it("destroy() then unlock(): the unlock opens a store of its own and ends unlocked, a secret readable", async () => {
    await initialised();
    const held = derivation.hold();
    const destroying = engine.destroy();
    const opening = engine.unlock(PASSWORD);
    try {
      await destroying;
    } finally {
      held.release();
    }
    await opening;

    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(Buffer.from(await engine.getSecretValue(HANDLE)).toString("utf8")).toBe(STORED);
  });
});

describe("an entry path where no database stands", () => {
  it("unlock in a directory without a database: VAULT_NOT_FOUND, the directory holds no entry afterwards", async () => {
    await expectVaultError(() => engine.unlock(PASSWORD), ErrorCode.VAULT_NOT_FOUND);

    expect(readdirSync(tempDir)).toEqual([]);
  });

  it("unlock in a directory that does not exist: VAULT_NOT_FOUND, nothing created", async () => {
    const missing = join(tempDir, "missing");
    const elsewhere = secondEngine({
      dbPath: join(missing, "test.vault.db"),
      sessionPath: join(missing, "session.json"),
    });

    await expectVaultError(() => elsewhere.unlock(PASSWORD), ErrorCode.VAULT_NOT_FOUND);

    expect(readdirSync(tempDir)).toEqual([]);
  });

  it("loadSession beside another vault's live session file and no database: false, the directory's entries unchanged", async () => {
    writeFileSync(sessionPath, foreignLiveSession(), "utf8");
    const entries = readdirSync(tempDir);

    await expect(engine.loadSession()).resolves.toBe(false);

    expect(readdirSync(tempDir)).toEqual(entries);
  });
});
