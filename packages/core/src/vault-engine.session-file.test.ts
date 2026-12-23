import {
  existsSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import {
  AuditEventType,
  DEFAULT_SESSION_TTL_MS,
  ErrorCode,
  MAX_SESSION_TTL_MS,
  SESSION_CLEANUP_INTERVAL_MS,
  VaultState,
} from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError, watchUnhandled } from "@harpoc/test-utils";
import { NoneSessionKeyProtector } from "./session/session-key-protector.js";
import { SessionManager } from "./session/session-manager.js";
import { SqliteStore } from "./storage/sqlite-store.js";
import { VaultEngine } from "./vault-engine.js";
import type { VaultEngineOptions } from "./vault-engine.js";
import {
  holdSlide,
  liveKeys,
  makeApiKey,
  ownCopyOf,
  refuseSessionKeyProtector,
  sealAtNextCall,
  seedLiveStdioEntry,
  useSessionManager,
} from "./__fixtures__/engine-seams.js";
import { deferred, internals } from "./__fixtures__/render-suite.js";
import { ioError, storedForm } from "./__fixtures__/files.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    mkdirSync: vi.fn(actual.mkdirSync),
    openSync: vi.fn(actual.openSync),
    unlinkSync: vi.fn(actual.unlinkSync),
  };
});

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, open: vi.fn(actual.open) };
});

const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");
const actualFsPromises =
  await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");

const PASSWORD = "session-file-pass";
const OWN_ID = "01890000-0000-7000-8000-000000000001";
const OTHER_ID = "01890000-0000-7000-8000-00000000ffff";
const SESSION_KEY = Buffer.from("harpoc-session-file-row-key").toString("base64");

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let told: string[];
const engines: VaultEngine[] = [];

beforeEach(() => {
  tempDir = join(tmpdir(), `harpoc-sf-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  told = [];
});

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.mocked(unlinkSync).mockReset();
  vi.mocked(openSync).mockReset();
  vi.mocked(mkdirSync).mockReset();
  vi.mocked(open).mockReset();
  for (const opened of engines.splice(0)) await opened.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** An engine on the suite's paths whose session-file warnings land in `told`; destroyed after the row. */
function engineWith(options: Partial<VaultEngineOptions> = {}): VaultEngine {
  const opened = new VaultEngine({
    dbPath,
    sessionPath,
    onSessionFilePermissionRepairFailure: (error) => told.push(error.message),
    ...options,
  });
  engines.push(opened);
  return opened;
}

/** The unlink of the session file fails `code`; the erase's overwrite before it runs. */
function failSessionUnlink(code: string): void {
  vi.mocked(unlinkSync).mockImplementation((path) => {
    if (path === sessionPath) throw ioError(code);
    actualFs.unlinkSync(path);
  });
}

function restoreSessionUnlink(): void {
  vi.mocked(unlinkSync).mockImplementation(actualFs.unlinkSync);
}

/**
 * The overwrite's open of the session file and its unlink both refused `code`, the shape of a
 * sharing violation: the file stands as it was.
 */
function refuseSessionFile(code: string): void {
  vi.mocked(openSync).mockImplementation((path, flags, mode) => {
    if (path === sessionPath) throw ioError(code);
    return actualFs.openSync(path, flags, mode);
  });
  failSessionUnlink(code);
}

function restoreSessionFile(): void {
  vi.mocked(openSync).mockImplementation(actualFs.openSync);
  restoreSessionUnlink();
}

/** The reader's open of the session file refused `code`: the file stands as it was. */
function refuseSessionRead(code: string): void {
  vi.mocked(open).mockImplementation(async (...args: Parameters<typeof open>) =>
    args[0] === sessionPath ? Promise.reject(ioError(code)) : actualFsPromises.open(...args),
  );
}

function restoreSessionRead(): void {
  vi.mocked(open).mockImplementation(actualFsPromises.open);
}

/** The session lock's directory refused `code` (the POSIX shape of a directory the process may not write). */
function refuseSessionLock(code: string): void {
  const lockPath = `${sessionPath}.lock`;
  vi.mocked(mkdirSync).mockImplementation((...args: Parameters<typeof mkdirSync>) => {
    if (args[0] === lockPath) throw ioError(code);
    return actualFs.mkdirSync(...args);
  });
}

const OVERWRITE_WARNING = (code: string): string =>
  `failed to overwrite the session file before its erase (${code})`;

function sessionFile(overrides: Partial<SessionFile> = {}): string {
  const b64 = (text: string): string => Buffer.from(text).toString("base64");
  return JSON.stringify({
    ...SessionManager.createSessionData(
      OWN_ID,
      "vault-1",
      SESSION_KEY,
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
    ...overrides,
  });
}

const EXPIRED_WARNING = (code: string): string =>
  `the expired session file could not be erased (${code})`;

const UNREADABLE = (code: string): string =>
  `keeping the session file: it could not be read (${code})`;

const FILE_LINKED =
  "the session file has more than one link: unlinked without its overwrite; another link keeps its bytes";

const COPY_LINK_STAYS =
  "a temporary copy of the session file has more than one link and could not be unlinked: it was not overwritten, and its bytes stay beside the session file";

const SKIPPING = (code: string): string =>
  `skipping the session check: the session file could not be read (${code})`;

const OVER_BOUND = "the session file is over 64 KiB: not read";

/** A vault a setup engine created and locked, and a file-mode engine unlocked on it from the password. */
async function unlockedFromPassword(): Promise<VaultEngine> {
  const setup = engineWith();
  await setup.initVault(PASSWORD);
  await setup.lock();
  const engine = engineWith();
  await engine.unlock(PASSWORD);
  return engine;
}

/** The lifecycle queue's tail (test seam — private field): settles once every turn queued so far has. */
function queueDrained(engine: VaultEngine): Promise<void> {
  return internals<{ lifecycle: Promise<void> }>(engine).lifecycle;
}

const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

function unlinkAttemptsAtSessionPath(): number {
  return vi.mocked(unlinkSync).mock.calls.filter(([path]) => path === sessionPath).length;
}

/** The `vault.lock` rows written under `sessionId`, read from the database file. */
function lockRowsOf(sessionId: string): number {
  const store = new SqliteStore(dbPath);
  try {
    const row = store.db
      .prepare("SELECT COUNT(*) AS count FROM audit_log WHERE event_type = ? AND session_id = ?")
      .get(AuditEventType.VAULT_LOCK, sessionId) as { count: number };
    return row.count;
  } finally {
    store.close();
  }
}

const sessionIdOf = (engine: VaultEngine): string =>
  internals<{ sessionId: string }>(engine).sessionId;

/** Settles once the engine's session slide in flight, if any, has (test seam — private method). */
const slideSettled = (engine: VaultEngine): Promise<void> =>
  internals<{ settleSessionSlide(): Promise<void> }>(engine).settleSessionSlide();

/** Another process's slide of the session file, to the clock's now plus the default TTL; answers the file's bytes. */
async function slideElsewhere(): Promise<Buffer> {
  await new SessionManager(sessionPath, { protector: new NoneSessionKeyProtector() }).extendSession(
    DEFAULT_SESSION_TTL_MS,
  );
  return readFileSync(sessionPath);
}

/** Run `count` intervals of a file-mode engine's monitor, each tick's turn settled before the next (fake timers). */
async function fileTicks(engine: VaultEngine, count: number): Promise<void> {
  for (let i = 0; i < count; i++) {
    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);
  }
}

const MODES = [
  { mode: "file", options: {} },
  { mode: "memory", options: { sessionMode: "memory" } },
] as const satisfies readonly { mode: string; options: Partial<VaultEngineOptions> }[];

describe("eraseExpiredSession() on an engine that holds nothing", () => {
  const KEPT = {
    "a live file": () => writeFileSync(sessionPath, sessionFile()),
    "a file that is not JSON": () => writeFileSync(sessionPath, "not-json{{{"),
    "a directory at the path": () => mkdirSync(sessionPath),
  } satisfies Record<string, () => void>;

  describe.each(MODES)("$mode mode", ({ options }) => {
    it("over an expired file: erased, the path gone", async () => {
      writeFileSync(sessionPath, sessionFile({ expires_at: Date.now() - 1_000 }));

      expect(await engineWith(options).eraseExpiredSession()).toBe("erased");

      expect(existsSync(sessionPath)).toBe(false);
      expect(told).toEqual([]);
    });

    it.each(Object.keys(KEPT) as (keyof typeof KEPT)[])(
      "over %s: kept, the path as it was",
      async (stored) => {
        KEPT[stored]();
        const before = storedForm(sessionPath);

        expect(await engineWith(options).eraseExpiredSession()).toBe("kept");

        expect(storedForm(sessionPath)).toBe(before);
        expect(told).toEqual([]);
      },
    );

    it("over no file: absent", async () => {
      expect(await engineWith(options).eraseExpiredSession()).toBe("absent");
      expect(told).toEqual([]);
    });

    it("an unlink that fails EPERM: kept, the warning seam told once, the code named", async () => {
      writeFileSync(sessionPath, sessionFile({ expires_at: Date.now() - 1_000 }));
      failSessionUnlink("EPERM");

      expect(await engineWith(options).eraseExpiredSession()).toBe("kept");

      expect(told).toEqual([EXPIRED_WARNING("EPERM")]);
      expect(existsSync(sessionPath)).toBe(true);
    });
  });
});

describe("a file-mode engine at its own expiry (fake timers)", () => {
  it("(a) one tick of the monitor past the expiry: the engine sealed and its own file erased", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const keys = liveKeys(engine);
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);

    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(existsSync(sessionPath)).toBe(false);
    expect(told).toEqual([]);
  });

  it("(b) the expiry met first by a call: the lazy seal's turn erases its own file, and a destroy() behind it waits for that turn", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);

    await sealAtNextCall(engine);
    await engine.destroy();

    expect(existsSync(sessionPath)).toBe(false);
    expect(told).toEqual([]);
  });

  it("(a) the tick's seal at the expiry writes no vault.lock row under the session it ended", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const sessionId = sessionIdOf(engine);
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);

    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(lockRowsOf(sessionId)).toBe(0);
  });

  it("(b) the lazy seal at the expiry writes no vault.lock row under the session it ended", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const sessionId = sessionIdOf(engine);
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);

    await sealAtNextCall(engine);
    await queueDrained(engine);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(lockRowsOf(sessionId)).toBe(0);
  });

  it("(b) a lazy seal whose erase throws: nothing unhandled, the warning seam told once, the file left", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const engine = await unlockedFromPassword();
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);
    failSessionUnlink("EPERM");
    const attempts = unlinkAttemptsAtSessionPath();
    const watched = watchUnhandled();
    try {
      await sealAtNextCall(engine);
      await engine.destroy();
      await vi.waitFor(() => expect(unlinkAttemptsAtSessionPath() - attempts).toBe(5));
      await flushed();

      expect(watched.rejections.length).toBe(0);
      expect(watched.exceptions.length).toBe(0);
      expect(told).toEqual([EXPIRED_WARNING("EPERM")]);
      expect(existsSync(sessionPath)).toBe(true);
    } finally {
      watched.stop();
    }
  });

  it("(c) a file another unlock wrote over its own: the tick seals, that file byte-identical", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const { vault_id } = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    const other = new SessionManager(sessionPath, { protector: new NoneSessionKeyProtector() });
    await other.writeSession(
      JSON.parse(sessionFile({ session_id: OTHER_ID, vault_id })) as SessionFile,
    );
    const written = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);

    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(readFileSync(sessionPath).equals(written)).toBe(true);
  });

  it("(d) a file the tick may neither overwrite nor unlink (a sharing violation): the manager's line and the erase's, once, the file as it was and not tried again by that engine, and a later eraseExpiredSession() erases it", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const stored = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);
    refuseSessionFile("EBUSY");

    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);
    const attempts = unlinkAttemptsAtSessionPath();
    await vi.advanceTimersByTimeAsync(2 * SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(told).toEqual([OVERWRITE_WARNING("EBUSY"), EXPIRED_WARNING("EBUSY")]);
    expect(readFileSync(sessionPath).equals(stored)).toBe(true);
    expect(unlinkAttemptsAtSessionPath()).toBe(attempts);

    restoreSessionFile();
    expect(await engine.eraseExpiredSession()).toBe("erased");
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("an unlink that fails after the overwrite leaves a file that is no session: one warning, no reader erases it, only lock() removes it", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const before = readFileSync(sessionPath);
    const stored = JSON.parse(before.toString("utf8")) as SessionFile;
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS + 1);
    failSessionUnlink("EPERM");

    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    await queueDrained(engine);

    const after = readFileSync(sessionPath);
    const text = after.toString("utf8");
    expectAbsent(text, stored.session_key, "the session key");
    expectAbsent(text, stored.wrapped_kek, "the wrapped KEK");
    expectAbsent(text, stored.wrapped_jwt_key, "the wrapped JWT key");
    expectAbsent(text, stored.wrapped_audit_key, "the wrapped audit key");
    expect(after.length).toBe(before.length);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(told).toEqual([EXPIRED_WARNING("EPERM")]);

    restoreSessionUnlink();
    expect(await engine.eraseExpiredSession()).toBe("kept");
    expect(readFileSync(sessionPath).equals(after)).toBe(true);

    await expect(engine.lock()).resolves.toBeUndefined();
    expect(existsSync(sessionPath)).toBe(false);
  });
});

describe("a file-mode engine at its own copy of the expiry (fake timers)", () => {
  it("(a) beside a file another process keeps live, the first tick past the engine's own copy seals it: getState() sealed, every key zero, no vault.lock row, the file byte-identical, and the next call VAULT_LOCKED", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const keys = liveKeys(engine);
    const sessionId = sessionIdOf(engine);
    const copy = ownCopyOf(engine) as number;
    vi.setSystemTime(copy - 60_000);
    const live = await slideElsewhere();
    vi.setSystemTime(copy + 1);

    await fileTicks(engine, 1);

    expect(engine.getState()).toBe(VaultState.SEALED);
    await expectVaultError(() => engine.listSecrets(), ErrorCode.VAULT_LOCKED);
    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(lockRowsOf(sessionId)).toBe(0);
    expect(readFileSync(sessionPath).equals(live)).toBe(true);
    expect(told).toEqual([]);
  });

  it("(a) the seal at its own copy ends a live downstream: its close is called, and one mcp.terminate row reads session_expired", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const secretId = await makeApiKey(engine, "k");
    await slideSettled(engine);
    const copy = ownCopyOf(engine) as number;
    vi.setSystemTime(copy - 60_000);
    await slideElsewhere();
    vi.setSystemTime(copy + 1);
    const close = vi.fn(() => Promise.resolve());
    await seedLiveStdioEntry(engine, secretId, close);

    await fileTicks(engine, 1);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(close).toHaveBeenCalledTimes(1);
    await engine.unlock(PASSWORD);
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.MCP_TERMINATE })
        .map((row) => row.detail?.reason),
    ).toEqual(["session_expired"]);
  });

  it("(g) a session file it cannot read: ten ticks tell the line once, the engine serving; after a tick that reads, a later failure tells again", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const keys = liveKeys(engine);
    refuseSessionRead("EACCES");

    await fileTicks(engine, 10);

    expect(told).toEqual([SKIPPING("EACCES")]);
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(keys.map(allZero)).toEqual([false, false, false]);

    restoreSessionRead();
    await fileTicks(engine, 1);
    refuseSessionRead("EACCES");
    await fileTicks(engine, 1);

    expect(told).toEqual([SKIPPING("EACCES"), SKIPPING("EACCES")]);
  });

  it("(g) past its own copy it seals though the file cannot be read, and tells nothing", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const keys = liveKeys(engine);
    const stored = readFileSync(sessionPath);
    vi.setSystemTime((ownCopyOf(engine) as number) + 1);
    refuseSessionRead("EACCES");

    await fileTicks(engine, 1);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(readFileSync(sessionPath).equals(stored)).toBe(true);
    expect(told).toEqual([]);
  });

  it("(h) its own session padded past 64 KiB at the check: sealed as for a file gone, the file kept byte-identical, told once", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const text = readFileSync(sessionPath, "utf8");
    const padded = text + " ".repeat(70_000 - Buffer.byteLength(text));
    writeFileSync(sessionPath, padded);

    await fileTicks(engine, 1);

    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(readFileSync(sessionPath, "utf8")).toBe(padded);
    expect(told).toEqual([OVER_BOUND]);
  });

  it("(i) a slide in flight lands before the copy is judged: a call at the copy's last instant, its slide held into the tick beside a file another process keeps live, leaves the engine serving", async () => {
    vi.useFakeTimers();
    const engine = await unlockedFromPassword();
    const copy = ownCopyOf(engine) as number;
    vi.setSystemTime(copy - 60_000);
    await slideElsewhere();
    vi.setSystemTime(copy - 1);
    const slide = holdSlide(engine, { lands: true });
    void slide.entered.then(slide.release);

    try {
      vi.setSystemTime(copy + 1);
      await fileTicks(engine, 1);

      expect(engine.getState()).toBe(VaultState.UNLOCKED);
      expect(ownCopyOf(engine)).toBeGreaterThan(Date.now());
    } finally {
      slide.release();
      await slideSettled(engine);
    }
  });
});

describe("a failed install whose own erase fails", () => {
  const ERASE_WARNING = (code: string): string => `the session file could not be erased (${code})`;

  /** A vault a setup engine created, enrolled an unlock key on and locked; the key handed back. */
  async function lockedWithKey(): Promise<Uint8Array> {
    const setup = engineWith();
    await setup.initVault(PASSWORD);
    const key = await setup.enrollUnlockKey();
    await setup.lock();
    return key;
  }

  /** The engine's next session write runs and then rejects, the file renamed into place. */
  function rejectAfterRename(engine: VaultEngine): void {
    const manager = internals<{ sessionManager: SessionManager }>(engine).sessionManager;
    const write = manager.writeSession.bind(manager);
    vi.spyOn(manager, "writeSession").mockImplementationOnce(async (session) => {
      await write(session);
      throw new Error("a warning callback threw");
    });
  }

  const CASES: readonly {
    install: string;
    failure: string;
    code: ErrorCode;
    text?: string;
    open: () => Promise<{ engine: VaultEngine; run: () => Promise<unknown> }>;
  }[] = [
    {
      install: "unlock",
      failure: "over a live engine, its session-key protector refusing",
      code: ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
      open: async () => {
        const engine = await unlockedFromPassword();
        refuseSessionKeyProtector(engine);
        return { engine, run: () => engine.unlock(PASSWORD) };
      },
    },
    {
      install: "unlockWithKey",
      failure: "over a live engine, its session-key protector refusing",
      code: ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
      open: async () => {
        const engine = await unlockedFromPassword();
        const key = await engine.enrollUnlockKey();
        refuseSessionKeyProtector(engine);
        return { engine, run: () => engine.unlockWithKey(key) };
      },
    },
    {
      install: "initVault",
      failure: "its session write rejecting after its rename",
      code: ErrorCode.INTERNAL_ERROR,
      text: "the unlock failed unexpectedly",
      open: async () => {
        const engine = engineWith();
        rejectAfterRename(engine);
        return { engine, run: () => engine.initVault(PASSWORD) };
      },
    },
    {
      install: "unlock",
      failure: "its session write rejecting after its rename",
      code: ErrorCode.INTERNAL_ERROR,
      text: "the unlock failed unexpectedly",
      open: async () => {
        await lockedWithKey();
        const engine = engineWith();
        rejectAfterRename(engine);
        return { engine, run: () => engine.unlock(PASSWORD) };
      },
    },
    {
      install: "unlockWithKey",
      failure: "its session write rejecting after its rename",
      code: ErrorCode.INTERNAL_ERROR,
      text: "the unlock failed unexpectedly",
      open: async () => {
        const key = await lockedWithKey();
        const engine = engineWith();
        rejectAfterRename(engine);
        return { engine, run: () => engine.unlockWithKey(key) };
      },
    },
  ];

  it.each(CASES)(
    "(e) $install $failure, the unlink failing EPERM: still its own error, the warning seam told the code once, sealed, no session a fresh engine loads, nothing unhandled",
    async ({ open, code, text }) => {
      const { engine, run } = await open();
      failSessionUnlink("EPERM");
      const watched = watchUnhandled();
      try {
        const err = await expectVaultError(run, code);
        await flushed();

        if (text !== undefined) expect(err.message).toBe(text);
        expect(watched.rejections.length).toBe(0);
        expect(watched.exceptions.length).toBe(0);
        expect(told).toEqual([ERASE_WARNING("EPERM")]);
        expect(engine.getState()).toBe(VaultState.SEALED);
      } finally {
        watched.stop();
      }
      expect(await engineWith().loadSession()).toBe(false);
    },
  );
});

describe("lock() whose erase fails", () => {
  it("rejects SESSION_FILE_ERROR naming EPERM after the wipe: sealed, every key buffer zero, its vault.lock row written", async () => {
    const engine = await unlockedFromPassword();
    const keys = liveKeys(engine);
    const sessionId = sessionIdOf(engine);
    failSessionUnlink("EPERM");

    const err = await expectVaultError(() => engine.lock(), ErrorCode.SESSION_FILE_ERROR);

    expect(err.message).toMatch(/Failed to erase session: EPERM$/);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(keys.map(allZero)).toEqual([true, true, true]);
    expect(lockRowsOf(sessionId)).toBe(1);
  });
});

/** A memory-mode engine unlocked from the password beside the session file a file-mode engine wrote, live for 24 h (fake timers). */
async function memoryEngineBesideFile(): Promise<VaultEngine> {
  vi.useFakeTimers();
  const admin = engineWith({ sessionTtlMs: MAX_SESSION_TTL_MS });
  await admin.initVault(PASSWORD);
  await admin.destroy();
  const daemon = engineWith({ sessionMode: "memory" });
  await daemon.unlock(PASSWORD);
  return daemon;
}

/**
 * Run `count` intervals of the engine's monitor, each tick's erase settled before the next
 * (test seam — private method); answers how many ticks of the memory-mode monitor ran.
 */
async function memoryTicks(engine: VaultEngine, count: number): Promise<number> {
  const tick = vi.spyOn(
    internals<{ eraseExpiredSessionOnTick(): Promise<void> }>(engine),
    "eraseExpiredSessionOnTick",
  );
  try {
    for (let i = 0; i < count; i++) {
      await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
      await tick.mock.results.at(-1)?.value;
    }
    return tick.mock.calls.length;
  } finally {
    tick.mockRestore();
  }
}

describe("a memory-mode engine's tick (fake timers)", () => {
  it("(a) beside a live session file: thirty ticks leave it byte-identical", async () => {
    const daemon = await memoryEngineBesideFile();
    const before = readFileSync(sessionPath);

    expect(await memoryTicks(daemon, 30)).toBe(30);

    expect(readFileSync(sessionPath).equals(before)).toBe(true);
    expect(told).toEqual([]);
  });

  it("(b) beside an expired session file: one tick erases it, and the engine still serves", async () => {
    const daemon = await memoryEngineBesideFile();
    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);

    expect(await memoryTicks(daemon, 1)).toBe(1);

    expect(existsSync(sessionPath)).toBe(false);
    expect(daemon.getState()).toBe(VaultState.UNLOCKED);
    expect(daemon.listSecrets()).toEqual([]);
    expect(told).toEqual([]);
  });

  it("(c) beside a directory that never held a session file: thirty ticks take no session lock, warn nothing and write no file", async () => {
    vi.useFakeTimers();
    const daemon = engineWith({ sessionMode: "memory" });
    await daemon.initVault(PASSWORD);
    const lockPath = `${sessionPath}.lock`;

    expect(await memoryTicks(daemon, 30)).toBe(30);

    expect(vi.mocked(mkdirSync).mock.calls.filter(([path]) => path === lockPath)).toEqual([]);
    expect(existsSync(lockPath)).toBe(false);
    expect(told).toEqual([]);
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("(d) a file it may neither overwrite nor unlink: thirty failing ticks tell one attempt's lines, the manager's and the erase's; once both work the file goes at the next tick, and a later failure tells them again", async () => {
    const daemon = await memoryEngineBesideFile();
    const stored = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);
    refuseSessionFile("EACCES");
    const oneAttempt = [OVERWRITE_WARNING("EACCES"), EXPIRED_WARNING("EACCES")];

    expect(await memoryTicks(daemon, 30)).toBe(30);

    expect(unlinkAttemptsAtSessionPath()).toBe(30);
    expect(told).toEqual(oneAttempt);
    expect(readFileSync(sessionPath).equals(stored)).toBe(true);

    restoreSessionFile();
    await memoryTicks(daemon, 1);
    expect(existsSync(sessionPath)).toBe(false);

    writeFileSync(sessionPath, stored);
    refuseSessionFile("EACCES");
    await memoryTicks(daemon, 1);
    expect(told).toEqual([...oneAttempt, ...oneAttempt]);
  });

  it("(d) a session lock it cannot take (a directory it may not write): the manager's line told once in five ticks, the file as it was, the engine serving; once the lock is free the file goes at the next tick, and a later failure tells again", async () => {
    const daemon = await memoryEngineBesideFile();
    const seam = internals<{ tellSessionFileWarning(warning: Error): void }>(daemon);
    useSessionManager(
      daemon,
      new SessionManager(sessionPath, {
        protector: new NoneSessionKeyProtector(),
        lockStaleMs: 50,
        onPermissionRepairFailure: (error) => seam.tellSessionFileWarning(error),
      }),
    );
    const stored = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);
    refuseSessionLock("EACCES");
    const kept = `keeping the session file: the session lock at ${sessionPath}.lock could not be taken (EACCES)`;

    expect(await memoryTicks(daemon, 5)).toBe(5);

    expect(told).toEqual([kept]);
    expect(readFileSync(sessionPath).equals(stored)).toBe(true);
    expect(daemon.getState()).toBe(VaultState.UNLOCKED);
    expect(daemon.listSecrets()).toEqual([]);

    vi.mocked(mkdirSync).mockImplementation(actualFs.mkdirSync);
    await memoryTicks(daemon, 1);
    expect(existsSync(sessionPath)).toBe(false);

    writeFileSync(sessionPath, stored);
    refuseSessionLock("EACCES");
    await memoryTicks(daemon, 1);
    expect(told).toEqual([kept, kept]);
  });

  it("(g) a session file it cannot read: thirty ticks tell its line once, the file as it was, the engine serving; once it reads and has expired the file goes at the next tick, and a later failure tells again", async () => {
    const daemon = await memoryEngineBesideFile();
    const stored = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);
    refuseSessionRead("EACCES");

    expect(await memoryTicks(daemon, 30)).toBe(30);

    expect(told).toEqual([UNREADABLE("EACCES")]);
    expect(readFileSync(sessionPath).equals(stored)).toBe(true);
    expect(daemon.getState()).toBe(VaultState.UNLOCKED);
    expect(daemon.listSecrets()).toEqual([]);

    restoreSessionRead();
    await memoryTicks(daemon, 1);
    expect(existsSync(sessionPath)).toBe(false);

    writeFileSync(sessionPath, stored);
    refuseSessionRead("EACCES");
    await memoryTicks(daemon, 1);
    expect(told).toEqual([UNREADABLE("EACCES"), UNREADABLE("EACCES")]);
  });

  it("(d) an erase that succeeded tells its line though the tick before it failed: after a tick that cannot read the file, the next unlinks it beside a second link and tells that line, and a later failure tells again", async () => {
    const daemon = await memoryEngineBesideFile();
    const stored = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);
    refuseSessionRead("EACCES");
    await memoryTicks(daemon, 1);
    expect(told).toEqual([UNREADABLE("EACCES")]);

    restoreSessionRead();
    const link = join(tempDir, "second-link");
    linkSync(sessionPath, link);
    await memoryTicks(daemon, 1);

    expect(existsSync(sessionPath)).toBe(false);
    expect(readFileSync(link).equals(stored)).toBe(true);
    expect(told).toEqual([UNREADABLE("EACCES"), FILE_LINKED]);

    writeFileSync(sessionPath, stored);
    refuseSessionRead("EACCES");
    await memoryTicks(daemon, 1);
    expect(told).toEqual([UNREADABLE("EACCES"), FILE_LINKED, UNREADABLE("EACCES")]);
  });

  it("(d) a line first met inside a run of failing ticks is told: after a tick that may neither overwrite nor unlink the file, five more beside a copy of two links whose unlink fails tell that copy's line, each line once", async () => {
    const daemon = await memoryEngineBesideFile();
    const stored = readFileSync(sessionPath);
    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);
    refuseSessionFile("EACCES");
    const oneAttempt = [OVERWRITE_WARNING("EACCES"), EXPIRED_WARNING("EACCES")];
    await memoryTicks(daemon, 1);
    expect(told).toEqual(oneAttempt);

    const copy = join(tempDir, ".session.json.tmp.4711.1");
    writeFileSync(copy, stored);
    linkSync(copy, join(tempDir, "copy-link"));
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath || path === copy) throw ioError("EACCES");
      actualFs.unlinkSync(path);
    });
    expect(await memoryTicks(daemon, 5)).toBe(5);

    expect(told).toEqual([...oneAttempt, COPY_LINK_STAYS]);
    expect(readFileSync(copy).equals(stored)).toBe(true);
  });

  it("(e) after lock() the tick runs on: an expired file planted after the lock goes at the next tick, a live one stays byte-identical", async () => {
    const daemon = await memoryEngineBesideFile();
    const live = readFileSync(sessionPath);

    await daemon.lock();

    expect(await memoryTicks(daemon, 1)).toBe(1);
    expect(readFileSync(sessionPath).equals(live)).toBe(true);

    writeFileSync(sessionPath, sessionFile({ expires_at: Date.now() - 1_000 }));
    expect(await memoryTicks(daemon, 1)).toBe(1);

    expect(existsSync(sessionPath)).toBe(false);
    expect(daemon.getState()).toBe(VaultState.SEALED);
    expect(told).toEqual([]);
  });

  it("(e) a re-unlock that fails at its commit leaves the tick running: sealed, and an expired file goes at the next tick", async () => {
    const daemon = await memoryEngineBesideFile();
    vi.spyOn(SqliteStore.prototype, "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("disk I/O error");
    });

    await expectUnwritten(() => daemon.unlock(PASSWORD));
    expect(daemon.getState()).toBe(VaultState.SEALED);

    vi.setSystemTime(Date.now() + MAX_SESSION_TTL_MS + 1);
    expect(await memoryTicks(daemon, 1)).toBe(1);

    expect(existsSync(sessionPath)).toBe(false);
    expect(told).toEqual([]);
  });

  it("(e) after destroy() a further 60 s of timers call the session manager not at all", async () => {
    const daemon = await memoryEngineBesideFile();
    const manager = internals<{ sessionManager: SessionManager }>(daemon).sessionManager;
    const touched: (string | symbol)[] = [];
    useSessionManager(
      daemon,
      new Proxy(manager, {
        get: (target, property, receiver): unknown => {
          touched.push(property);
          return Reflect.get(target, property, receiver);
        },
      }),
    );
    await memoryTicks(daemon, 1);
    expect(touched.length).toBeGreaterThan(0);

    await daemon.destroy();
    touched.length = 0;
    await vi.advanceTimersByTimeAsync(60_000);

    expect(touched).toEqual([]);
  });

  it("(f) one erase at a time: the ticks while an erase runs start none", async () => {
    const daemon = await memoryEngineBesideFile();
    const manager = internals<{ sessionManager: SessionManager }>(daemon).sessionManager;
    const gate = deferred<undefined>();
    const erase = vi.spyOn(manager, "eraseSessionIf").mockImplementation(async () => {
      await gate.promise;
      return "kept";
    });

    await vi.advanceTimersByTimeAsync(3 * SESSION_CLEANUP_INTERVAL_MS);
    expect(erase).toHaveBeenCalledTimes(1);

    gate.resolve(undefined);
    await vi.advanceTimersByTimeAsync(SESSION_CLEANUP_INTERVAL_MS);
    expect(erase).toHaveBeenCalledTimes(2);
  });
});
