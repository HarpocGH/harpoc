import {
  existsSync,
  fchmodSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import type {
  MakeDirectoryOptions,
  PathLike,
  PathOrFileDescriptor,
  WriteFileOptions,
} from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { restrictWindowsAclToOwner } from "./owner-only.js";
import { NoneSessionKeyProtector, createSessionKeyProtector } from "./session-key-protector.js";
import { SessionManager, eraseFailureCode } from "./session-manager.js";
import type { SessionEraseTest } from "./session-manager.js";
import { ioError, storedForm } from "../__fixtures__/files.js";

vi.mock("./owner-only.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./owner-only.js")>();
  return { ...actual, restrictWindowsAclToOwner: vi.fn(actual.restrictWindowsAclToOwner) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    fchmodSync: vi.fn(actual.fchmodSync),
    mkdirSync: vi.fn(actual.mkdirSync),
    openSync: vi.fn(actual.openSync),
    renameSync: vi.fn(actual.renameSync),
    rmdirSync: vi.fn(actual.rmdirSync),
    unlinkSync: vi.fn(actual.unlinkSync),
    writeFileSync: vi.fn(actual.writeFileSync),
    writeSync: vi.fn(actual.writeSync),
  };
});

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    open: vi.fn(actual.open),
  };
});

const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");
const actualFsPromises =
  await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");

const SESSION_KEY = Buffer.from("harpoc-erase-row-session-key-material").toString("base64");
const OWN_ID = "01890000-0000-7000-8000-000000000001";
const FOREIGN_ID = "01890000-0000-7000-8000-00000000ffff";
const MARKER = "zq-foreign-text-marker";
const NO_KEYSTORE =
  'the session file was written with key_protection "none": no key store was found on this host';
const FILE_LINKED =
  "the session file has more than one link: unlinked without its overwrite; another link keeps its bytes";
const COPY_LINKED =
  "a temporary copy of the session file has more than one link: unlinked without its overwrite; another link keeps its bytes";
const FILE_LINK_STAYS =
  "the session file has more than one link and could not be unlinked: it was not overwritten, and its bytes stay at the path";
const COPY_LINK_STAYS =
  "a temporary copy of the session file has more than one link and could not be unlinked: it was not overwritten, and its bytes stay beside the session file";

const b64 = (text: string): string => Buffer.from(text).toString("base64");

function session(overrides: Partial<SessionFile> = {}): SessionFile {
  return {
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
  };
}

let tempDir: string;
let sessionPath: string;
let told: string[];
let manager: SessionManager;

function managerAt(path: string): SessionManager {
  return new SessionManager(path, {
    protector: new NoneSessionKeyProtector(),
    lockStaleMs: 200,
    onPermissionRepairFailure: (err) => told.push(err.message),
  });
}

function unlinkAttemptsAt(path: string): number {
  return vi.mocked(unlinkSync).mock.calls.filter(([p]) => p === path).length;
}

/** `mkdirSync` of the session lock's directory throws `code` for its next `times` calls. */
function refuseLockDir(code: string, times = Infinity): void {
  let left = times;
  vi.mocked(mkdirSync).mockImplementation(((path: PathLike, options?: MakeDirectoryOptions) => {
    if (path === `${sessionPath}.lock` && left > 0) {
      left -= 1;
      throw ioError(code);
    }
    return actualFs.mkdirSync(path, options);
  }) as typeof mkdirSync);
}

function lockDirAttempts(): number {
  return vi.mocked(mkdirSync).mock.calls.filter(([p]) => p === `${sessionPath}.lock`).length;
}

/** The first `openSync` of the session path runs `swap` before it opens; every call opens as node does. */
function swapBeforeFirstOpen(swap: () => void): void {
  let swapped = false;
  vi.mocked(openSync).mockImplementation((path, flags, mode) => {
    if (path === sessionPath && !swapped) {
      swapped = true;
      swap();
    }
    return actualFs.openSync(path, flags, mode);
  });
}

/** What a descriptor held open on `path` across `run` reads from the file's start, before and after it. */
async function readAcross<T>(
  path: string,
  run: () => Promise<T>,
): Promise<{ before: Buffer; after: Buffer; result: T }> {
  const fd = actualFs.openSync(path, "r");
  const read = (): Buffer => {
    const bytes = Buffer.alloc(actualFs.fstatSync(fd).size);
    actualFs.readSync(fd, bytes, 0, bytes.length, 0);
    return bytes;
  };
  try {
    const before = read();
    const result = await run();
    return { before, after: read(), result };
  } finally {
    actualFs.closeSync(fd);
  }
}

const expiredAt = (): number => Date.now() - 1_000;

const PLANT = {
  live: () => writeFileSync(sessionPath, JSON.stringify(session())),
  expired: () => writeFileSync(sessionPath, JSON.stringify(session({ expires_at: expiredAt() }))),
  "foreign id, expired": () =>
    writeFileSync(
      sessionPath,
      JSON.stringify(session({ session_id: FOREIGN_ID, expires_at: expiredAt() })),
    ),
  "not JSON": () => writeFileSync(sessionPath, "not-json{{{"),
  "a directory (unreadable)": () => mkdirSync(sessionPath),
} satisfies Record<string, () => void>;

const TESTS = {
  "{ expired: true }": { expired: true },
  "{ sessionIds: [own] }": { sessionIds: [OWN_ID] },
  "{ expired: true, sessionIds: [own] }": { expired: true, sessionIds: [OWN_ID] },
} satisfies Record<string, SessionEraseTest>;

const CONDITIONAL_ROWS: {
  stored: keyof typeof PLANT;
  test: keyof typeof TESTS;
  expected: "erased" | "kept";
}[] = [
  { stored: "live", test: "{ expired: true }", expected: "kept" },
  { stored: "live", test: "{ sessionIds: [own] }", expected: "erased" },
  { stored: "live", test: "{ expired: true, sessionIds: [own] }", expected: "kept" },
  { stored: "expired", test: "{ expired: true }", expected: "erased" },
  { stored: "expired", test: "{ sessionIds: [own] }", expected: "erased" },
  { stored: "expired", test: "{ expired: true, sessionIds: [own] }", expected: "erased" },
  { stored: "foreign id, expired", test: "{ expired: true }", expected: "erased" },
  { stored: "foreign id, expired", test: "{ sessionIds: [own] }", expected: "kept" },
  { stored: "foreign id, expired", test: "{ expired: true, sessionIds: [own] }", expected: "kept" },
  { stored: "not JSON", test: "{ expired: true }", expected: "kept" },
  { stored: "not JSON", test: "{ sessionIds: [own] }", expected: "kept" },
  { stored: "not JSON", test: "{ expired: true, sessionIds: [own] }", expected: "kept" },
  { stored: "a directory (unreadable)", test: "{ expired: true }", expected: "kept" },
  { stored: "a directory (unreadable)", test: "{ sessionIds: [own] }", expected: "kept" },
  {
    stored: "a directory (unreadable)",
    test: "{ expired: true, sessionIds: [own] }",
    expected: "kept",
  },
];

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "harpoc-erase-"));
  sessionPath = join(tempDir, "session.json");
  told = [];
  manager = managerAt(sessionPath);
});

afterEach(() => {
  vi.mocked(fchmodSync).mockReset();
  vi.mocked(mkdirSync).mockReset();
  vi.mocked(openSync).mockReset();
  vi.mocked(renameSync).mockReset();
  vi.mocked(rmdirSync).mockReset();
  vi.mocked(unlinkSync).mockReset();
  vi.mocked(writeFileSync).mockReset();
  vi.mocked(writeSync).mockReset();
  vi.mocked(open).mockReset();
  vi.mocked(restrictWindowsAclToOwner).mockReset();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("eraseSession tells what it did", () => {
  it("(a) a written session is erased: overwritten in place over its length, then unlinked", async () => {
    await manager.writeSession(session());

    const {
      before,
      after,
      result: outcome,
    } = await readAcross(sessionPath, () => manager.eraseSession());

    expect(outcome).toBe("erased");
    expect(existsSync(sessionPath)).toBe(false);
    expectAbsent(after.toString("utf8"), SESSION_KEY);
    expect(after.length).toBe(before.length);
    expect(after.equals(before)).toBe(false);
  });

  it("a session file with a second link is unlinked without its overwrite: the link byte-identical, the path gone, the seam told once", async () => {
    await manager.writeSession(session());
    const link = join(tempDir, "second-link");
    linkSync(sessionPath, link);
    const before = readFileSync(link);

    const outcome = await manager.eraseSession();

    expect(outcome).toBe("erased");
    expect(existsSync(sessionPath)).toBe(false);
    expect(readFileSync(link).equals(before)).toBe(true);
    expect(told).toEqual([FILE_LINKED]);
  });

  it("a session file with a second link whose unlink fails is told as not overwritten and still at the path: SESSION_FILE_ERROR, the link byte-identical, and the erase that unlinks it tells its unlink once", async () => {
    await manager.writeSession(session());
    const link = join(tempDir, "second-link");
    linkSync(sessionPath, link);
    const before = readFileSync(link);
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath) throw ioError("EACCES");
      actualFs.unlinkSync(path);
    });

    const err = await expectVaultError(() => manager.eraseSession(), ErrorCode.SESSION_FILE_ERROR);
    const toldAtFailure = [...told];
    vi.mocked(unlinkSync).mockImplementation(actualFs.unlinkSync);
    const outcome = await manager.eraseSession();

    expect(err.message).toBe("Session file error: Failed to erase session: EACCES");
    expect(toldAtFailure).toEqual([FILE_LINK_STAYS]);
    expect(outcome).toBe("erased");
    expect(told).toEqual([FILE_LINK_STAYS, FILE_LINKED]);
    expect(existsSync(sessionPath)).toBe(false);
    expect(readFileSync(link).equals(before)).toBe(true);
  });

  it("the overwrite writes a 200 KiB file 64 KiB at a time from a buffer of 64 KiB, and a descriptor held across the erase reads none of its key", async () => {
    const text = JSON.stringify(session());
    writeFileSync(sessionPath, text.repeat(Math.ceil(204_800 / text.length)).slice(0, 204_800));
    const pieces: [number, number, number][] = [];
    vi.mocked(writeSync).mockImplementation(((
      fd: number,
      buffer: Buffer,
      offset: number,
      size: number,
      position: number,
    ) => {
      pieces.push([buffer.length, size, position]);
      return actualFs.writeSync(fd, buffer, offset, size, position);
    }) as typeof writeSync);

    const {
      before,
      after,
      result: outcome,
    } = await readAcross(sessionPath, () => manager.eraseSession());

    expectAbsent(after.toString("utf8"), SESSION_KEY);
    expect(outcome).toBe("erased");
    expect(pieces).toEqual([
      [65_536, 65_536, 0],
      [65_536, 65_536, 65_536],
      [65_536, 65_536, 131_072],
      [65_536, 8_192, 196_608],
    ]);
    expect(before.length).toBe(204_800);
    expect(after.length).toBe(204_800);
  });

  it("(b) no file is absent", async () => {
    expect(await manager.eraseSession()).toBe("absent");
  });

  it("(c) a session path in a directory that does not exist is absent at once, no warning", async () => {
    const missing = managerAt(join(tempDir, "no-such-dir", "session.json"));
    const started = Date.now();

    const outcome = await missing.eraseSession();

    expect(Date.now() - started).toBeLessThan(1_000);
    expect(told).toEqual([]);
    expect(outcome).toBe("absent");
  });

  it.skipIf(process.platform === "win32")(
    "(d) a symbolic link at the path is unlinked, nothing written through it (POSIX: a link needs no privilege there)",
    async () => {
      const target = join(tempDir, "target");
      writeFileSync(target, "KEEP");
      symlinkSync(target, sessionPath);

      const outcome = await manager.eraseSession();

      expect(readFileSync(target, "utf8")).toBe("KEEP");
      expect(existsSync(sessionPath)).toBe(false);
      expect(outcome).toBe("erased");
    },
  );

  it("(e) an unlink that keeps failing EPERM is SESSION_FILE_ERROR naming the code, after five tries", async () => {
    await manager.writeSession(session());
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath) throw ioError("EPERM");
      actualFs.unlinkSync(path);
    });

    const err = await expectVaultError(() => manager.eraseSession(), ErrorCode.SESSION_FILE_ERROR);

    expect(err.message).toBe("Session file error: Failed to erase session: EPERM");
    expect(eraseFailureCode(err)).toBe("EPERM");
    expect(unlinkAttemptsAt(sessionPath)).toBe(5);
    expect(existsSync(sessionPath)).toBe(true);
  });

  it("(f) an unlink that fails EBUSY twice and then works is erased", async () => {
    await manager.writeSession(session());
    let refusals = 2;
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath && refusals > 0) {
        refusals -= 1;
        throw ioError("EBUSY");
      }
      actualFs.unlinkSync(path);
    });

    const outcome = await manager.eraseSession();

    expect(existsSync(sessionPath)).toBe(false);
    expect(outcome).toBe("erased");
    expect(unlinkAttemptsAt(sessionPath)).toBe(3);
  });

  it("(g) an overwrite that fails EIO is warned once and the file still unlinked", async () => {
    await manager.writeSession(session());
    vi.mocked(writeSync).mockImplementation(() => {
      throw ioError("EIO");
    });

    const outcome = await manager.eraseSession();

    expect(existsSync(sessionPath)).toBe(false);
    expect(told).toEqual(["failed to overwrite the session file before its erase (EIO)"]);
    expect(outcome).toBe("erased");
  });

  it("(s) the overwrite opens the file without truncating it: the size a descriptor held across the erase reads at the first write is the file's length", async () => {
    await manager.writeSession(session());
    const length = statSync(sessionPath).size;
    const held = actualFs.openSync(sessionPath, "r");
    let atFirstWrite: number | undefined;
    vi.mocked(writeSync).mockImplementationOnce(((
      fd: number,
      buffer: Buffer,
      offset: number,
      size: number,
      position: number,
    ) => {
      atFirstWrite = actualFs.fstatSync(held).size;
      return actualFs.writeSync(fd, buffer, offset, size, position);
    }) as typeof writeSync);

    let outcome: string;
    try {
      outcome = await manager.eraseSession();
    } finally {
      actualFs.closeSync(held);
    }

    expect(outcome).toBe("erased");
    expect(atFirstWrite).toBe(length);
  });

  it("(w) a file renamed over the path between the erase's lstat and its open is not written: its bytes as they were, the path unlinked, the seam told", async () => {
    await manager.writeSession(session());
    const victim = join(tempDir, "victim");
    writeFileSync(victim, "V".repeat(4_096));
    const before = readFileSync(victim);
    const staged = join(tempDir, "staged");
    linkSync(victim, staged);
    swapBeforeFirstOpen(() => actualFs.renameSync(staged, sessionPath));

    const outcome = await manager.eraseSession();

    expect(outcome).toBe("erased");
    expect(readFileSync(victim).equals(before)).toBe(true);
    expect(existsSync(sessionPath)).toBe(false);
    expect(told).toEqual(["the session file changed before its overwrite"]);
  });

  it.skipIf(process.platform === "win32")(
    "(x) a symbolic link swapped in between the erase's lstat and its open is not followed: the open refused ELOOP, its target's bytes as they were, the link unlinked (POSIX: a link needs no privilege there)",
    async () => {
      await manager.writeSession(session());
      const target = join(tempDir, "target");
      writeFileSync(target, "KEEP");
      swapBeforeFirstOpen(() => {
        actualFs.unlinkSync(sessionPath);
        actualFs.symlinkSync(target, sessionPath);
      });

      const outcome = await manager.eraseSession();

      expect(outcome).toBe("erased");
      expect(readFileSync(target, "utf8")).toBe("KEEP");
      let thrown: unknown;
      try {
        lstatSync(sessionPath);
      } catch (err) {
        thrown = err;
      }
      expect((thrown as NodeJS.ErrnoException | undefined)?.code).toBe("ENOENT");
      expect(told).toEqual(["failed to overwrite the session file before its erase (ELOOP)"]);
    },
  );

  it("a directory at the session path is no file: its unlink fails and is thrown, the directory left", async () => {
    mkdirSync(sessionPath);

    const err = await expectVaultError(() => manager.eraseSession(), ErrorCode.SESSION_FILE_ERROR);

    expect(err.message).toMatch(/^Session file error: Failed to erase session: (EPERM|EISDIR)$/);
    expect(statSync(sessionPath).isDirectory()).toBe(true);
  });

  it("an unlink failure without a listed code reads unknown error and carries no code", async () => {
    await manager.writeSession(session());
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath) throw Object.assign(new Error(MARKER), { code: MARKER });
      actualFs.unlinkSync(path);
    });

    const err = await expectVaultError(() => manager.eraseSession(), ErrorCode.SESSION_FILE_ERROR);

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("Session file error: Failed to erase session: unknown error");
    expect(eraseFailureCode(err)).toBeUndefined();
    expect(unlinkAttemptsAt(sessionPath)).toBe(1);
  });
});

describe("eraseSessionIf erases only where every condition holds", () => {
  it.each(CONDITIONAL_ROWS)(
    "$stored under $test: $expected",
    async ({ stored, test, expected }) => {
      PLANT[stored]();
      const before = storedForm(sessionPath);

      const outcome = await manager.eraseSessionIf(TESTS[test]);

      expect(outcome).toBe(expected);
      expect(storedForm(sessionPath)).toBe(expected === "kept" ? before : null);
    },
  );

  it.each(Object.keys(TESTS) as (keyof typeof TESTS)[])(
    "no file under %s: absent",
    async (test) => {
      expect(await manager.eraseSessionIf(TESTS[test])).toBe("absent");
    },
  );

  it("(h) an absent and a kept file never take the session lock", async () => {
    vi.mocked(mkdirSync).mockClear();
    const absent = await manager.eraseSessionIf({ expired: true });
    PLANT.live();
    const kept = await manager.eraseSessionIf({ expired: true });

    expect([absent, kept]).toEqual(["absent", "kept"]);
    expect(vi.mocked(mkdirSync)).toHaveBeenCalledTimes(0);
  });

  it("(i) a live session written between the two reads is kept, byte-identical", async () => {
    PLANT.expired();
    let live: Buffer | undefined;
    vi.mocked(open).mockImplementationOnce(async (...args: Parameters<typeof open>) => {
      const handle = await actualFsPromises.open(...args);
      const close = handle.close.bind(handle);
      handle.close = async () => {
        await close();
        await managerAt(sessionPath).writeSession(session({ session_id: FOREIGN_ID }));
        live = readFileSync(sessionPath);
      };
      return handle;
    });

    const outcome = await manager.eraseSessionIf({ expired: true });

    expect(live).toBeDefined();
    expect(readFileSync(sessionPath).equals(live as Buffer)).toBe(true);
    expect(outcome).toBe("kept");
  });

  it("(j) a lock held past the bound keeps an expired file, the seam told once", async () => {
    PLANT.expired();
    const before = storedForm(sessionPath);
    const lockPath = `${sessionPath}.lock`;
    mkdirSync(lockPath);
    const renew = setInterval(() => {
      const now = new Date();
      utimesSync(lockPath, now, now);
    }, 50);

    let outcome: string;
    try {
      outcome = await manager.eraseSessionIf({ expired: true });
    } finally {
      clearInterval(renew);
    }

    expect(storedForm(sessionPath)).toBe(before);
    expect(told).toEqual([`keeping the session file: the session lock at ${lockPath} is held`]);
    expect(outcome).toBe("kept");
  });

  it("an expired session file with a second link is erased without its overwrite: the link byte-identical, the path gone, the seam told once", async () => {
    PLANT.expired();
    const link = join(tempDir, "second-link");
    linkSync(sessionPath, link);
    const before = readFileSync(link);

    const outcome = await manager.eraseSessionIf({ expired: true });

    expect(outcome).toBe("erased");
    expect(existsSync(sessionPath)).toBe(false);
    expect(readFileSync(link).equals(before)).toBe(true);
    expect(told).toEqual([FILE_LINKED]);
  });

  it.skipIf(process.platform === "win32")(
    "(t) a symbolic link at the path to an expired session elsewhere is judged through the link and unlinked unopened, its target's bytes unchanged (POSIX: a link needs no privilege there)",
    async () => {
      const target = join(tempDir, "target");
      writeFileSync(target, JSON.stringify(session({ expires_at: expiredAt() })));
      const before = readFileSync(target);
      symlinkSync(target, sessionPath);

      const outcome = await manager.eraseSessionIf({ expired: true });

      expect(outcome).toBe("erased");
      expect(existsSync(sessionPath)).toBe(false);
      expect(readFileSync(target).equals(before)).toBe(true);
    },
  );

  it("a lock that cannot be taken keeps an expired file, the seam told its code once", async () => {
    PLANT.expired();
    const before = storedForm(sessionPath);
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    const outcome = await manager.eraseSessionIf({ expired: true });

    expect(storedForm(sessionPath)).toBe(before);
    expect(told).toEqual([
      `keeping the session file: the session lock at ${sessionPath}.lock could not be taken (EACCES)`,
    ]);
    expect(outcome).toBe("kept");
  });

  it.each(["EACCES", "EPERM", "EROFS", "ENOENT", "ENOTDIR"])(
    "(u) an expired file whose lock directory cannot be made (%s) is kept at once: one attempt, the seam told its code once",
    async (code) => {
      PLANT.expired();
      const before = storedForm(sessionPath);
      refuseLockDir(code);

      const outcome = await manager.eraseSessionIf({ expired: true });

      expect(outcome).toBe("kept");
      expect(storedForm(sessionPath)).toBe(before);
      expect(told).toEqual([
        `keeping the session file: the session lock at ${sessionPath}.lock could not be taken (${code})`,
      ]);
      expect(lockDirAttempts()).toBe(1);
    },
  );

  it("(u) an expired file whose lock directory fails for want of a resource (EMFILE) is polled to the bound, then kept", async () => {
    PLANT.expired();
    const before = storedForm(sessionPath);
    refuseLockDir("EMFILE");

    const outcome = await manager.eraseSessionIf({ expired: true });

    expect(outcome).toBe("kept");
    expect(storedForm(sessionPath)).toBe(before);
    expect(told).toEqual([
      `keeping the session file: the session lock at ${sessionPath}.lock could not be taken (EMFILE)`,
    ]);
    expect(lockDirAttempts()).toBeGreaterThan(1);
  });

  const LIVE_ERASES: [string, SessionEraseTest][] = [
    ["{ sessionIds: [own] }", { sessionIds: [OWN_ID] }],
    ["{}", {}],
  ];

  it.each(LIVE_ERASES)(
    "(u) a live file's erase under %s whose lock directory cannot be made (EACCES) polls to the bound before it keeps the file",
    async (_, test) => {
      PLANT.live();
      const before = storedForm(sessionPath);
      refuseLockDir("EACCES");

      const outcome = await manager.eraseSessionIf(test);

      expect(outcome).toBe("kept");
      expect(lockDirAttempts()).toBeGreaterThan(1);
      expect(storedForm(sessionPath)).toBe(before);
    },
  );

  it.each(LIVE_ERASES)(
    "(u) a live file's erase under %s whose lock directory is refused EPERM twice and then made erases the file",
    async (_, test) => {
      PLANT.live();
      refuseLockDir("EPERM", 2);

      const outcome = await manager.eraseSessionIf(test);

      expect(outcome).toBe("erased");
      expect(existsSync(sessionPath)).toBe(false);
      expect(told).toEqual([]);
    },
  );

  it("(u) an expired file's erase whose lock directory is made but whose owner file cannot be written (ENOENT), twice and then written, waits for the lock and erases the file", async () => {
    PLANT.expired();
    const ownerPath = join(`${sessionPath}.lock`, "owner");
    let left = 2;
    vi.mocked(writeFileSync).mockImplementation(((
      file: PathOrFileDescriptor,
      data: string | NodeJS.ArrayBufferView,
      options?: WriteFileOptions,
    ) => {
      if (file === ownerPath && left > 0) {
        left -= 1;
        throw ioError("ENOENT");
      }
      actualFs.writeFileSync(file, data, options);
    }) as typeof writeFileSync);

    const outcome = await manager.eraseSessionIf({ expired: true });

    expect(outcome).toBe("erased");
    expect(existsSync(sessionPath)).toBe(false);
    expect(told).toEqual([]);
  });

  const UNREADABLE_PLANTS: [string, () => void, string][] = [
    ["a directory at the path", () => mkdirSync(sessionPath), "EISDIR"],
    [
      "an expired file whose open is refused EACCES",
      () => {
        PLANT.expired();
        vi.mocked(open).mockImplementation(async (...args: Parameters<typeof open>) =>
          args[0] === sessionPath
            ? Promise.reject(ioError("EACCES"))
            : actualFsPromises.open(...args),
        );
      },
      "EACCES",
    ],
  ];

  it.each(UNREADABLE_PLANTS)(
    "(y) under { tellUnreadable: true }, %s is kept and told its code once; without the option nothing is told",
    async (_, plant, code) => {
      plant();

      expect(await manager.eraseSessionIf({ expired: true }, { tellUnreadable: true })).toBe(
        "kept",
      );
      expect(told).toEqual([`keeping the session file: it could not be read (${code})`]);

      told.length = 0;
      expect(await manager.eraseSessionIf({ expired: true })).toBe("kept");
      expect(told).toEqual([]);
    },
  );

  it("an unlink that keeps failing is SESSION_FILE_ERROR naming the code", async () => {
    PLANT.expired();
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath) throw ioError("EPERM");
      actualFs.unlinkSync(path);
    });

    const err = await expectVaultError(
      () => manager.eraseSessionIf({ expired: true }),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(err.message).toBe("Session file error: Failed to erase session: EPERM");
    expect(eraseFailureCode(err)).toBe("EPERM");
  });
});

describe("a write's leftover temporary copy", () => {
  const OPERATIONS: [string, (m: SessionManager) => Promise<unknown>][] = [
    ["writeSession", (m) => m.writeSession(session())],
    ["extendSession", (m) => m.extendSession(60_000, true)],
    ["eraseSession", (m) => m.eraseSession()],
  ];

  it.each(OPERATIONS)(
    "(k) is overwritten and gone after %s takes the session lock",
    async (_, operation) => {
      await manager.writeSession(session({ expires_at: Date.now() + 5_000 }));
      const copy = join(tempDir, ".session.json.tmp.999.0");
      writeFileSync(copy, JSON.stringify(session()));

      const { before, after } = await readAcross(copy, () => operation(manager));

      expect(existsSync(copy)).toBe(false);
      expectAbsent(after.toString("utf8"), SESSION_KEY);
      expect(after.length).toBe(before.length);
    },
  );

  it.each(OPERATIONS)(
    "with a second link is unlinked without its overwrite after %s takes the session lock: the link byte-identical, the seam told once",
    async (_, operation) => {
      await manager.writeSession(session({ expires_at: Date.now() + 5_000 }));
      const copy = join(tempDir, ".session.json.tmp.999.0");
      writeFileSync(copy, JSON.stringify(session()));
      const link = join(tempDir, "copy-link");
      linkSync(copy, link);
      const before = readFileSync(link);

      await operation(manager);

      expect(existsSync(copy)).toBe(false);
      expect(readFileSync(link).equals(before)).toBe(true);
      expect(told).toEqual([COPY_LINKED]);
    },
  );

  it("with a second link whose unlink fails is told by that sweep as not overwritten and still there, and the sweep that unlinks it tells its unlink once: the link byte-identical", async () => {
    const copy = join(tempDir, ".session.json.tmp.999.0");
    writeFileSync(copy, JSON.stringify(session()));
    const link = join(tempDir, "copy-link");
    linkSync(copy, link);
    const before = readFileSync(link);
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === copy) throw ioError("EBUSY");
      actualFs.unlinkSync(path);
    });

    await manager.writeSession(session());
    const toldAtFailure = [...told];
    const stayed = existsSync(copy);
    vi.mocked(unlinkSync).mockImplementation(actualFs.unlinkSync);
    await manager.writeSession(session());

    expect(toldAtFailure).toEqual([COPY_LINK_STAYS]);
    expect(stayed).toBe(true);
    expect(told).toEqual([COPY_LINK_STAYS, COPY_LINKED]);
    expect(existsSync(copy)).toBe(false);
    expect(readFileSync(link).equals(before)).toBe(true);
  });

  it("with a second link that stays through two sweeps is told once, and once more where a copy at that name stays after an unlink", async () => {
    const copy = join(tempDir, ".session.json.tmp.999.0");
    const plant = (link: string): void => {
      writeFileSync(copy, JSON.stringify(session()));
      linkSync(copy, join(tempDir, link));
    };
    const refuseUnlink = (): void => {
      vi.mocked(unlinkSync).mockImplementation((path) => {
        if (path === copy) throw ioError("EBUSY");
        actualFs.unlinkSync(path);
      });
    };
    plant("copy-link");
    refuseUnlink();

    await manager.writeSession(session());
    await manager.writeSession(session());
    const attempts = unlinkAttemptsAt(copy);
    const toldWhileItStays = [...told];
    vi.mocked(unlinkSync).mockImplementation(actualFs.unlinkSync);
    await manager.writeSession(session());
    plant("later-link");
    refuseUnlink();
    await manager.writeSession(session());

    expect(attempts).toBe(2);
    expect(toldWhileItStays).toEqual([COPY_LINK_STAYS]);
    expect(told).toEqual([COPY_LINK_STAYS, COPY_LINKED, COPY_LINK_STAYS]);
  });

  it.each(["ENOENT", "ENOTDIR"])(
    "with a second link whose unlink finds it gone (%s) tells nothing",
    async (code) => {
      const copy = join(tempDir, ".session.json.tmp.999.0");
      writeFileSync(copy, JSON.stringify(session()));
      linkSync(copy, join(tempDir, "copy-link"));
      vi.mocked(unlinkSync).mockImplementation((path) => {
        if (path === copy) throw ioError(code);
        actualFs.unlinkSync(path);
      });

      await manager.writeSession(session());

      expect(unlinkAttemptsAt(copy)).toBe(1);
      expect(told).toEqual([]);
    },
  );

  it.each(OPERATIONS)(
    "(m) of another session path in the same directory stays through %s of this path, which takes its own",
    async (_, operation) => {
      const other = managerAt(join(tempDir, "other.session.json"));
      await other.writeSession(session({ expires_at: Date.now() + 5_000 }));
      const foreign = join(tempDir, ".session.json.tmp.4242.7");
      writeFileSync(foreign, JSON.stringify(session()));
      const foreignBefore = readFileSync(foreign);
      const own = join(tempDir, ".other.session.json.tmp.999.0");
      writeFileSync(own, JSON.stringify(session()));

      await operation(other);

      expect(existsSync(own)).toBe(false);
      expect(existsSync(foreign)).toBe(true);
      expect(readFileSync(foreign).equals(foreignBefore)).toBe(true);
    },
  );

  it("(n) a copy a failed write of this path could not remove is this path's: another path's lock holder leaves it, this path's next one takes it", async () => {
    const other = managerAt(join(tempDir, "other.session.json"));
    const copies = (): string[] => readdirSync(tempDir).filter((entry) => entry.includes(".tmp."));
    vi.mocked(renameSync).mockImplementation((from, to) => {
      if (basename(String(from)).includes(".tmp.")) throw ioError("EIO");
      actualFs.renameSync(from, to);
    });
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (basename(String(path)).includes(".tmp.")) throw ioError("EBUSY");
      actualFs.unlinkSync(path);
    });
    await expectVaultError(() => other.writeSession(session()), ErrorCode.SESSION_FILE_ERROR);
    vi.mocked(renameSync).mockImplementation(actualFs.renameSync);
    vi.mocked(unlinkSync).mockImplementation(actualFs.unlinkSync);
    const left = copies();
    expect(left).toHaveLength(1);

    await manager.writeSession(session());
    expect(copies()).toEqual(left);

    await other.writeSession(session());
    expect(copies()).toEqual([]);
  });

  const ERASES: [string, (m: SessionManager) => Promise<unknown>][] = [
    ["eraseSession()", (m) => m.eraseSession()],
    ["eraseSessionIf({ expired: true })", (m) => m.eraseSessionIf({ expired: true })],
  ];

  it.each(ERASES)(
    "(o) beside no session file: %s answers absent, the copy overwritten and gone, the lock released",
    async (_, erase) => {
      const copy = join(tempDir, ".session.json.tmp.999.0");
      writeFileSync(copy, JSON.stringify(session()));

      const { before, after, result: outcome } = await readAcross(copy, () => erase(manager));

      expect(existsSync(copy)).toBe(false);
      expectAbsent(after.toString("utf8"), SESSION_KEY);
      expect(after.length).toBe(before.length);
      expect(outcome).toBe("absent");
      expect(existsSync(sessionPath)).toBe(false);
      expect(existsSync(`${sessionPath}.lock`)).toBe(false);
    },
  );

  it.each(ERASES)(
    "(p) beside no session file and only another path's copy: %s answers absent and never takes the session lock",
    async (_, erase) => {
      const foreign = join(tempDir, ".other.session.json.tmp.999.0");
      writeFileSync(foreign, JSON.stringify(session()));
      const before = readFileSync(foreign);
      vi.mocked(mkdirSync).mockClear();

      const outcome = await erase(manager);

      expect(vi.mocked(mkdirSync)).toHaveBeenCalledTimes(0);
      expect(readFileSync(foreign).equals(before)).toBe(true);
      expect(told).toEqual([]);
      expect(outcome).toBe("absent");
    },
  );

  it.each(ERASES)(
    "(v) beside no session file and a directory of the copies' name: %s answers absent and never takes the session lock, the directory left",
    async (_, erase) => {
      const copyDir = join(tempDir, ".session.json.tmp.999.0");
      mkdirSync(copyDir);
      vi.mocked(mkdirSync).mockClear();

      const outcome = await erase(manager);

      expect(outcome).toBe("absent");
      expect(vi.mocked(mkdirSync)).toHaveBeenCalledTimes(0);
      expect(told).toEqual([]);
      expect(statSync(copyDir).isDirectory()).toBe(true);
    },
  );

  it("(r) a lock taken for a copy alone erases no session file: an expired one written after the first read is kept, byte-identical, the copy gone", async () => {
    const copy = join(tempDir, ".session.json.tmp.999.0");
    writeFileSync(copy, JSON.stringify(session()));
    let written: Buffer | undefined;
    vi.mocked(open).mockImplementationOnce(async (...args: Parameters<typeof open>) => {
      try {
        return await actualFsPromises.open(...args);
      } finally {
        PLANT.expired();
        written = readFileSync(sessionPath);
      }
    });

    const outcome = await manager.eraseSessionIf({ expired: true });

    expect(written).toBeDefined();
    expect(readFileSync(sessionPath).equals(written as Buffer)).toBe(true);
    expect(existsSync(copy)).toBe(false);
    expect(outcome).toBe("kept");
  });

  const UNTAKEN: [string, (m: SessionManager) => Promise<unknown>, string][] = [
    [
      "eraseSession() goes on unlocked",
      (m) => m.eraseSession(),
      "proceeding without the session lock at <lock> (EACCES)",
    ],
    [
      "eraseSessionIf({ expired: true }) does not run",
      (m) => m.eraseSessionIf({ expired: true }),
      "keeping the session file: the session lock at <lock> could not be taken (EACCES)",
    ],
  ];

  it.each(UNTAKEN)(
    "(q) a lock that cannot be taken beside a copy and no session file: %s, the seam told once, absent, the copy as it was",
    async (_, erase, warning) => {
      const copy = join(tempDir, ".session.json.tmp.999.0");
      writeFileSync(copy, JSON.stringify(session()));
      const before = readFileSync(copy);
      vi.mocked(mkdirSync).mockImplementation(() => {
        throw ioError("EACCES");
      });

      const outcome = await erase(manager);

      expect(told).toEqual([warning.replace("<lock>", `${sessionPath}.lock`)]);
      expect(readFileSync(copy).equals(before)).toBe(true);
      expect(outcome).toBe("absent");
    },
  );
});

describe("(l) a warning callback that throws fails nothing", () => {
  let throwing: SessionManager;
  const lockPath = (): string => `${sessionPath}.lock`;

  beforeEach(() => {
    throwing = new SessionManager(sessionPath, {
      protector: new NoneSessionKeyProtector(),
      lockStaleMs: 200,
      onPermissionRepairFailure: (err) => {
        told.push(err.message);
        throw new Error(MARKER);
      },
    });
  });

  it("the fchmod's warning (POSIX branch): the write stands", async () => {
    vi.mocked(fchmodSync).mockImplementationOnce(() => {
      throw ioError("EPERM");
    });
    const platform = process.platform;
    Object.defineProperty(process, "platform", { value: "linux", configurable: true });
    try {
      await throwing.writeSession(session());
    } finally {
      Object.defineProperty(process, "platform", { value: platform, configurable: true });
    }

    expect(told).toEqual(["failed to restrict session file permissions to owner-only (EPERM)"]);
    expect(await throwing.readSession()).not.toBeNull();
  });

  it("the access-list step's warning (win32 branch): the write stands", async () => {
    vi.mocked(restrictWindowsAclToOwner).mockImplementationOnce(() => {
      throw ioError("EACCES");
    });
    const platform = process.platform;
    Object.defineProperty(process, "platform", { value: "win32", configurable: true });
    try {
      await throwing.writeSession(session());
    } finally {
      Object.defineProperty(process, "platform", { value: platform, configurable: true });
    }

    expect(told).toEqual(["failed to restrict session file permissions to owner-only (EACCES)"]);
    expect(await throwing.readSession()).not.toBeNull();
  });

  it("the skipped slide's warning: the stored file comes back", async () => {
    await throwing.writeSession(session({ expires_at: Date.now() + 5_000 }));
    const before = readFileSync(sessionPath, "utf8");
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    const result = await throwing.extendSession(60_000, true);

    expect(told).toEqual([
      `skipping the session slide: the session lock at ${lockPath()} could not be taken (EACCES)`,
    ]);
    expect(result).toEqual(JSON.parse(before));
  });

  it("the unlocked erase's warning: the file is erased", async () => {
    await throwing.writeSession(session());
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    const outcome = await throwing.eraseSession();

    expect(told).toEqual([`proceeding without the session lock at ${lockPath()} (EACCES)`]);
    expect(existsSync(sessionPath)).toBe(false);
    expect(outcome).toBe("erased");
  });

  it("the release's warning: the write stands", async () => {
    vi.mocked(rmdirSync).mockImplementationOnce(() => {
      throw ioError("EACCES");
    });

    await throwing.writeSession(session());

    expect(told).toEqual([`the session lock at ${lockPath()} could not be released (EACCES)`]);
    expect(await throwing.readSession()).not.toBeNull();
  });

  it("the no-key-store line: the write stands", async () => {
    const fallback = new SessionManager(sessionPath, {
      protector: createSessionKeyProtector("linux", {}, () => false),
      lockStaleMs: 200,
      onPermissionRepairFailure: (err) => {
        told.push(err.message);
        throw new Error(MARKER);
      },
    });

    await expect(fallback.writeSession(session())).resolves.toBeUndefined();

    expect(existsSync(sessionPath)).toBe(true);
    expect(told).toEqual([NO_KEYSTORE]);
  });

  it("the overwrite's warning: the file is still erased", async () => {
    await throwing.writeSession(session());
    vi.mocked(writeSync).mockImplementation(() => {
      throw ioError("EIO");
    });

    const outcome = await throwing.eraseSession();

    expect(told).toEqual(["failed to overwrite the session file before its erase (EIO)"]);
    expect(existsSync(sessionPath)).toBe(false);
    expect(outcome).toBe("erased");
  });

  it("the kept file's warning: the file is kept", async () => {
    PLANT.expired();
    const before = storedForm(sessionPath);
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    const outcome = await throwing.eraseSessionIf({ expired: true });

    expect(told).toEqual([
      `keeping the session file: the session lock at ${lockPath()} could not be taken (EACCES)`,
    ]);
    expect(storedForm(sessionPath)).toBe(before);
    expect(outcome).toBe("kept");
  });
});
