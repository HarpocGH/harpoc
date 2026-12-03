import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { SessionManager } from "./session-manager.js";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    mkdirSync: vi.fn(actual.mkdirSync),
    statSync: vi.fn(actual.statSync),
    rmdirSync: vi.fn(actual.rmdirSync),
    renameSync: vi.fn(actual.renameSync),
    unlinkSync: vi.fn(actual.unlinkSync),
  };
});

// Captured before any vi.useFakeTimers(): the real-clock case below must be
// able to poll while the fake clock stands still, and vi.waitFor cannot serve
// — it advances fake timers between its own polls, which would drive the very
// setTimeout the product must be proven not to use.
const realSetTimeout: typeof setTimeout = setTimeout;
const realDateNow: typeof Date.now = Date.now;

async function waitOnRealClock(done: () => boolean, budgetMs = 5_000): Promise<void> {
  const deadline = realDateNow() + budgetMs;
  while (!done() && realDateNow() < deadline) {
    await new Promise<void>((resolve) => realSetTimeout(resolve, 10));
  }
}

function ioError(code: string): NodeJS.ErrnoException {
  const err = new Error(`${code}: injected`) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

const HELPER_TEXT = "helper-text-marker-3f9c";
const MARKER = "zq-foreign-text-marker";

function markerErrors(): Error[] {
  return [
    new Error(MARKER),
    Object.assign(new Error(MARKER), { code: MARKER }),
    Object.assign(new Error(MARKER), { code: "EACCES" }),
  ];
}

function markedError(syscall: string): NodeJS.ErrnoException {
  const err = new Error(
    `EACCES: permission denied, ${syscall} '${HELPER_TEXT}'`,
  ) as NodeJS.ErrnoException;
  err.code = "EACCES";
  return err;
}

let tempDir: string;
let sessionPath: string;
let lockPath: string;

// Unlike the slide and wipe suites, these cases read the written file back
// through sessionFileSchema, so every wrapped-key placeholder must be base64.
const b64 = (text: string): string => Buffer.from(text).toString("base64");

const sessionExpiringSoon = (): SessionFile =>
  SessionManager.createSessionData(
    "01890000-0000-7000-8000-000000000000",
    "vault-1",
    Buffer.from(new Uint8Array(32).fill(7)).toString("base64"),
    b64("a"),
    b64("b"),
    b64("c"),
    b64("d"),
    b64("e"),
    b64("f"),
    b64("g"),
    b64("h"),
    b64("i"),
    5_000, // live, but far enough from a 60 s slide to exceed the 1 s write threshold
  );

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "harpoc-lock-"));
  sessionPath = join(tempDir, "session.json");
  lockPath = `${sessionPath}.lock`;
});

afterEach(() => {
  vi.mocked(mkdirSync).mockReset();
  vi.mocked(statSync).mockReset();
  vi.mocked(rmdirSync).mockReset();
  vi.mocked(renameSync).mockReset();
  vi.mocked(unlinkSync).mockReset();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("session.json.lock", () => {
  it("a held lock makes the slide skip: nothing written, the stored file returned unchanged", async () => {
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(sessionExpiringSoon());
    const before = readFileSync(sessionPath, "utf8");
    mkdirSync(lockPath);

    const result = await manager.extendSession(60_000, true);

    expect(result).toEqual(JSON.parse(before));
    expect(readFileSync(sessionPath, "utf8")).toBe(before);
    expect(existsSync(lockPath)).toBe(true);
  });

  it("a stale lock is reclaimed: the slide writes and releases", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 200 });
    await manager.writeSession(sessionExpiringSoon());
    const before = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    mkdirSync(lockPath);
    const stale = new Date(Date.now() - 1_000);
    utimesSync(lockPath, stale, stale);

    const result = await manager.extendSession(60_000, true);

    expect(result?.expires_at).toBeGreaterThan(before.expires_at);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("a fresh held lock makes the erase wait for the stale bound, then proceed", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 200 });
    await manager.writeSession(sessionExpiringSoon());
    mkdirSync(lockPath);
    const started = Date.now();

    await manager.eraseSession();

    expect(Date.now() - started).toBeGreaterThanOrEqual(200);
    expect(existsSync(sessionPath)).toBe(false);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("the fresh write waits too: the file lands once the lock is released", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 5_000 });
    mkdirSync(lockPath);
    vi.mocked(mkdirSync).mockClear();

    const settled = { done: false };
    const write = manager.writeSession(sessionExpiringSoon()).then(() => {
      settled.done = true;
    });
    // The product's own retries are the event: the first attempt and two
    // polls refused by the held lock, then the write must still be waiting.
    await vi.waitFor(
      () => {
        expect(
          vi.mocked(mkdirSync).mock.calls.filter(([p]) => p === lockPath).length,
        ).toBeGreaterThanOrEqual(3);
      },
      { interval: 5 },
    );
    expect(settled.done).toBe(false);
    expect(existsSync(sessionPath)).toBe(false);

    rmdirSync(lockPath);
    await write;

    expect(existsSync(sessionPath)).toBe(true);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("every path releases the lock", async () => {
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(sessionExpiringSoon());
    expect(existsSync(lockPath)).toBe(false);
    await manager.extendSession(60_000, true);
    expect(existsSync(lockPath)).toBe(false);
    await manager.eraseSession();
    expect(readdirSync(tempDir)).toEqual([]);
  });

  it("the wait poll runs on the real clock: an erase settles under fake timers", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 200 });
    await manager.writeSession(sessionExpiringSoon());
    mkdirSync(lockPath);
    const started = realDateNow();
    vi.useFakeTimers();
    try {
      const settled = { done: false };
      const erase = manager.eraseSession().then(() => {
        settled.done = true;
      });

      await waitOnRealClock(() => settled.done);

      expect(settled.done).toBe(true);
      await erase;
      expect(realDateNow() - started).toBeGreaterThanOrEqual(200);
      expect(existsSync(sessionPath)).toBe(false);
      // The foreign lock is never reclaimed: isLockStale keeps the fakeable
      // clock (the module captures the real one for the poll only), so the erase takes
      // the documented proceed-unlocked path out of the bounded wait.
      expect(existsSync(lockPath)).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a non-EEXIST mkdir errno proceeds unlocked and is reported through the seam", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      lockStaleMs: 50,
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    await manager.eraseSession();

    expect(existsSync(sessionPath)).toBe(false);
    expect(existsSync(lockPath)).toBe(false);
    const lockFailures = failures.filter((err) => err.message.includes("EACCES"));
    expect(lockFailures).toHaveLength(1);
    expect(lockFailures[0]?.message).toContain("session lock");
  });

  it("a non-EEXIST mkdir errno on the slide path is reported through the seam and the slide skipped", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      lockStaleMs: 200,
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    const before = readFileSync(sessionPath, "utf8");
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    const result = await manager.extendSession(60_000, true);

    // The slide stays expendable: the stored file comes back, nothing written.
    expect(result).toEqual(JSON.parse(before));
    expect(readFileSync(sessionPath, "utf8")).toBe(before);
    const lockFailures = failures.filter((err) => err.message.includes("EACCES"));
    expect(lockFailures).toHaveLength(1);
    expect(lockFailures[0]?.message).toContain("session lock");
    expect(lockFailures[0]?.message).toContain("skipping the session slide");
  });

  it("control: plain EEXIST contention on the slide path reports nothing", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      lockStaleMs: 5_000,
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    mkdirSync(lockPath);

    await manager.extendSession(60_000, true);

    expect(failures).toEqual([]);
  });

  it("a lock released between the mkdir and the stat is acquired on the retry", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 5_000 });
    await manager.writeSession(sessionExpiringSoon());
    const before = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    mkdirSync(lockPath);
    // The holder releases exactly between our mkdir and our stat.
    vi.mocked(statSync).mockImplementationOnce((target) => {
      rmdirSync(target);
      throw ioError("ENOENT");
    });

    const result = await manager.extendSession(60_000, true);

    expect(result?.expires_at).toBeGreaterThan(before.expires_at);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("a contended slide over a missing session file writes nothing and reports no session", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 200 });
    mkdirSync(lockPath);

    const result = await manager.extendSession(60_000, true);

    expect(result).toBeNull();
    expect(existsSync(sessionPath)).toBe(false);
    expect(existsSync(lockPath)).toBe(true);
  });

  it("the lock directory carries the holder's nonce while held, and nothing after release", async () => {
    const manager = new SessionManager(sessionPath);
    let ownerWhileHeld: string | undefined;
    await manager.writeSession(sessionExpiringSoon());
    await (
      manager as unknown as {
        withSessionLock: (lock: { mode: "wait" }, body: () => Promise<void>) => Promise<void>;
      }
    ).withSessionLock({ mode: "wait" }, async () => {
      ownerWhileHeld = readFileSync(join(lockPath, "owner"), "utf8");
    });

    expect(ownerWhileHeld).toMatch(/^[0-9a-f-]{36}$/);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("a lock directory that does not carry the holder's nonce survives the holder's release", async () => {
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(sessionExpiringSoon());
    await (
      manager as unknown as {
        withSessionLock: (lock: { mode: "wait" }, body: () => Promise<void>) => Promise<void>;
      }
    ).withSessionLock({ mode: "wait" }, async () => {
      // Another process reclaimed this lock as stale and now holds a fresh one.
      rmSync(lockPath, { recursive: true, force: true });
      mkdirSync(lockPath);
    });

    expect(existsSync(lockPath)).toBe(true);
  });

  it("a non-ENOENT errno on release reaches the seam and is never thrown", async () => {
    const reported: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      onPermissionRepairFailure: (error) => {
        reported.push(error);
      },
    });
    vi.mocked(rmdirSync).mockImplementationOnce(() => {
      throw ioError("EACCES");
    });

    await manager.writeSession(sessionExpiringSoon());

    expect(reported.map((e) => e.message)).toEqual([
      expect.stringContaining(`the session lock at ${lockPath} could not be released (EACCES`),
    ]);
    expect(existsSync(sessionPath)).toBe(true);
  });

  it("reclaiming a stale lock renames it away before removing it", async () => {
    const manager = new SessionManager(sessionPath, { lockStaleMs: 200 });
    await manager.writeSession(sessionExpiringSoon());
    mkdirSync(lockPath);
    const stale = new Date(Date.now() - 1_000);
    utimesSync(lockPath, stale, stale);

    await manager.extendSession(60_000, true);

    expect(vi.mocked(renameSync)).toHaveBeenCalledWith(lockPath, expect.stringMatching(/\.stale-/));
    expect(existsSync(lockPath)).toBe(false);
    expect(readdirSync(tempDir).filter((f) => f.includes(".stale-"))).toEqual([]);
  });

  it("the stale-<uuid> directories a reclaim left behind are swept on the next acquisition, whatever their age", async () => {
    const manager = new SessionManager(sessionPath);
    const old = `${lockPath}.stale-00000000-0000-4000-8000-000000000001`;
    const young = `${lockPath}.stale-00000000-0000-4000-8000-000000000002`;
    const stale = new Date(Date.now() - 1_000);
    mkdirSync(old);
    utimesSync(old, stale, stale);
    mkdirSync(young);

    await manager.writeSession(sessionExpiringSoon());

    expect(existsSync(old)).toBe(false);
    expect(existsSync(young)).toBe(false);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("a lock directory carrying another holder's nonce survives the holder's release", async () => {
    const foreignNonce = "00000000-0000-4000-8000-000000000000";
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(sessionExpiringSoon());
    await (
      manager as unknown as {
        withSessionLock: (lock: { mode: "wait" }, body: () => Promise<void>) => Promise<void>;
      }
    ).withSessionLock({ mode: "wait" }, async () => {
      rmSync(lockPath, { recursive: true, force: true });
      mkdirSync(lockPath);
      writeFileSync(join(lockPath, "owner"), foreignNonce);
    });

    expect(existsSync(lockPath)).toBe(true);
    expect(readFileSync(join(lockPath, "owner"), "utf8")).toBe(foreignNonce);
  });
});

describe("the lock warnings name the errno code alone", () => {
  it("the skipped slide's warning ends (EACCES), not node's text", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw markedError("mkdir");
    });

    await manager.extendSession(60_000, true);

    expectAbsent(failures[0]?.message, HELPER_TEXT);
    expect(failures.map((err) => err.message)).toEqual([
      `skipping the session slide: the session lock at ${lockPath} could not be taken (EACCES)`,
    ]);
  });

  it("the erase that proceeds unlocked warns ending (EACCES), not node's text", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      lockStaleMs: 50,
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    vi.mocked(mkdirSync).mockImplementation(() => {
      throw markedError("mkdir");
    });

    await manager.eraseSession();

    expectAbsent(failures[0]?.message, HELPER_TEXT);
    expect(failures.map((err) => err.message)).toEqual([
      `proceeding without the session lock at ${lockPath} (EACCES)`,
    ]);
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("the release's warning ends (EACCES), not node's text", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    vi.mocked(rmdirSync).mockImplementationOnce(() => {
      throw markedError("rmdir");
    });

    await manager.writeSession(sessionExpiringSoon());

    expectAbsent(failures[0]?.message, HELPER_TEXT);
    expect(failures.map((err) => err.message)).toEqual([
      `the session lock at ${lockPath} could not be released (EACCES)`,
    ]);
  });

  it("the skipped slide's warning reads unknown error without a listed code, never the error's text", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    for (const failure of markerErrors()) {
      vi.mocked(mkdirSync).mockImplementation(() => {
        throw failure;
      });
      await manager.extendSession(60_000, true);
    }

    for (const failure of failures) expectAbsent(failure.message, MARKER);
    expect(failures.map((err) => err.message)).toEqual([
      `skipping the session slide: the session lock at ${lockPath} could not be taken (unknown error)`,
      `skipping the session slide: the session lock at ${lockPath} could not be taken (unknown error)`,
      `skipping the session slide: the session lock at ${lockPath} could not be taken (EACCES)`,
    ]);
  });

  it("the erase that proceeds unlocked warns unknown error without a listed code, never the error's text", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      lockStaleMs: 50,
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    await manager.writeSession(sessionExpiringSoon());
    for (const failure of markerErrors()) {
      vi.mocked(mkdirSync).mockImplementation(() => {
        throw failure;
      });
      await manager.eraseSession();
    }

    for (const failure of failures) expectAbsent(failure.message, MARKER);
    expect(failures.map((err) => err.message)).toEqual([
      `proceeding without the session lock at ${lockPath} (unknown error)`,
      `proceeding without the session lock at ${lockPath} (unknown error)`,
      `proceeding without the session lock at ${lockPath} (EACCES)`,
    ]);
  });

  it("the release's warning reads unknown error without a listed code, never the error's text", async () => {
    const failures: Error[] = [];
    const manager = new SessionManager(sessionPath, {
      onPermissionRepairFailure: (err) => failures.push(err),
    });
    for (const failure of markerErrors()) {
      vi.mocked(rmdirSync).mockImplementationOnce(() => {
        throw failure;
      });
      await manager.writeSession(sessionExpiringSoon());
      rmSync(lockPath, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }

    for (const failure of failures) expectAbsent(failure.message, MARKER);
    expect(failures.map((err) => err.message)).toEqual([
      `the session lock at ${lockPath} could not be released (unknown error)`,
      `the session lock at ${lockPath} could not be released (unknown error)`,
      `the session lock at ${lockPath} could not be released (EACCES)`,
    ]);
  });
});
