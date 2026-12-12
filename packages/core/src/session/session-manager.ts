import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import type { BigIntStats } from "node:fs";
import { readFile, chmod, open } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { randomFillSync, randomUUID } from "node:crypto";
import type { SessionFile, SessionKeyProtectionScheme } from "@harpoc/shared";
import {
  DEFAULT_SESSION_TTL_MS,
  MAX_SESSION_TTL_MS,
  SESSION_LOCK_POLL_MS,
  SESSION_LOCK_STALE_MS,
  SESSION_PROTECTOR_TIMEOUT_MS,
  VaultError,
  errnoOf,
  sessionFileSchema,
} from "@harpoc/shared";
import { wipeBuffer } from "../crypto/random.js";
import { aclFailureText, restrictWindowsAclToOwner } from "./owner-only.js";
import { chosenWithoutKeystore, createSessionKeyProtector } from "./session-key-protector.js";
import type { SessionKeyProtector } from "./session-key-protector.js";

const LOCK_OWNER_FILE = "owner";
const ERASE_UNLINK_TRIES = 5;
const ERASE_UNLINK_RETRY_MS = 100;
const NO_KEYSTORE_WARNING =
  'the session file was written with key_protection "none": no key store was found on this host';
const SESSION_FILE_CHANGED = "the session file changed before its overwrite";
const OVERWRITE_FLAGS =
  constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
const READ_FLAGS = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0);
const LASTING_LOCK_DIR_CODES: ReadonlySet<string> = new Set([
  "EACCES",
  "EPERM",
  "EROFS",
  "ENOENT",
  "ENOTDIR",
]);

export type SessionEraseOutcome = "erased" | "absent";

/** What `eraseSessionIf` requires of the stored file; an absent field requires nothing. */
export interface SessionEraseTest {
  expired?: true;
  sessionIds?: readonly string[];
}

/** How `eraseSessionIf` tells what it keeps: `tellUnreadable` tells a file it cannot read. */
export interface SessionEraseOptions {
  tellUnreadable?: boolean;
}

export interface SessionManagerOptions {
  /**
   * Session-key protector (default: `createSessionKeyProtector()` — DPAPI on Windows, the
   * Keychain on macOS, Secret Service or the kernel keyring on Linux where its helper is found,
   * none elsewhere and under `HARPOC_SESSION_KEYSTORE=off`).
   */
  protector?: SessionKeyProtector;
  /**
   * Invoked when the owner-only permission repair after a write failed — the
   * POSIX chmod or the Windows icacls step; the file itself is created with
   * mode 0o600 from the first instant — and when the session mutex could not
   * be taken for a reason other than contention (an EACCES on the lock
   * directory, say), so the bounded wait proceeded without it, or the expiry
   * slide was skipped, rather than failing silently; also when an erase's
   * overwrite failed, or wrote nothing because the file it opened was not the
   * one it checked, when a conditional erase kept the file, or left a write's
   * temporary copy, because the lock was not acquired, or kept a file it could
   * not read under `tellUnreadable`, and when a session file was written with
   * `key_protection: "none"` because the factory found no key store. The error
   * message is self-descriptive; what the callback throws is dropped.
   * Default: silent — core never logs; interactive entry points (the CLI)
   * supply a callback that surfaces the warning. A keystore failure is not a
   * warning: `writeSession` throws `SESSION_KEYSTORE_UNAVAILABLE`.
   */
  onPermissionRepairFailure?: (error: Error) => void;
  /**
   * Age after which a `session.json.lock` left behind by a dead process is
   * reclaimed (default `SESSION_LOCK_STALE_MS`; a test seam).
   */
  lockStaleMs?: number;
  /**
   * The deadline of one `protect` or `unprotect` call of the protector
   * (default `SESSION_PROTECTOR_TIMEOUT_MS`; a test seam).
   */
  protectorTimeoutMs?: number;
}

/** Does this read failure mean the session file is genuinely absent? */
function isMissingFileError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

function failureReason(err: unknown): string {
  return aclFailureText(err) ?? errnoOf(err) ?? "unknown error";
}

/** A reader's refusal of an entry that is neither a regular file nor a directory: a FIFO, a device. */
function notRegularFile(): NodeJS.ErrnoException {
  return Object.assign(new Error("the session path holds no regular file"), { code: "EFTYPE" });
}

/** The stored session, or null where the text is no JSON or fails the schema. */
function parseStoredSession(raw: string): SessionFile | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  const result = sessionFileSchema.safeParse(parsed);
  return result.success ? result.data : null;
}

const ERASE_FAILURE_CODES = new WeakMap<VaultError, string>();

function eraseFailure(err: unknown): VaultError {
  const error = VaultError.sessionFileError(`Failed to erase session: ${failureReason(err)}`);
  const code = errnoOf(err);
  if (code !== undefined) ERASE_FAILURE_CODES.set(error, code);
  return error;
}

/**
 * The errno code of the unlink that an erase's `SESSION_FILE_ERROR` names,
 * where node's list holds it; undefined for any other error.
 */
export function eraseFailureCode(err: unknown): string | undefined {
  return err instanceof VaultError ? ERASE_FAILURE_CODES.get(err) : undefined;
}

/**
 * Overwrite the regular file at `path` over its length with random bytes and sync it, where the
 * entry it opens is the one `seen` describes (its `dev` and `ino`, as bigints: a win32 file id
 * read as a number can equal another's); else nothing is written and the answer is false.
 */
function overwriteInPlace(path: string, seen: BigIntStats): boolean {
  const fd = openSync(path, OVERWRITE_FLAGS);
  try {
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile() || opened.dev !== seen.dev || opened.ino !== seen.ino) return false;
    const size = Number(opened.size);
    const noise = randomFillSync(Buffer.alloc(size));
    let at = 0;
    while (at < size) at += writeSync(fd, noise, at, size - at, at);
    fsyncSync(fd);
    return true;
  } finally {
    closeSync(fd);
  }
}

/**
 * What a caller believes the session file on disk is. An absent field matches
 * anything; a `session_id` that differs means another process unlocked over
 * the file, and a `key_protection` that differs means the copy on disk is not
 * the one this protector writes — a downgraded copy, seen from the slide
 * instead of the load path.
 */
export interface SessionExpectation {
  sessionId?: string;
  scheme?: SessionKeyProtectionScheme;
}

/**
 * The clock of the lock wait and of the protector's deadline, captured at
 * module load and used by nothing else. A cross-process wait another process
 * is expected to end, and a protector call, must not be stallable by a suite
 * that installed fake timers — the never-hang bound is the whole point of
 * both. Session expiry itself stays on the global clock:
 * tests fake time to expire sessions, and must keep being able to.
 */
const realSetTimeout: typeof setTimeout = setTimeout;
const realClearTimeout: typeof clearTimeout = clearTimeout;
const realDateNow: typeof Date.now = Date.now;

const sleep = (ms: number): Promise<void> => new Promise((resolve) => realSetTimeout(resolve, ms));

/**
 * A protector call's answer (a plain value taken as `await` takes it), or a
 * rejection once `ms` have passed: the call is then abandoned, a buffer it
 * answers later is zeroed, anything else it answers and a later rejection
 * dropped.
 */
function withinDeadline(call: Promise<Uint8Array>, ms: number): Promise<Uint8Array> {
  return new Promise<Uint8Array>((resolve, reject) => {
    let abandoned = false;
    const timer = realSetTimeout(() => {
      abandoned = true;
      reject(new Error("the session-key protector did not answer within its deadline"));
    }, ms);
    Promise.resolve(call).then(
      (answer) => {
        if (abandoned) {
          if (answer instanceof Uint8Array) wipeBuffer(answer);
          return;
        }
        realClearTimeout(timer);
        resolve(answer);
      },
      (err: unknown) => {
        if (abandoned) return;
        realClearTimeout(timer);
        reject(err);
      },
    );
  });
}

type SessionLockMode<T> =
  | { mode: "wait"; onTimeout?: (lockError: Error | null) => T; lastingEndsWait?: boolean }
  | { mode: "try"; onContention: () => Promise<T> };

/**
 * Manages the session file at ~/.harpoc/session.json.
 *
 * - Atomic writes: write to .tmp, fsync, rename.
 * - Secure erase: overwrite with random bytes, fsync, unlink.
 * - Sliding window TTL with absolute ceiling.
 * - A `session.json.lock` directory beside the file serialises the slide, the
 *   fresh write and the erase across processes: `mkdir` is atomic
 *   on every platform, so no native addon is needed.
 * - At rest, `session_key` is wrapped by the platform key store where one is
 *   implemented (thesis §4.6 off-host hardening); `key_protection` records the
 *   scheme so a copy of the file alone does not yield the session key.
 */
export class SessionManager {
  private static nextWriteId = 0;
  private readonly protector: SessionKeyProtector;
  private readonly onPermissionRepairFailure: (error: Error) => void;
  private readonly lockPath: string;
  private readonly tempCopyPrefix: string;
  private readonly lockStaleMs: number;
  private readonly protectorTimeoutMs: number;
  private lastLockError: Error | null = null;
  private lastLockDirCode: string | undefined;

  constructor(
    private readonly sessionPath: string,
    options: SessionManagerOptions = {},
  ) {
    this.protector = options.protector ?? createSessionKeyProtector();
    this.onPermissionRepairFailure = options.onPermissionRepairFailure ?? ((): void => {});
    this.lockPath = `${sessionPath}.lock`;
    this.tempCopyPrefix = `.${basename(sessionPath)}.tmp.`;
    this.lockStaleMs = options.lockStaleMs ?? SESSION_LOCK_STALE_MS;
    this.protectorTimeoutMs = options.protectorTimeoutMs ?? SESSION_PROTECTOR_TIMEOUT_MS;
  }

  private report(error: Error): void {
    try {
      this.onPermissionRepairFailure(error);
    } catch {
      /* a warning is told; it cannot fail the step it tells of */
    }
  }

  /** The scheme this manager's protector tags a freshly written file with. */
  get protectionScheme(): SessionKeyProtectionScheme {
    return this.protector.scheme;
  }

  /**
   * Does the stored file match what the caller believes it wrote? The engine's
   * monitor applies this to its own read, so the slide and the monitor never
   * disagree about whose session the file describes.
   */
  matchesExpectation(session: SessionFile, expect?: SessionExpectation): boolean {
    if (expect?.sessionId !== undefined && session.session_id !== expect.sessionId) return false;
    if (expect?.scheme !== undefined && session.key_protection !== expect.scheme) return false;
    return true;
  }

  /**
   * Write a new session file atomically with `session_key` wrapped by the
   * configured protector. The input's `session_key` must be the raw key. A
   * protector failure, or no answer within `protectorTimeoutMs`, is fatal:
   * nothing is written and the caller gets `SESSION_KEYSTORE_UNAVAILABLE`,
   * whose message names `HARPOC_SESSION_KEYSTORE=off` as the explicit opt-out —
   * the file never silently downgrades to `key_protection: "none"`.
   */
  async writeSession(session: SessionFile): Promise<void> {
    let stored: SessionFile = { ...session, key_protection: "none" };

    if (this.protector.scheme !== "none") {
      // The decoded raw key must be wiped on the failure path too — a throwing
      // protector must not leave it live in memory.
      let rawKey: Uint8Array | null = null;
      try {
        rawKey = Buffer.from(session.session_key, "base64");
        const blob = await withinDeadline(this.protector.protect(rawKey), this.protectorTimeoutMs);
        stored = {
          ...session,
          session_key: Buffer.from(blob).toString("base64"),
          key_protection: this.protector.scheme,
        };
      } catch (err) {
        throw VaultError.sessionKeystoreUnavailable(
          this.protector.scheme,
          err instanceof VaultError ? err.message : undefined,
        );
      } finally {
        if (rawKey) {
          wipeBuffer(rawKey);
        }
      }
    }

    await this.withSessionLock({ mode: "wait" }, () => this.writeStoredSession(stored));
    if (chosenWithoutKeystore(this.protector)) this.report(new Error(NO_KEYSTORE_WARNING));
  }

  /**
   * Read and validate the session file, unwrapping `session_key`. Returns null
   * if the file is missing, expired, corrupted, wrapped under a scheme the
   * configured protector does not handle, tagged `none` while a keystore
   * protector is configured (a downgrade, not a session), or if
   * unwrapping fails or gives no answer within `protectorTimeoutMs` — fail
   * closed; a fresh unlock is the recovery path.
   */
  async readSession(): Promise<SessionFile | null> {
    // A load attempt tears nothing down, so a transient read failure degrades
    // to "no session" here — unlike the monitor and the slide, which must not
    // read an EMFILE as proof the session is gone.
    let stored: SessionFile | null;
    try {
      stored = await this.readStoredSession();
    } catch {
      return null;
    }
    if (!stored) return null;

    const scheme = stored.key_protection;
    if (scheme === "none") {
      // Legitimate only where no keystore is selected — no platform tier, or
      // HARPOC_SESSION_KEYSTORE=off chose the none protector at construction.
      // Under a keystore protector it is a sticky downgrade.
      return this.protector.scheme === "none" ? stored : null;
    }
    if (scheme !== this.protector.scheme) {
      return null;
    }

    const blob = Buffer.from(stored.session_key, "base64");
    try {
      const raw = await withinDeadline(this.protector.unprotect(blob), this.protectorTimeoutMs);
      const sessionKey = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString("base64");
      wipeBuffer(raw);
      return { ...stored, session_key: sessionKey, key_protection: "none" };
    } catch {
      return null;
    } finally {
      wipeBuffer(blob);
    }
  }

  /**
   * Read and validate the session file as stored on disk. Returns null if
   * missing, expired, or corrupted. `session_key` is returned as stored — it
   * may be keystore-wrapped (see `key_protection`); use readSession() for the
   * raw key.
   *
   * Throws `SESSION_FILE_ERROR` when the file exists but could not be read
   * (EMFILE, EIO, EACCES, EBUSY, …). Only an ENOENT-class failure means the
   * session is gone: both consumers treat null as proof of that and tear the
   * engine down — a transient error used to seal a live vault, wipe the KEK
   * and kill downstream children while the on-disk session was intact.
   */
  async readStoredSession(): Promise<SessionFile | null> {
    let raw: string;
    try {
      raw = await this.readSessionText();
    } catch (err) {
      if (isMissingFileError(err)) return null;
      throw VaultError.sessionFileError(`Failed to read session: ${failureReason(err)}`);
    }

    const session = parseStoredSession(raw);
    if (!session) return null;

    // Check expiry
    if (Date.now() > session.expires_at) {
      return null; // Expired
    }

    return session;
  }

  /**
   * The session file's text, read through a handle opened without waiting (`O_NONBLOCK` off
   * win32): an entry that is neither a regular file nor a directory, judged by `fstat`, is
   * refused `EFTYPE` unread; a directory fails in the read.
   */
  private async readSessionText(): Promise<string> {
    const handle = await open(this.sessionPath, READ_FLAGS);
    try {
      const stats = await handle.stat();
      if (!stats.isFile() && !stats.isDirectory()) throw notRegularFile();
      return await readFile(handle, "utf8");
    } finally {
      await handle.close();
    }
  }

  /**
   * Extend the session's expiry using a sliding window.
   * new_expires_at = min(now + ttl, max_expires_at)
   *
   * Operates on the stored form: the (possibly keystore-wrapped) session key is
   * carried over untouched, so the frequent monitor path never does a keystore
   * roundtrip. The returned file is the stored form.
   *
   * `expect` is what the caller believes it wrote: a stored file whose
   * `session_id` or `key_protection` differs belongs to another process's
   * session (or is a downgraded copy of this one), and the slide returns null
   * without writing rather than pushing a stranger's expiry out — the null is
   * the caller's signal to seal.
   *
   * The read, the check and the rename run under the session mutex,
   * so a lock or a fresh unlock in another process cannot interleave. A slide
   * is expendable: on contention the file is returned as stored and the next
   * throttled slide retries — a skip is never a "session gone" signal.
   */
  async extendSession(
    ttlMs: number = DEFAULT_SESSION_TTL_MS,
    requireExisting = false,
    expect?: SessionExpectation,
  ): Promise<SessionFile | null> {
    return this.withSessionLock(
      { mode: "try", onContention: () => this.readMatchingSession(expect) },
      async () => {
        const session = await this.readMatchingSession(expect);
        if (!session) return null;

        const now = Date.now();
        const newExpiresAt = Math.min(now + ttlMs, session.max_expires_at);

        // Don't write if the extension is negligible (< 1 second)
        if (newExpiresAt - session.expires_at < 1000) {
          return session;
        }

        const updated: SessionFile = {
          ...session,
          expires_at: newExpiresAt,
        };

        const wrote = await this.writeStoredSession(updated, requireExisting);
        return wrote ? updated : null;
      },
    );
  }

  /**
   * The stored session file, or null when it is missing, expired, corrupted —
   * or not the file `expect` describes. Throws exactly what `readStoredSession`
   * throws: a transient read failure is still not proof the session is gone.
   */
  private async readMatchingSession(expect?: SessionExpectation): Promise<SessionFile | null> {
    const session = await this.readStoredSession();
    if (!session) return null;
    return this.matchesExpectation(session, expect) ? session : null;
  }

  /**
   * Erase whatever is at the session path. Nothing there and no write's
   * temporary copy, a regular file, beside it is `"absent"` before the session
   * lock; under it (its acquisition sweeps the copies) a link is unlinked, a
   * regular file overwritten in place over its length, synced and unlinked. Throws
   * `SESSION_FILE_ERROR` (`eraseFailureCode` reads its errno code) where the
   * unlink failed.
   */
  async eraseSession(): Promise<SessionEraseOutcome> {
    if (this.sessionPathMissing() && !this.hasTemporaryCopyFile()) return "absent";
    return this.withSessionLock({ mode: "wait" }, () => this.eraseUnderLock());
  }

  /**
   * Erase the session file only where every condition of `test` holds, judged
   * on the stored form: `expired` (past its `expires_at`) and `sessionIds`
   * (its `session_id` among them). A file that cannot be read or parsed is
   * `"kept"`. Under `tellUnreadable`, a file it cannot read is told to the
   * warning seam. Judged once without the session lock and again under it; where
   * the lock is not acquired within its bound the file is `"kept"` and the
   * warning seam told. No file at the path but a write's temporary copy, a
   * regular file, beside it: the lock is taken for its sweep alone, and the
   * answer is `"absent"`, or `"kept"` for a file found there under it; where
   * the lock is not acquired the copy stays, the seam is told and the answer
   * is `"absent"`. Throws as `eraseSession` does, from its unlink alone.
   */
  async eraseSessionIf(
    test: SessionEraseTest,
    options: SessionEraseOptions = {},
  ): Promise<SessionEraseOutcome | "kept"> {
    const tell = options.tellUnreadable === true;
    const verdict = await this.judgeStoredFile(test, tell);
    if (verdict === "kept") return verdict;
    if (verdict === "absent" && !this.hasTemporaryCopyFile()) return verdict;
    return this.withSessionLock<SessionEraseOutcome | "kept">(
      {
        mode: "wait",
        lastingEndsWait: test.expired === true,
        onTimeout: (lockError) => {
          this.report(
            new Error(
              lockError
                ? `keeping the session file: the session lock at ${this.lockPath} could not be taken (${failureReason(lockError)})`
                : `keeping the session file: the session lock at ${this.lockPath} is held`,
            ),
          );
          return verdict === "absent" ? "absent" : "kept";
        },
      },
      async () => {
        const again = await this.judgeStoredFile(test, tell);
        if (verdict === "absent") return again === "absent" ? "absent" : "kept";
        return again === "candidate" ? this.eraseUnderLock() : again;
      },
    );
  }

  private async judgeStoredFile(
    test: SessionEraseTest,
    tellUnreadable: boolean,
  ): Promise<"absent" | "kept" | "candidate"> {
    let raw: string;
    try {
      raw = await this.readSessionText();
    } catch (err) {
      if (isMissingFileError(err)) return "absent";
      if (tellUnreadable) {
        this.report(
          new Error(`keeping the session file: it could not be read (${failureReason(err)})`),
        );
      }
      return "kept";
    }
    const session = parseStoredSession(raw);
    if (!session) return "kept";
    if (test.expired && Date.now() <= session.expires_at) return "kept";
    if (test.sessionIds && !test.sessionIds.includes(session.session_id)) return "kept";
    return "candidate";
  }

  private sessionPathMissing(): boolean {
    try {
      lstatSync(this.sessionPath);
      return false;
    } catch (err) {
      return isMissingFileError(err);
    }
  }

  private async eraseUnderLock(): Promise<SessionEraseOutcome> {
    try {
      const stats = lstatSync(this.sessionPath, { bigint: true });
      if (stats.isFile() && !overwriteInPlace(this.sessionPath, stats)) {
        this.report(new Error(SESSION_FILE_CHANGED));
      }
    } catch (err) {
      if (isMissingFileError(err)) return "absent";
      this.report(
        new Error(`failed to overwrite the session file before its erase (${failureReason(err)})`),
      );
    }
    return this.unlinkSessionFile();
  }

  private async unlinkSessionFile(): Promise<SessionEraseOutcome> {
    for (let attempt = 1; ; attempt++) {
      try {
        unlinkSync(this.sessionPath);
        return "erased";
      } catch (err) {
        if (isMissingFileError(err)) return "absent";
        const code = errnoOf(err);
        if (attempt >= ERASE_UNLINK_TRIES || (code !== "EBUSY" && code !== "EPERM")) {
          throw eraseFailure(err);
        }
      }
      await sleep(ERASE_UNLINK_RETRY_MS);
    }
  }

  /**
   * Write the session file exactly as given, atomically. The temp file is
   * created with mode 0o600 (POSIX: applied at creation and preserved by the
   * rename, so the raw session key is never readable by other users at any
   * instant — the trailing chmod is only a repair, and its failure fires the
   * permission-repair callback). The temp name is unique per write (pid + counter), so
   * overlapping writers — a use-driven expiry slide racing a session rewrite —
   * never share a temp file; last rename wins.
   *
   * With `requireExisting`, the rename is skipped (and the temp file removed)
   * if the session file has vanished — a concurrent lock erased it — so an
   * expiry slide can never resurrect a locked session. Returns whether the
   * file was written.
   */
  private async writeStoredSession(
    session: SessionFile,
    requireExisting = false,
  ): Promise<boolean> {
    const tmpPath = join(
      dirname(this.sessionPath),
      `${this.tempCopyPrefix}${process.pid}.${SessionManager.nextWriteId++}`,
    );

    try {
      const data = JSON.stringify(session, null, 2);
      writeFileSync(tmpPath, data, { encoding: "utf8", mode: 0o600 });

      // fsync the temp file
      const fd = openSync(tmpPath, "r+");
      try {
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }

      // Under the session mutex this check cannot race a cross-process erase
      // any more; it stays as the guard for a writer that reached
      // here without the lock — the bounded wait that proceeded unlocked.
      if (requireExisting && !existsSync(this.sessionPath)) {
        unlinkSync(tmpPath);
        return false;
      }

      // Atomic rename
      renameSync(tmpPath, this.sessionPath);

      // Set file permissions: owner-only access
      if (process.platform === "win32") {
        this.restrictWindowsAcl();
      } else {
        await chmod(this.sessionPath, 0o600).catch((err: unknown) => {
          this.report(
            new Error(
              `failed to restrict session file permissions to owner-only (${failureReason(err)})`,
            ),
          );
        });
      }

      return true;
    } catch (err) {
      // Clean up temp file on failure
      try {
        unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup errors
      }

      if (err instanceof VaultError) throw err;
      throw VaultError.sessionFileError(`Failed to write session: ${failureReason(err)}`);
    }
  }

  /**
   * Reduce the session file's ACL to the current user (the Windows counterpart
   * of the POSIX 0600 chmod — `restrictWindowsAclToOwner`). The ACL is the
   * file's on-host protection beside the DPAPI wrap, so a failed restriction is
   * reported through the permission-repair callback, not swallowed.
   */
  private restrictWindowsAcl(): void {
    try {
      restrictWindowsAclToOwner(this.sessionPath);
    } catch (err) {
      this.report(
        new Error(
          `failed to restrict session file permissions to owner-only (${failureReason(err)})`,
        ),
      );
    }
  }

  /**
   * The cross-process session mutex: `session.json.lock` is a
   * directory, because `mkdir` fails atomically on EEXIST on every platform.
   * The directory carries the holder's nonce in `owner`: release removes only
   * its own lock (a reclaimed-and-recreated lock is left standing), ignores a
   * missing lock alone (ENOENT, or ENOTDIR — no directory of ours is there)
   * and reports any other errno through the seam; a stale lock is renamed
   * away before it is removed, so of two waiters that judged it stale only
   * the rename's winner reclaims.
   * `try` gives up at once and runs `onContention` (the slide is expendable);
   * `wait` polls until the lock is free or a holder older than `lockStaleMs`
   * is reclaimed, and past that bound proceeds without it — the fresh write
   * and the erase must never hang on a directory nobody can release — or,
   * given `onTimeout`, answers that instead of running the body. Any
   * other `mkdir` failure counts as "not acquired": the write that follows
   * reports the real error, and both the proceed-unlocked step and the skipped
   * slide report the lock failure itself through the permission seam, so an
   * EACCES on the lock directory is silent on neither path. Under
   * `lastingEndsWait`, a `mkdir` of the lock directory that fails `EACCES`,
   * `EPERM`, `EROFS`, `ENOENT` or `ENOTDIR` answers `onTimeout` at once. The poll
   * runs on the module-captured real clock.
   */
  private async withSessionLock<T>(lock: SessionLockMode<T>, body: () => Promise<T>): Promise<T> {
    let nonce = this.tryAcquireLock();
    if (nonce === null) {
      if (lock.mode === "try") {
        // Contention (EEXIST) is the slide's designed steady state and stays
        // silent; any other mkdir failure is the fault the wait path reports
        // below, and is reported here too.
        if (this.lastLockError) {
          this.report(
            new Error(
              `skipping the session slide: the session lock at ${this.lockPath} could not be taken (${failureReason(this.lastLockError)})`,
            ),
          );
        }
        return lock.onContention();
      }
      const lasting = (): boolean =>
        lock.lastingEndsWait === true && LASTING_LOCK_DIR_CODES.has(this.lastLockDirCode ?? "");
      const deadline = realDateNow() + this.lockStaleMs + SESSION_LOCK_POLL_MS;
      while (nonce === null && !lasting() && realDateNow() < deadline) {
        await sleep(SESSION_LOCK_POLL_MS);
        nonce = this.tryAcquireLock();
      }
      // One attempt at or past the bound: a dead holder is reclaimed however
      // long the attempts themselves took.
      if (nonce === null && !lasting()) nonce = this.tryAcquireLock();
      // Read synchronously after the last attempt, before any await: the field
      // cannot have been rewritten by an interleaved caller.
      if (nonce === null && lock.onTimeout) return lock.onTimeout(this.lastLockError);
      if (nonce === null && this.lastLockError) {
        this.report(
          new Error(
            `proceeding without the session lock at ${this.lockPath} (${failureReason(this.lastLockError)})`,
          ),
        );
      }
    }
    try {
      return await body();
    } finally {
      if (nonce !== null) this.releaseLock(nonce);
    }
  }

  private tryAcquireLock(): string | null {
    this.lastLockError = null;
    this.lastLockDirCode = undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        mkdirSync(this.lockPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException | null)?.code !== "EEXIST") {
          this.lastLockError = err instanceof Error ? err : new Error(String(err));
          this.lastLockDirCode = errnoOf(err);
          return null;
        }
        // The holder released between our own mkdir and this check: the lock
        // is free, not held, so the one retry takes it instead of reporting
        // contention over a directory that is no longer there.
        if (this.lockVanished()) continue;
        if (!this.isLockStale()) return null;
        try {
          const stalePath = `${this.lockPath}.stale-${randomUUID()}`;
          renameSync(this.lockPath, stalePath);
          rmSync(stalePath, { recursive: true, force: true });
        } catch {
          // Another process reclaimed it first; the retry decides.
        }
        continue;
      }
      const nonce = randomUUID();
      try {
        writeFileSync(join(this.lockPath, LOCK_OWNER_FILE), nonce, { mode: 0o600 });
      } catch (err) {
        try {
          rmSync(this.lockPath, { recursive: true, force: true });
        } catch {
          /* best effort */
        }
        this.lastLockError = err instanceof Error ? err : new Error(String(err));
        return null;
      }
      this.sweepStaleLocks();
      this.sweepTemporaryCopies();
      return nonce;
    }
    return null;
  }

  /**
   * Is `session.json.lock` gone? Distinguishes a holder that released between
   * our mkdir and the staleness check — where the lock is free — from a lock
   * we merely cannot stat, which keeps counting as held.
   */
  private lockVanished(): boolean {
    try {
      statSync(this.lockPath);
      return false;
    } catch (err) {
      return isMissingFileError(err);
    }
  }

  private isLockStale(): boolean {
    try {
      return Date.now() - statSync(this.lockPath).mtimeMs > this.lockStaleMs;
    } catch {
      return false;
    }
  }

  /**
   * Best effort: remove every `<lock>.stale-<uuid>` directory beside the lock —
   * a reclaim renames the stale lock there before removing it, and a crash
   * between the two steps, or a removal an open handle refused (EBUSY/EPERM on
   * win32), leaves it behind. Nothing reads a renamed directory again and both
   * removals are forced and swallow their errors, so a sweep racing a reclaim's
   * own removal is a no-op for whichever side comes second. Runs after every
   * successful acquisition.
   */
  private sweepStaleLocks(): void {
    const dir = dirname(this.lockPath);
    const prefix = `${basename(this.lockPath)}.stale-`;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.startsWith(prefix)) continue;
      const path = join(dir, entry);
      try {
        rmSync(path, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
    }
  }

  /** The names of the writes' temporary copies beside the session file; none where its directory cannot be listed. */
  private temporaryCopies(): string[] {
    try {
      return readdirSync(dirname(this.sessionPath)).filter((entry) =>
        entry.startsWith(this.tempCopyPrefix),
      );
    } catch {
      return [];
    }
  }

  /** Is some write's temporary copy beside the session file a regular file? A failed `lstat` reads no. */
  private hasTemporaryCopyFile(): boolean {
    const dir = dirname(this.sessionPath);
    return this.temporaryCopies().some((entry) => {
      try {
        return lstatSync(join(dir, entry)).isFile();
      } catch {
        return false;
      }
    });
  }

  /**
   * Best effort, as `sweepStaleLocks`: overwrite and unlink every write's
   * temporary copy beside the session file. No holder of the lock is between
   * its temporary file and its rename, so a copy found here is a dead write's,
   * or that of a writer that went on without the lock, which then fails.
   */
  private sweepTemporaryCopies(): void {
    const dir = dirname(this.sessionPath);
    for (const entry of this.temporaryCopies()) {
      const path = join(dir, entry);
      try {
        const stats = lstatSync(path, { bigint: true });
        if (stats.isFile()) overwriteInPlace(path, stats);
      } catch {
        /* best effort: the unlink still runs */
      }
      try {
        unlinkSync(path);
      } catch {
        /* best effort */
      }
    }
  }

  private releaseLock(nonce: string): void {
    const ownerPath = join(this.lockPath, LOCK_OWNER_FILE);
    let owner: string;
    try {
      owner = readFileSync(ownerPath, "utf8");
    } catch (err) {
      if (!isMissingFileError(err)) this.reportReleaseFailure(err);
      return;
    }
    if (owner !== nonce) return;
    try {
      unlinkSync(ownerPath);
      rmdirSync(this.lockPath);
    } catch (err) {
      if (!isMissingFileError(err)) this.reportReleaseFailure(err);
    }
  }

  private reportReleaseFailure(err: unknown): void {
    this.report(
      new Error(
        `the session lock at ${this.lockPath} could not be released (${failureReason(err)})`,
      ),
    );
  }

  /**
   * Create a new session with default TTL.
   */
  static createSessionData(
    sessionId: string,
    vaultId: string,
    sessionKey: string,
    wrappedKek: string,
    wrappedKekIv: string,
    wrappedKekTag: string,
    wrappedJwtKey: string,
    wrappedJwtKeyIv: string,
    wrappedJwtKeyTag: string,
    wrappedAuditKey: string,
    wrappedAuditKeyIv: string,
    wrappedAuditKeyTag: string,
    ttlMs: number = DEFAULT_SESSION_TTL_MS,
  ): SessionFile {
    const now = Date.now();
    return {
      version: 1,
      session_id: sessionId,
      vault_id: vaultId,
      created_at: now,
      expires_at: now + ttlMs,
      max_expires_at: now + MAX_SESSION_TTL_MS,
      key_protection: "none",
      session_key: sessionKey,
      wrapped_kek: wrappedKek,
      wrapped_kek_iv: wrappedKekIv,
      wrapped_kek_tag: wrappedKekTag,
      wrapped_jwt_key: wrappedJwtKey,
      wrapped_jwt_key_iv: wrappedJwtKeyIv,
      wrapped_jwt_key_tag: wrappedJwtKeyTag,
      wrapped_audit_key: wrappedAuditKey,
      wrapped_audit_key_iv: wrappedAuditKeyIv,
      wrapped_audit_key_tag: wrappedAuditKeyTag,
    };
  }
}
