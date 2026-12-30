import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  fchmodSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import type { MakeDirectoryOptions, PathLike } from "node:fs";
import { chmod, open } from "node:fs/promises";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { DEFAULT_SESSION_TTL_MS, ErrorCode, MAX_SESSION_TTL_MS } from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { storedForm } from "../__fixtures__/files.js";
import { restrictWindowsAclToOwner } from "./owner-only.js";
import { NoneSessionKeyProtector } from "./session-key-protector.js";
import { SessionManager } from "./session-manager.js";

vi.mock("./owner-only.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./owner-only.js")>();
  return { ...actual, restrictWindowsAclToOwner: vi.fn(actual.restrictWindowsAclToOwner) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    existsSync: vi.fn(actual.existsSync),
    fchmodSync: vi.fn(actual.fchmodSync),
    mkdirSync: vi.fn(actual.mkdirSync),
    openSync: vi.fn(actual.openSync),
    unlinkSync: vi.fn(actual.unlinkSync),
    writeFileSync: vi.fn(actual.writeFileSync),
    writeSync: vi.fn(actual.writeSync),
    renameSync: vi.fn(actual.renameSync),
  };
});

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawnSync: vi.fn(actual.spawnSync) };
});

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, chmod: vi.fn(actual.chmod), open: vi.fn(actual.open) };
});

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, userInfo: vi.fn(actual.userInfo) };
});

const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");

const HELPER_TEXT = "helper-text-marker-3f9c";
const MARKER = "zq-foreign-text-marker";
const SESSION_KEY = Buffer.from("harpoc-permissions-row-session-key").toString("base64");
const PLANTED = "an entry the write did not make";
const COPY_LINKED =
  "a temporary copy of the session file has more than one link: unlinked without its overwrite; another link keeps its bytes";
const COPY_LINK_STAYS =
  "a temporary copy of the session file has more than one link and could not be unlinked: it was not overwritten, and its bytes stay beside the session file";

function codedError(code: string, message: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

function markerErrors(): Error[] {
  return [new Error(MARKER), codedError(MARKER, MARKER), codedError("EACCES", MARKER)];
}

let sessionDir: string;
let sessionPath: string;

function makeValidSession(): SessionFile {
  const now = Date.now();
  const b64 = Buffer.from("permissions-test").toString("base64");
  return {
    version: 1,
    session_id: "test-session",
    vault_id: "test-vault",
    created_at: now,
    expires_at: now + DEFAULT_SESSION_TTL_MS,
    max_expires_at: now + MAX_SESSION_TTL_MS,
    key_protection: "none",
    session_key: b64,
    wrapped_kek: b64,
    wrapped_kek_iv: b64,
    wrapped_kek_tag: b64,
    wrapped_jwt_key: b64,
    wrapped_jwt_key_iv: b64,
    wrapped_jwt_key_tag: b64,
    wrapped_audit_key: b64,
    wrapped_audit_key_iv: b64,
    wrapped_audit_key_tag: b64,
  };
}

function withPlatform(platform: NodeJS.Platform, fn: () => Promise<void>): Promise<void> {
  const original = process.platform;
  Object.defineProperty(process, "platform", { value: platform, configurable: true });
  return fn().finally(() => {
    Object.defineProperty(process, "platform", { value: original, configurable: true });
  });
}

/** A manager under the none protector whose wait for the session lock ends after 200 ms. */
function plainManager(onWarning?: (err: Error) => void): SessionManager {
  return new SessionManager(sessionPath, {
    protector: new NoneSessionKeyProtector(),
    lockStaleMs: 200,
    ...(onWarning ? { onPermissionRepairFailure: onWarning } : {}),
  });
}

/**
 * The session lock's `mkdir` refused `EACCES`: the write goes on without the lock once its wait
 * ends, so no sweep removes what a row planted at a copy's name.
 */
function refuseSessionLock(): void {
  vi.mocked(mkdirSync).mockImplementation(((path: PathLike, options?: MakeDirectoryOptions) => {
    if (path === `${sessionPath}.lock`) throw codedError("EACCES", "EACCES: refused");
    return actualFs.mkdirSync(path, options);
  }) as typeof mkdirSync);
}

/** The names the next `count` writes of this process give their temporary copies. */
function nextCopyNames(count: number): string[] {
  const next = (SessionManager as unknown as { nextWriteId: number }).nextWriteId;
  return Array.from({ length: count }, (_, i) =>
    join(sessionDir, `.session.json.tmp.${process.pid}.${next + i}`),
  );
}

/** The `openSync` call that made a write's temporary copy, and the descriptor it answered. */
function copyOpen(): { args: unknown[]; fd: number } | undefined {
  const opens = vi.mocked(openSync).mock;
  const at = opens.calls.findIndex(([path]) => String(path).includes(".session.json.tmp."));
  if (at < 0) return undefined;
  return { args: opens.calls[at] as unknown[], fd: opens.results[at]?.value as number };
}

/** What a descriptor reads from the start of its file. */
function readAll(fd: number): Buffer {
  const bytes = Buffer.alloc(actualFs.fstatSync(fd).size);
  actualFs.readSync(fd, bytes, 0, bytes.length, 0);
  return bytes;
}

/** A session whose stored text is exactly `bytes` bytes long. */
function sessionOfTextBytes(bytes: number): SessionFile {
  const base = makeValidSession();
  const pad = bytes - Buffer.byteLength(JSON.stringify(base, null, 2));
  return { ...base, vault_id: `${base.vault_id}${"v".repeat(pad)}` };
}

/** What an entry holds: a file's size, a directory's count of entries, 0 where nothing stands. */
function heldAt(path: string): number {
  const stats = lstatSync(path, { throwIfNoEntry: false });
  if (!stats) return 0;
  return stats.isDirectory() ? readdirSync(path).length : stats.size;
}

/** Runs `after` on the first copy a write creates, right after its create and before its judgement. */
function afterFirstCopyCreate(after: (path: string) => void): void {
  let done = false;
  vi.mocked(openSync).mockImplementation((path, flags, mode) => {
    const fd = actualFs.openSync(path, flags, mode);
    if (!done && String(path).includes(".session.json.tmp.")) {
      done = true;
      after(String(path));
    }
    return fd;
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  sessionDir = join(tmpdir(), `harpoc-perm-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(sessionDir, { recursive: true });
  sessionPath = join(sessionDir, "session.json");
});

afterEach(() => {
  vi.mocked(existsSync).mockReset();
  vi.mocked(fchmodSync).mockReset();
  vi.mocked(mkdirSync).mockReset();
  vi.mocked(openSync).mockReset();
  vi.mocked(renameSync).mockReset();
  vi.mocked(unlinkSync).mockReset();
  vi.mocked(writeSync).mockReset();
  rmSync(sessionDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("session file permissions (owner-only from creation)", () => {
  it("creates the temp file with mode 0o600 so the key is never world-readable", async () => {
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(makeValidSession());

    const created = copyOpen();
    expect(created).toBeDefined();
    expect(created?.args.slice(1)).toEqual(["wx", 0o600]);
  });

  it("surfaces a failed permission repair via onPermissionRepairFailure (POSIX branch)", async () => {
    await withPlatform("linux", async () => {
      vi.mocked(fchmodSync).mockImplementationOnce(() => {
        throw codedError("EPERM", `EPERM: operation not permitted, fchmod '${HELPER_TEXT}'`);
      });
      const failures: Error[] = [];
      const manager = new SessionManager(sessionPath, {
        onPermissionRepairFailure: (err) => failures.push(err),
      });

      await manager.writeSession(makeValidSession());

      expect(failures).toHaveLength(1);
      expectAbsent(failures[0]?.message, HELPER_TEXT);
      expect(failures[0]?.message).toBe(
        "failed to restrict session file permissions to owner-only (EPERM)",
      );
      expect(await manager.readSession()).not.toBeNull();
    });
  });

  // The ACL step used execSync with a cmd.exe string carrying the vault
  // path — against the project's own "never a shell; args are data" doctrine —
  // and swallowed every failure, on the very path whose stated protection is
  // file permissions (the `HARPOC_SESSION_KEYSTORE=off` opt-out).
  describe("Windows ACL step", () => {
    it("invokes the pinned System32 icacls with the path as an argument, no shell", async () => {
      await withPlatform("win32", async () => {
        vi.mocked(spawnSync).mockReturnValue({
          status: 0,
          signal: null,
          output: [],
          pid: 1,
          stdout: Buffer.from(""),
          stderr: Buffer.from(""),
        } as unknown as ReturnType<typeof spawnSync>);

        await new SessionManager(sessionPath).writeSession(makeValidSession());

        const call = vi.mocked(spawnSync).mock.calls.at(-1);
        expect(String(call?.[0])).toMatch(/[\\/]System32[\\/]icacls\.exe$/i);
        const args = call?.[1] as string[];
        expect(args[0]).toBe(sessionPath);
        expect(args).toContain("/inheritance:r");
        expect(call?.[2]).toMatchObject({ shell: false });
        // No account placeholder survives: %USERNAME% was a cmd.exe expansion.
        expect(args.join(" ")).not.toContain("%USERNAME%");
      });
    });

    it("a path with shell metacharacters cannot alter the argument vector", async () => {
      // Legal Windows filename, hostile cmd.exe string: the space splits, `&`
      // chains a second command and `%USERNAME%` was expanded by the old shell.
      const trickyDir = join(sessionDir, "we ird&dir %USERNAME%");
      mkdirSync(trickyDir, { recursive: true });
      const trickyPath = join(trickyDir, "session.json");

      await withPlatform("win32", async () => {
        vi.mocked(spawnSync).mockReturnValue({
          status: 0,
          signal: null,
          output: [],
          pid: 1,
          stdout: Buffer.from(""),
          stderr: Buffer.from(""),
        } as unknown as ReturnType<typeof spawnSync>);

        await new SessionManager(trickyPath).writeSession(makeValidSession());

        const args = vi.mocked(spawnSync).mock.calls.at(-1)?.[1] as string[];
        expect(args[0]).toBe(trickyPath);
        expect(args).toHaveLength(4);
      });
    });

    it("reports a failed ACL restriction through onPermissionRepairFailure", async () => {
      await withPlatform("win32", async () => {
        vi.mocked(spawnSync).mockReturnValue({
          status: 5,
          signal: null,
          output: [],
          pid: 1,
          stdout: Buffer.from(""),
          stderr: Buffer.from("Access is denied."),
        } as unknown as ReturnType<typeof spawnSync>);

        const failures: Error[] = [];
        const manager = new SessionManager(sessionPath, {
          onPermissionRepairFailure: (err) => failures.push(err),
        });
        await manager.writeSession(makeValidSession());

        expect(failures).toHaveLength(1);
        expect(failures[0]?.message).toContain("session file permissions");
        // The session itself is still written — availability over hardening.
        expect(await manager.readSession()).not.toBeNull();
      });
    });

    it("the report names the step, never icacls' output or the spawn error", async () => {
      await withPlatform("win32", async () => {
        vi.mocked(spawnSync)
          .mockReturnValueOnce({
            status: 5,
            signal: null,
            output: [],
            pid: 1,
            stdout: Buffer.from(`${HELPER_TEXT} on stdout`),
            stderr: Buffer.from(`${HELPER_TEXT} on stderr`),
          } as unknown as ReturnType<typeof spawnSync>)
          .mockReturnValueOnce({
            status: null,
            signal: "SIGTERM",
            output: [],
            pid: 1,
            stdout: Buffer.from(""),
            stderr: Buffer.from(""),
            error: codedError("ETIMEDOUT", `spawnSync ${HELPER_TEXT} ETIMEDOUT`),
          } as unknown as ReturnType<typeof spawnSync>);

        const failures: Error[] = [];
        const manager = new SessionManager(sessionPath, {
          onPermissionRepairFailure: (err) => failures.push(err),
        });
        await manager.writeSession(makeValidSession());
        await manager.writeSession(makeValidSession());

        expectAbsent(failures[0]?.message, HELPER_TEXT);
        expectAbsent(failures[1]?.message, HELPER_TEXT);
        expect(failures.map((err) => err.message)).toEqual([
          "failed to restrict session file permissions to owner-only (ACL restriction failed (exit 5))",
          "failed to restrict session file permissions to owner-only (ACL restriction failed to run)",
        ]);
      });
    });

    it.runIf(process.platform === "win32")(
      "real path: the ACL is reduced to the current user",
      async () => {
        vi.mocked(spawnSync).mockImplementation(
          (await vi.importActual<typeof import("node:child_process")>("node:child_process"))
            .spawnSync,
        );
        const fallbacks: Error[] = [];
        await new SessionManager(sessionPath, {
          onPermissionRepairFailure: (err) => fallbacks.push(err),
        }).writeSession(makeValidSession());
        expect(fallbacks).toHaveLength(0);

        const real =
          await vi.importActual<typeof import("node:child_process")>("node:child_process");
        const listed = real.spawnSync(
          join(process.env.SystemRoot ?? "C:\\Windows", "System32", "icacls.exe"),
          [sessionPath],
          { shell: false, windowsHide: true, timeout: 30_000, killSignal: "SIGKILL" },
        );
        if (listed.error !== undefined) throw listed.error;
        const acl = listed.stdout?.toString() ?? "";
        expect(acl).toContain(userInfo().username);
        expect(acl).not.toMatch(/BUILTIN\\(Users|Benutzer)/);
      },
    );
  });

  it.runIf(process.platform !== "win32")(
    "file is 0o600 on disk even when the handle's fchmod fails",
    async () => {
      vi.mocked(fchmodSync).mockImplementationOnce(() => {
        throw new Error("EPERM: operation not permitted");
      });
      const fallbacks: Error[] = [];
      const manager = new SessionManager(sessionPath, {
        onPermissionRepairFailure: (err) => fallbacks.push(err),
      });

      await manager.writeSession(makeValidSession());

      expect(statSync(sessionPath).mode & 0o777).toBe(0o600);
      expect(fallbacks).toHaveLength(1);
    },
  );
});

// The session file is replaced atomically — written whole to a temp file
// beside it, then renamed into place.
describe("session file atomic replace", () => {
  it("writes a temp file beside session.json and renames it into place, never writing session.json directly", async () => {
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(makeValidSession());

    const opens = vi.mocked(openSync).mock;
    const tmpIndex = opens.calls.findIndex(([path]) => String(path).includes(".session.json.tmp."));
    expect(tmpIndex).toBeGreaterThanOrEqual(0);
    const tmpPath = String(opens.calls[tmpIndex]?.[0]);
    expect(opens.calls.filter(([path]) => String(path) === sessionPath)).toEqual([]);
    expect(
      vi.mocked(writeFileSync).mock.calls.filter(([path]) => String(path) === sessionPath),
    ).toEqual([]);

    const renames = vi.mocked(renameSync).mock;
    expect(renames.calls).toEqual([[tmpPath, sessionPath]]);
    expect(renames.invocationCallOrder[0]).toBeGreaterThan(
      opens.invocationCallOrder[tmpIndex] as number,
    );
    expect(existsSync(tmpPath)).toBe(false);
    expect(await manager.readSession()).not.toBeNull();
  });
});

describe("session file errors name the errno code alone", () => {
  it("a failed temp write is SESSION_FILE_ERROR naming ENOSPC, not node's text", async () => {
    vi.mocked(writeSync).mockImplementation(() => {
      throw codedError("ENOSPC", `ENOSPC: no space left on device, write '${HELPER_TEXT}'`);
    });
    const error = await expectVaultError(
      () => new SessionManager(sessionPath).writeSession(makeValidSession()),
      ErrorCode.SESSION_FILE_ERROR,
    );
    expectAbsent(error.message, HELPER_TEXT);
    expect(error.message).toBe("Session file error: Failed to write session: ENOSPC");
  });

  it("a failed read is SESSION_FILE_ERROR naming EIO, not node's text", async () => {
    writeFileSync(sessionPath, JSON.stringify(makeValidSession()));
    vi.mocked(open).mockRejectedValueOnce(
      codedError("EIO", `EIO: i/o error, read '${HELPER_TEXT}'`),
    );
    const error = await expectVaultError(
      () => new SessionManager(sessionPath).readStoredSession(),
      ErrorCode.SESSION_FILE_ERROR,
    );
    expectAbsent(error.message, HELPER_TEXT);
    expect(error.message).toBe("Session file error: Failed to read session: EIO");
  });

  it("a failed read without a listed code reads unknown error, never the error's text; EACCES reads the code", async () => {
    const messages: string[] = [];
    writeFileSync(sessionPath, JSON.stringify(makeValidSession()));
    for (const failure of markerErrors()) {
      vi.mocked(open).mockRejectedValueOnce(failure);
      const error = await expectVaultError(
        () => new SessionManager(sessionPath).readStoredSession(),
        ErrorCode.SESSION_FILE_ERROR,
      );
      expect([error.details, error.cause]).toEqual([undefined, undefined]);
      messages.push(error.message);
    }

    for (const message of messages) expectAbsent(message, MARKER);
    expect(messages).toEqual([
      "Session file error: Failed to read session: unknown error",
      "Session file error: Failed to read session: unknown error",
      "Session file error: Failed to read session: EACCES",
    ]);
  });

  it("a failed write without a listed code reads unknown error, never the error's text; EACCES reads the code", async () => {
    const messages: string[] = [];
    for (const failure of markerErrors()) {
      vi.mocked(writeSync).mockImplementation(() => {
        throw failure;
      });
      const error = await expectVaultError(
        () => new SessionManager(sessionPath).writeSession(makeValidSession()),
        ErrorCode.SESSION_FILE_ERROR,
      );
      expect([error.details, error.cause]).toEqual([undefined, undefined]);
      messages.push(error.message);
    }

    for (const message of messages) expectAbsent(message, MARKER);
    expect(messages).toEqual([
      "Session file error: Failed to write session: unknown error",
      "Session file error: Failed to write session: unknown error",
      "Session file error: Failed to write session: EACCES",
    ]);
  });
});

describe("the permission warnings name a listed code alone", () => {
  it("the fchmod's warning reads unknown error without a listed code, never the error's text; EACCES reads the code", async () => {
    await withPlatform("linux", async () => {
      const failures: Error[] = [];
      const manager = new SessionManager(sessionPath, {
        onPermissionRepairFailure: (err) => failures.push(err),
      });
      for (const failure of markerErrors()) {
        vi.mocked(fchmodSync).mockImplementationOnce(() => {
          throw failure;
        });
        await manager.writeSession(makeValidSession());
      }

      for (const failure of failures) expectAbsent(failure.message, MARKER);
      expect(failures.map((err) => err.message)).toEqual([
        "failed to restrict session file permissions to owner-only (unknown error)",
        "failed to restrict session file permissions to owner-only (unknown error)",
        "failed to restrict session file permissions to owner-only (EACCES)",
      ]);
    });
  });

  it("the access-list step's warning reads the step's own words, else unknown error without a listed code, never the error's text; EACCES reads the code", async () => {
    await withPlatform("win32", async () => {
      const failures: Error[] = [];
      const manager = new SessionManager(sessionPath, {
        onPermissionRepairFailure: (err) => failures.push(err),
      });
      for (const run of [{ status: 5 }, { status: null, error: codedError("ETIMEDOUT", MARKER) }]) {
        vi.mocked(spawnSync).mockReturnValueOnce({
          signal: null,
          output: [],
          pid: 1,
          stdout: Buffer.from(MARKER),
          stderr: Buffer.from(MARKER),
          ...run,
        } as unknown as ReturnType<typeof spawnSync>);
        await manager.writeSession(makeValidSession());
      }
      vi.mocked(userInfo)
        .mockReturnValueOnce({
          username: "",
          uid: -1,
          gid: -1,
          shell: null,
          homedir: "",
        } as ReturnType<typeof userInfo>)
        .mockImplementationOnce(() => {
          throw codedError("ENOENT", MARKER);
        });
      await manager.writeSession(makeValidSession());
      await manager.writeSession(makeValidSession());
      for (const failure of markerErrors()) {
        vi.mocked(restrictWindowsAclToOwner).mockImplementationOnce(() => {
          throw failure;
        });
        await manager.writeSession(makeValidSession());
      }

      for (const failure of failures) expectAbsent(failure.message, MARKER);
      expect(failures.map((err) => err.message)).toEqual([
        "failed to restrict session file permissions to owner-only (ACL restriction failed (exit 5))",
        "failed to restrict session file permissions to owner-only (ACL restriction failed to run)",
        "failed to restrict session file permissions to owner-only (could not determine the current account name)",
        "failed to restrict session file permissions to owner-only (could not determine the current account name)",
        "failed to restrict session file permissions to owner-only (unknown error)",
        "failed to restrict session file permissions to owner-only (unknown error)",
        "failed to restrict session file permissions to owner-only (EACCES)",
      ]);
    });
  });
});

describe("the temporary copy is one this write made", () => {
  it("a regular file at the copy's name stays byte for byte, and the write takes the next name", async () => {
    refuseSessionLock();
    const [first, second] = nextCopyNames(2) as [string, string];
    writeFileSync(first, PLANTED);
    const manager = plainManager();

    await manager.writeSession(makeValidSession());

    expect(existsSync(first) ? readFileSync(first, "utf8") : null).toBe(PLANTED);
    expect(vi.mocked(renameSync).mock.calls).toEqual([[second, sessionPath]]);
    expect(await manager.readSession()).not.toBeNull();
  });

  it("both names taken, by a regular file and a directory: SESSION_FILE_ERROR naming EEXIST, both entries as they were, no session file", async () => {
    refuseSessionLock();
    const [first, second] = nextCopyNames(2) as [string, string];
    writeFileSync(first, PLANTED);
    mkdirSync(second);
    const before = [storedForm(first), storedForm(second)];

    const error = await expectVaultError(
      () => plainManager().writeSession(makeValidSession()),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(error.message).toBe("Session file error: Failed to write session: EEXIST");
    expect([storedForm(first), storedForm(second)]).toEqual(before);
    expect(readdirSync(second)).toEqual([]);
    expect(existsSync(sessionPath)).toBe(false);
  });

  it.skipIf(process.platform === "win32")(
    "a symbolic link at the copy's name is not followed: its target is not created, the link stays and the write takes the next name (POSIX: a link needs no privilege there)",
    async () => {
      refuseSessionLock();
      const [first, second] = nextCopyNames(2) as [string, string];
      const target = join(sessionDir, "planted-target");
      symlinkSync(target, first);

      await plainManager().writeSession(makeValidSession());

      expect(existsSync(target)).toBe(false);
      expect(readlinkSync(first)).toBe(target);
      expect(vi.mocked(renameSync).mock.calls).toEqual([[second, sessionPath]]);
    },
  );

  it.runIf(process.platform === "win32")(
    "a junction at the copy's name whose target does not exist gets no byte there and stays, and the write takes the next name (win32: the exclusive create follows such a junction and leaves an empty directory at its target)",
    async () => {
      refuseSessionLock();
      const [first, second] = nextCopyNames(2) as [string, string];
      mkdirSync(join(sessionDir, "elsewhere"));
      const target = join(sessionDir, "elsewhere", "target");
      symlinkSync(target, first, "junction");
      const manager = plainManager();

      await manager.writeSession(makeValidSession());

      expect(heldAt(target)).toBe(0);
      expect(lstatSync(first).isSymbolicLink()).toBe(true);
      expect(vi.mocked(renameSync).mock.calls).toEqual([[second, sessionPath]]);
      expect(await manager.readSession()).not.toBeNull();
    },
  );

  it.runIf(process.platform === "win32")(
    "a file symbolic link at the copy's name gets no byte at its target and stays, and the write takes the next name (win32: making the link needs a privilege; where the account lacks it the row skips, owed to ci.yml's Windows legs)",
    async (ctx) => {
      refuseSessionLock();
      const [first, second] = nextCopyNames(2) as [string, string];
      const target = join(sessionDir, "planted-target");
      try {
        symlinkSync(target, first, "file");
      } catch (err) {
        ctx.skip(
          (err as NodeJS.ErrnoException).code === "EPERM",
          "this account cannot make a file symbolic link (SeCreateSymbolicLinkPrivilege, or Developer Mode)",
        );
        throw err;
      }
      const manager = plainManager();

      await manager.writeSession(makeValidSession());

      expect(heldAt(target)).toBe(0);
      expect(lstatSync(first).isSymbolicLink()).toBe(true);
      expect(vi.mocked(renameSync).mock.calls).toEqual([[second, sessionPath]]);
      expect(await manager.readSession()).not.toBeNull();
    },
  );

  it("a copy that gains a second link before its judgement gets no byte, nor does the link, and the write takes the next name", async () => {
    const [first, second] = nextCopyNames(2) as [string, string];
    const alias = join(sessionDir, "copy-alias");
    afterFirstCopyCreate((path) => actualFs.linkSync(path, alias));
    const manager = plainManager();

    await manager.writeSession(makeValidSession());

    expect(vi.mocked(renameSync).mock.calls).toEqual([[second, sessionPath]]);
    expect([heldAt(first), heldAt(alias)]).toEqual([0, 0]);
    expect(await manager.readSession()).not.toBeNull();
  });

  it("a copy replaced at its name by another file before its judgement gets no byte, the other file stays byte for byte, and the write takes the next name", async () => {
    const [first, second] = nextCopyNames(2) as [string, string];
    const moved = join(sessionDir, "moved-copy");
    afterFirstCopyCreate((path) => {
      actualFs.renameSync(path, moved);
      actualFs.writeFileSync(path, PLANTED);
    });
    const manager = plainManager();

    await manager.writeSession(makeValidSession());

    expect(vi.mocked(renameSync).mock.calls).toEqual([[second, sessionPath]]);
    expect(existsSync(first) ? readFileSync(first, "utf8") : null).toBe(PLANTED);
    expect(heldAt(moved)).toBe(0);
    expect(await manager.readSession()).not.toBeNull();
  });
});

describe("the copy's bytes", () => {
  it("are written from a buffer that is zero once the write has resolved", async () => {
    const manager = plainManager();

    await manager.writeSession(makeValidSession());

    const created = copyOpen();
    const handed = vi
      .mocked(writeSync)
      .mock.calls.filter(([fd]) => fd === created?.fd)
      .map(([, buffer]) => buffer as unknown as Uint8Array);
    expect(handed.length).toBeGreaterThan(0);
    expect(handed.map((buffer) => buffer.length)).toEqual(
      handed.map(() => statSync(sessionPath).size),
    );
    expect(handed.every((buffer) => allZero(buffer))).toBe(true);
    expect(await manager.readSession()).not.toBeNull();
  });
});

describe("the copy's mode", () => {
  it("off win32 the copy's mode is set through its handle before its first byte, and nothing is set by path", async () => {
    await withPlatform("linux", () => plainManager().writeSession(makeValidSession()));

    const created = copyOpen();
    expect(created).toBeDefined();
    const fchmods = vi.mocked(fchmodSync).mock;
    expect(fchmods.calls).toEqual([[created?.fd, 0o600]]);
    const writes = vi.mocked(writeSync).mock;
    const firstWrite = writes.calls.findIndex(([fd]) => fd === created?.fd);
    expect(firstWrite).toBeGreaterThanOrEqual(0);
    expect(fchmods.invocationCallOrder[0]).toBeLessThan(
      writes.invocationCallOrder[firstWrite] as number,
    );
    expect(vi.mocked(chmod)).toHaveBeenCalledTimes(0);
  });

  it.skipIf(process.platform === "win32")(
    "a symbolic link swapped in at the session path right after the rename keeps its target's mode (POSIX: a link needs no privilege there)",
    async () => {
      const target = join(sessionDir, "swap-target");
      writeFileSync(target, PLANTED);
      chmodSync(target, 0o644);
      vi.mocked(renameSync).mockImplementation((from, to) => {
        actualFs.renameSync(from, to);
        if (to === sessionPath) {
          actualFs.unlinkSync(sessionPath);
          actualFs.symlinkSync(target, sessionPath);
        }
      });

      await plainManager().writeSession(makeValidSession());

      expect(statSync(target).mode & 0o777).toBe(0o644);
      expect(readFileSync(target, "utf8")).toBe(PLANTED);
    },
  );
});

describe("the session write's bound", () => {
  it("a session whose text is 65 536 bytes is written", async () => {
    const manager = plainManager();

    await manager.writeSession(sessionOfTextBytes(65_536));

    expect(statSync(sessionPath).size).toBe(65_536);
    expect(await manager.readStoredSession()).not.toBeNull();
  });

  it("a session whose text is 65 537 bytes fails EFBIG before any step on a copy: no copy, no session file, no lock left", async () => {
    const error = await expectVaultError(
      () => plainManager().writeSession(sessionOfTextBytes(65_537)),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(error.message).toBe("Session file error: Failed to write session: EFBIG");
    expect(copyOpen()).toBeUndefined();
    expect(readdirSync(sessionDir)).toEqual([]);
  });
});

describe("a failed write's copy", () => {
  it("is overwritten before its unlink: a descriptor held on the copy reads none of the session's bytes", async () => {
    let held: number | undefined;
    let original: Buffer = Buffer.alloc(0);
    let after: Buffer;
    let copy = "";
    vi.mocked(renameSync).mockImplementation((from) => {
      copy = String(from);
      held = actualFs.openSync(copy, "r");
      original = readAll(held);
      throw codedError("EACCES", "EACCES: refused");
    });
    try {
      await expectVaultError(
        () => plainManager().writeSession({ ...makeValidSession(), session_key: SESSION_KEY }),
        ErrorCode.SESSION_FILE_ERROR,
      );
      after = readAll(held as number);
    } finally {
      if (held !== undefined) actualFs.closeSync(held);
    }

    expectAbsent(after.toString("utf8"), SESSION_KEY);
    expect(original.toString("utf8").includes(SESSION_KEY)).toBe(true);
    expect(after.length).toBe(original.length);
    expect(after.equals(original)).toBe(false);
    expect(existsSync(copy)).toBe(false);
  });

  it("with a second link is unlinked without its overwrite: the link byte-identical, the seam told once", async () => {
    const told: string[] = [];
    const link = join(sessionDir, "copy-link");
    let original: Buffer = Buffer.alloc(0);
    let copy = "";
    vi.mocked(renameSync).mockImplementation((from) => {
      copy = String(from);
      original = actualFs.readFileSync(copy);
      actualFs.linkSync(copy, link);
      throw codedError("EACCES", "EACCES: refused");
    });

    const error = await expectVaultError(
      () =>
        plainManager((err) => told.push(err.message)).writeSession({
          ...makeValidSession(),
          session_key: SESSION_KEY,
        }),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(error.message).toBe("Session file error: Failed to write session: EACCES");
    expect(original.length).toBeGreaterThan(0);
    expect(readFileSync(link).equals(original)).toBe(true);
    expect(existsSync(copy)).toBe(false);
    expect(told).toEqual([COPY_LINKED]);
  });

  it("with a second link whose unlink fails is told by the failed write as not overwritten and still there, and the next write's sweep that unlinks it tells its unlink once: the link byte-identical", async () => {
    const told: string[] = [];
    const manager = plainManager((err) => told.push(err.message));
    const link = join(sessionDir, "copy-link");
    let original: Buffer = Buffer.alloc(0);
    let copy = "";
    vi.mocked(renameSync).mockImplementationOnce((from) => {
      copy = String(from);
      original = actualFs.readFileSync(copy);
      actualFs.linkSync(copy, link);
      throw codedError("EACCES", "EACCES: refused");
    });
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (String(path).includes(".session.json.tmp.")) throw codedError("EBUSY", "EBUSY: held");
      actualFs.unlinkSync(path);
    });

    await expectVaultError(
      () => manager.writeSession(makeValidSession()),
      ErrorCode.SESSION_FILE_ERROR,
    );
    const toldAtFailure = [...told];
    const stayed = existsSync(copy);
    vi.mocked(unlinkSync).mockImplementation(actualFs.unlinkSync);
    await manager.writeSession(makeValidSession());

    expect(toldAtFailure).toEqual([COPY_LINK_STAYS]);
    expect(stayed).toBe(true);
    expect(told).toEqual([COPY_LINK_STAYS, COPY_LINKED]);
    expect(existsSync(copy)).toBe(false);
    expect(original.length).toBeGreaterThan(0);
    expect(readFileSync(link).equals(original)).toBe(true);
  });

  it.each(["ENOENT", "ENOTDIR"])(
    "with a second link whose unlink finds it gone (%s) is not told by the failed write",
    async (code) => {
      const told: string[] = [];
      let copy = "";
      vi.mocked(renameSync).mockImplementationOnce((from) => {
        copy = String(from);
        actualFs.linkSync(copy, join(sessionDir, "copy-link"));
        throw codedError("EACCES", "EACCES: refused");
      });
      vi.mocked(unlinkSync).mockImplementation((path) => {
        if (path === copy) throw codedError(code, `${code}: gone`);
        actualFs.unlinkSync(path);
      });

      await expectVaultError(
        () => plainManager((err) => told.push(err.message)).writeSession(makeValidSession()),
        ErrorCode.SESSION_FILE_ERROR,
      );

      expect(vi.mocked(unlinkSync).mock.calls.filter(([path]) => path === copy)).toHaveLength(1);
      expect(told).toEqual([]);
    },
  );

  /** A slide's manager whose stored session gains from a slide, its session file already gone. */
  function slidingManager(onWarning?: (err: Error) => void): SessionManager {
    const manager = plainManager(onWarning);
    const stored = { ...makeValidSession(), expires_at: Date.now(), session_key: SESSION_KEY };
    vi.spyOn(manager, "readStoredSession").mockResolvedValue(stored);
    return manager;
  }

  /** At the slide's `requireExisting` test, a descriptor opened on the write's copy and what it read then. */
  function holdCopyAtTest(): { fd?: number; before: Buffer } {
    const hold: { fd?: number; before: Buffer } = { before: Buffer.alloc(0) };
    vi.mocked(existsSync).mockImplementation((path) => {
      if (path === sessionPath && hold.fd === undefined) {
        const copy = readdirSync(sessionDir).find((entry) =>
          entry.startsWith(".session.json.tmp."),
        );
        hold.fd = actualFs.openSync(join(sessionDir, copy as string), "r");
        hold.before = readAll(hold.fd);
      }
      return actualFs.existsSync(path);
    });
    return hold;
  }

  it("of a slide that finds the session file gone at its test is overwritten before its unlink: a descriptor held on the copy reads none of the session's bytes", async () => {
    const manager = slidingManager();
    const hold = holdCopyAtTest();
    let after: Buffer;
    let result: SessionFile | null;
    try {
      result = await manager.extendSession(60_000, true);
      after = readAll(hold.fd as number);
    } finally {
      if (hold.fd !== undefined) actualFs.closeSync(hold.fd);
    }

    expectAbsent(after.toString("utf8"), SESSION_KEY);
    expect(hold.before.toString("utf8").includes(SESSION_KEY)).toBe(true);
    expect(after.length).toBe(hold.before.length);
    expect(after.equals(hold.before)).toBe(false);
    expect(result).toBeNull();
    expect(readdirSync(sessionDir)).toEqual([]);
  });

  it("of a slide that finds the session file gone at its test and cannot unlink it fails SESSION_FILE_ERROR naming the code, and a descriptor held on the copy reads none of the session's bytes", async () => {
    const manager = slidingManager();
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (String(path).includes(".session.json.tmp.")) throw codedError("EBUSY", "EBUSY: held");
      actualFs.unlinkSync(path);
    });
    const hold = holdCopyAtTest();
    let after: Buffer;
    let message: string;
    try {
      const error = await expectVaultError(
        () => manager.extendSession(60_000, true),
        ErrorCode.SESSION_FILE_ERROR,
      );
      message = error.message;
      after = readAll(hold.fd as number);
    } finally {
      if (hold.fd !== undefined) actualFs.closeSync(hold.fd);
    }

    expectAbsent(after.toString("utf8"), SESSION_KEY);
    expect(hold.before.toString("utf8").includes(SESSION_KEY)).toBe(true);
    expect(after.length).toBe(hold.before.length);
    expect(after.equals(hold.before)).toBe(false);
    expect(message).toBe("Session file error: Failed to write session: EBUSY");
  });

  it("of a slide that finds the session file gone at its test, with a second link, is unlinked without its overwrite: the slide answers null, the link byte-identical, the seam told once", async () => {
    const told: string[] = [];
    const manager = slidingManager((err) => told.push(err.message));
    const link = join(sessionDir, "copy-link");
    let original: Buffer = Buffer.alloc(0);
    vi.mocked(existsSync).mockImplementation((path) => {
      if (path === sessionPath && original.length === 0) {
        const copy = readdirSync(sessionDir).find((entry) =>
          entry.startsWith(".session.json.tmp."),
        );
        const copyPath = join(sessionDir, copy as string);
        original = actualFs.readFileSync(copyPath);
        actualFs.linkSync(copyPath, link);
      }
      return actualFs.existsSync(path);
    });

    const result = await manager.extendSession(60_000, true);

    expect(result).toBeNull();
    expect(original.length).toBeGreaterThan(0);
    expect(readFileSync(link).equals(original)).toBe(true);
    expect(readdirSync(sessionDir)).toEqual(["copy-link"]);
    expect(told).toEqual([COPY_LINKED]);
  });
});
