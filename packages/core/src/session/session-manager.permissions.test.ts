import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { chmod, readFile } from "node:fs/promises";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { DEFAULT_SESSION_TTL_MS, ErrorCode, MAX_SESSION_TTL_MS } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { restrictWindowsAclToOwner } from "./owner-only.js";
import { SessionManager } from "./session-manager.js";

vi.mock("./owner-only.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./owner-only.js")>();
  return { ...actual, restrictWindowsAclToOwner: vi.fn(actual.restrictWindowsAclToOwner) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    writeFileSync: vi.fn(actual.writeFileSync),
    renameSync: vi.fn(actual.renameSync),
  };
});

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawnSync: vi.fn(actual.spawnSync) };
});

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, chmod: vi.fn(actual.chmod), readFile: vi.fn(actual.readFile) };
});

const HELPER_TEXT = "helper-text-marker-3f9c";
const MARKER = "zq-foreign-text-marker";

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

beforeEach(() => {
  vi.clearAllMocks();
  sessionDir = join(tmpdir(), `harpoc-perm-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(sessionDir, { recursive: true });
  sessionPath = join(sessionDir, "session.json");
});

afterEach(() => {
  rmSync(sessionDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("session file permissions (owner-only from creation)", () => {
  it("creates the temp file with mode 0o600 so the key is never world-readable", async () => {
    const manager = new SessionManager(sessionPath);
    await manager.writeSession(makeValidSession());

    const tmpWrite = vi
      .mocked(writeFileSync)
      .mock.calls.find(([path]) => String(path).includes(".session.json.tmp."));
    expect(tmpWrite).toBeDefined();
    expect(tmpWrite?.[2]).toMatchObject({ mode: 0o600 });
  });

  it("surfaces a failed permission repair via onPermissionRepairFailure (POSIX branch)", async () => {
    await withPlatform("linux", async () => {
      vi.mocked(chmod).mockRejectedValueOnce(
        codedError("EPERM", `EPERM: operation not permitted, chmod '${HELPER_TEXT}'`),
      );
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
          { shell: false, windowsHide: true },
        );
        const acl = listed.stdout?.toString() ?? "";
        expect(acl).toContain(userInfo().username);
        expect(acl).not.toMatch(/BUILTIN\\(Users|Benutzer)/);
      },
    );
  });

  it.runIf(process.platform !== "win32")(
    "file is 0o600 on disk even when the trailing chmod fails",
    async () => {
      vi.mocked(chmod).mockRejectedValueOnce(new Error("EPERM: operation not permitted"));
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

    const writes = vi.mocked(writeFileSync).mock;
    const tmpIndex = writes.calls.findIndex(([path]) =>
      String(path).includes(".session.json.tmp."),
    );
    expect(tmpIndex).toBeGreaterThanOrEqual(0);
    const tmpPath = String(writes.calls[tmpIndex]?.[0]);
    expect(writes.calls.filter(([path]) => String(path) === sessionPath)).toEqual([]);

    const renames = vi.mocked(renameSync).mock;
    expect(renames.calls).toEqual([[tmpPath, sessionPath]]);
    expect(renames.invocationCallOrder[0]).toBeGreaterThan(
      writes.invocationCallOrder[tmpIndex] as number,
    );
    expect(existsSync(tmpPath)).toBe(false);
    expect(await manager.readSession()).not.toBeNull();
  });
});

describe("session file errors name the errno code alone", () => {
  it("a failed temp write is SESSION_FILE_ERROR naming ENOSPC, not node's text", async () => {
    const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");
    vi.mocked(writeFileSync).mockImplementation((path, data, options) => {
      if (String(path).includes(".session.json.tmp.")) {
        throw codedError("ENOSPC", `ENOSPC: no space left on device, write '${HELPER_TEXT}'`);
      }
      actualFs.writeFileSync(path, data, options);
    });
    try {
      const error = await expectVaultError(
        () => new SessionManager(sessionPath).writeSession(makeValidSession()),
        ErrorCode.SESSION_FILE_ERROR,
      );
      expectAbsent(error.message, HELPER_TEXT);
      expect(error.message).toBe("Session file error: Failed to write session: ENOSPC");
    } finally {
      vi.mocked(writeFileSync).mockReset();
    }
  });

  it("a failed read is SESSION_FILE_ERROR naming EIO, not node's text", async () => {
    writeFileSync(sessionPath, JSON.stringify(makeValidSession()));
    vi.mocked(readFile).mockRejectedValueOnce(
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
      vi.mocked(readFile).mockRejectedValueOnce(failure);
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
    const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");
    const messages: string[] = [];
    try {
      for (const failure of markerErrors()) {
        vi.mocked(writeFileSync).mockImplementation((path, data, options) => {
          if (String(path).includes(".session.json.tmp.")) throw failure;
          actualFs.writeFileSync(path, data, options);
        });
        const error = await expectVaultError(
          () => new SessionManager(sessionPath).writeSession(makeValidSession()),
          ErrorCode.SESSION_FILE_ERROR,
        );
        expect([error.details, error.cause]).toEqual([undefined, undefined]);
        messages.push(error.message);
      }
    } finally {
      vi.mocked(writeFileSync).mockReset();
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
  it("the trailing chmod's warning reads unknown error without a listed code, never the error's text; EACCES reads the code", async () => {
    await withPlatform("linux", async () => {
      const failures: Error[] = [];
      const manager = new SessionManager(sessionPath, {
        onPermissionRepairFailure: (err) => failures.push(err),
      });
      for (const failure of markerErrors()) {
        vi.mocked(chmod).mockRejectedValueOnce(failure);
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
        "failed to restrict session file permissions to owner-only (unknown error)",
        "failed to restrict session file permissions to owner-only (unknown error)",
        "failed to restrict session file permissions to owner-only (EACCES)",
      ]);
    });
  });
});
