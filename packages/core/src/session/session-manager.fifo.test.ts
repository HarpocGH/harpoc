import { execFileSync } from "node:child_process";
import {
  closeSync,
  constants,
  existsSync,
  lstatSync,
  mkdtempSync,
  openSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { NoneSessionKeyProtector } from "./session-key-protector.js";
import { SessionManager } from "./session-manager.js";

const EFTYPE_TEXT = "Session file error: Failed to read session: EFTYPE";

let tempDir: string;
let sessionPath: string;
let fifos: string[];
let told: string[];
let manager: SessionManager;

function makeFifo(path: string): void {
  execFileSync("mkfifo", [path], { timeout: 5_000 });
  fifos.push(path);
}

describe.skipIf(process.platform === "win32")(
  "a FIFO or a device at the session path (POSIX: win32 has no mkfifo)",
  () => {
    beforeEach(() => {
      tempDir = mkdtempSync(join(tmpdir(), "harpoc-fifo-"));
      sessionPath = join(tempDir, "session.json");
      fifos = [];
      makeFifo(sessionPath);
      told = [];
      manager = new SessionManager(sessionPath, {
        protector: new NoneSessionKeyProtector(),
        lockStaleMs: 200,
        onPermissionRepairFailure: (e) => told.push(e.message),
      });
    });

    afterEach(() => {
      for (const fifo of fifos) {
        try {
          closeSync(openSync(fifo, constants.O_WRONLY | constants.O_NONBLOCK));
        } catch {
          /* no reader waits */
        }
      }
      rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    const READERS: [string, (m: SessionManager) => Promise<unknown>][] = [
      ["readStoredSession()", (m) => m.readStoredSession()],
      ["extendSession(60_000, true)", (m) => m.extendSession(60_000, true)],
    ];

    it.each(READERS)(
      "%s rejects SESSION_FILE_ERROR naming EFTYPE without waiting, the FIFO left and no lock left",
      { timeout: 3_000 },
      async (_, read) => {
        const err = await expectVaultError(() => read(manager), ErrorCode.SESSION_FILE_ERROR);

        expect(err.message).toBe(EFTYPE_TEXT);
        expect(lstatSync(sessionPath).isFIFO()).toBe(true);
        expect(existsSync(`${sessionPath}.lock`)).toBe(false);
      },
    );

    it(
      "readSession() answers null without waiting, the FIFO left",
      { timeout: 3_000 },
      async () => {
        expect(await manager.readSession()).toBeNull();
        expect(lstatSync(sessionPath).isFIFO()).toBe(true);
      },
    );

    it(
      "eraseSessionIf({ expired: true }) keeps it without waiting and tells nothing",
      { timeout: 3_000 },
      async () => {
        expect(await manager.eraseSessionIf({ expired: true })).toBe("kept");
        expect(told).toEqual([]);
        expect(lstatSync(sessionPath).isFIFO()).toBe(true);
      },
    );

    it(
      "eraseSessionIf({ expired: true }, { tellUnreadable: true }) keeps it and tells EFTYPE",
      { timeout: 3_000 },
      async () => {
        expect(await manager.eraseSessionIf({ expired: true }, { tellUnreadable: true })).toBe(
          "kept",
        );
        expect(told).toEqual(["keeping the session file: it could not be read (EFTYPE)"]);
      },
    );

    it(
      "a symbolic link at the path to a FIFO elsewhere: readStoredSession() rejects EFTYPE without waiting",
      { timeout: 3_000 },
      async () => {
        rmSync(sessionPath);
        const elsewhere = join(tempDir, "elsewhere");
        makeFifo(elsewhere);
        symlinkSync(elsewhere, sessionPath);

        const err = await expectVaultError(
          () => manager.readStoredSession(),
          ErrorCode.SESSION_FILE_ERROR,
        );

        expect(err.message).toBe(EFTYPE_TEXT);
      },
    );

    it(
      "a symbolic link at the path to /dev/null, a device: readStoredSession() rejects EFTYPE without waiting",
      { timeout: 3_000 },
      async () => {
        rmSync(sessionPath);
        symlinkSync("/dev/null", sessionPath);

        const err = await expectVaultError(
          () => manager.readStoredSession(),
          ErrorCode.SESSION_FILE_ERROR,
        );

        expect(err.message).toBe(EFTYPE_TEXT);
        expect(lstatSync(sessionPath).isSymbolicLink()).toBe(true);
      },
    );

    it(
      "eraseSession() unlinks it unopened: erased, the path gone",
      { timeout: 3_000 },
      async () => {
        expect(await manager.eraseSession()).toBe("erased");
        expect(existsSync(sessionPath)).toBe(false);
      },
    );
  },
);
