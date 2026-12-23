import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { ErrorCode, VaultState } from "@harpoc/shared";
import { VaultEngine } from "../vault-engine.js";
import { SessionManager } from "./session-manager.js";
import { NoneSessionKeyProtector } from "./session-key-protector.js";
import type { SessionKeyProtector } from "./session-key-protector.js";
import { ioError } from "../__fixtures__/files.js";
import { internals } from "../__fixtures__/render-suite.js";
import { expectVaultError } from "@harpoc/test-utils";

/**
 * A session-file read failure is not proof the session is gone.
 *
 * `readStoredSession` mapped every `readFile` rejection to null, and both
 * consumers treat null as "the session ended": the monitor sealed the engine,
 * wiped the KEK and killed downstream children, and the expiry slide marked the
 * session expired. A transient EMFILE/EIO/EACCES/EBUSY therefore tore down a
 * live vault while the on-disk session was intact and unexpired.
 */

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, open: vi.fn(actual.open) };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, renameSync: vi.fn(actual.renameSync) };
});

const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

interface Deferred {
  promise: Promise<void>;
  resolve: () => void;
}

function deferred(): Deferred {
  let resolve: () => void = () => undefined;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

let dir: string;
let sessionPath: string;

const PLACEHOLDER = Buffer.from("transient-io").toString("base64");
const OTHER_SESSION_ID = "transient-io-other-session";
const HOLDER_DEADLINE_MS = 10_000;
const HOLDER_SCRIPT =
  "const fs = require('node:fs'); const fd = fs.openSync(process.argv[1], 'r'); process.stdin.once('data', () => { fs.closeSync(fd); process.exit(0); }); process.stdout.write('held\\n');";

function liveSession(sessionId = "transient-io-session"): SessionFile {
  return SessionManager.createSessionData(
    sessionId,
    "transient-io-vault",
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
    PLACEHOLDER,
  );
}

/** A live session file at the session path: only an injected failure keeps the reader from it. */
function plantLiveSession(): void {
  writeFileSync(sessionPath, JSON.stringify(liveSession()));
}

function plainManager(): SessionManager {
  return new SessionManager(sessionPath, { protector: new NoneSessionKeyProtector() });
}

interface Holder {
  /** Tells the child to close the file and exit; a second call does nothing. */
  release: () => void;
  /** Releases the child and waits for its exit, killing it past the deadline. */
  done: () => Promise<void>;
}

/**
 * A child process that opens `path` for reading and holds it until it reads a line on its
 * standard input; resolves once it holds the file.
 */
async function holdOpen(path: string): Promise<Holder> {
  const child = spawn(process.execPath, ["-e", HOLDER_SCRIPT, path], {
    stdio: ["pipe", "pipe", "ignore"],
  });
  child.stdin.on("error", () => undefined);
  const exited = new Promise<void>((resolve) => child.once("close", () => resolve()));
  const release = (): void => {
    if (!child.stdin.writableEnded) child.stdin.end("release\n");
  };
  const held = await new Promise<boolean>((resolve) => {
    const deadline = setTimeout(() => {
      child.kill();
      resolve(false);
    }, HOLDER_DEADLINE_MS);
    child.stdout.once("data", () => {
      clearTimeout(deadline);
      resolve(true);
    });
    void exited.then(() => {
      clearTimeout(deadline);
      resolve(false);
    });
  });
  if (!held) {
    await exited;
    throw new Error("the holding process did not open the session file");
  }
  const done = async (): Promise<void> => {
    release();
    let deadline: NodeJS.Timeout | undefined;
    const inTime = await Promise.race([
      exited.then(() => true),
      new Promise<boolean>((resolve) => {
        deadline = setTimeout(() => resolve(false), HOLDER_DEADLINE_MS);
      }),
    ]);
    clearTimeout(deadline);
    if (!inTime) {
      child.kill();
      await exited;
      throw new Error("the holding process did not exit");
    }
  };
  return { release, done };
}

beforeEach(() => {
  vi.clearAllMocks();
  dir = join(tmpdir(), `harpoc-io-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(dir, { recursive: true });
  sessionPath = join(dir, "session.json");
});

afterEach(() => {
  vi.mocked(renameSync).mockReset();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("SessionManager transient read failures", () => {
  it("throws SESSION_FILE_ERROR instead of reporting the session as absent", async () => {
    plantLiveSession();
    vi.mocked(open).mockRejectedValueOnce(ioError("EMFILE"));
    await expect(new SessionManager(sessionPath).readStoredSession()).rejects.toMatchObject({
      code: ErrorCode.SESSION_FILE_ERROR,
    });
  });

  it("control: ENOENT still means the session is gone", async () => {
    expect(await new SessionManager(sessionPath).readStoredSession()).toBeNull();
  });

  it("control: a corrupted file still reads as no session", async () => {
    writeFileSync(sessionPath, "{ not json");
    expect(await new SessionManager(sessionPath).readStoredSession()).toBeNull();
  });

  it("readSession degrades to null — a load attempt tears nothing down", async () => {
    plantLiveSession();
    vi.mocked(open).mockRejectedValueOnce(ioError("EIO"));
    expect(await new SessionManager(sessionPath).readSession()).toBeNull();
  });
});

describe("the session write's rename under a refusal", () => {
  it.each(["EPERM", "EBUSY"])(
    "a rename refused %s twice is tried again: the session is written at the third attempt",
    async (code) => {
      let refusals = 2;
      vi.mocked(renameSync).mockImplementation((from, to) => {
        if (refusals > 0) {
          refusals -= 1;
          throw ioError(code);
        }
        actualFs.renameSync(from, to);
      });
      const manager = plainManager();

      await manager.writeSession(liveSession());

      expect(vi.mocked(renameSync)).toHaveBeenCalledTimes(3);
      expect(await manager.readStoredSession()).not.toBeNull();
    },
  );

  it("a rename refused EPERM at every attempt fails SESSION_FILE_ERROR naming it after five attempts, its copy gone", async () => {
    vi.mocked(renameSync).mockImplementation(() => {
      throw ioError("EPERM");
    });

    const error = await expectVaultError(
      () => plainManager().writeSession(liveSession()),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(error.message).toBe("Session file error: Failed to write session: EPERM");
    expect(vi.mocked(renameSync)).toHaveBeenCalledTimes(5);
    expect(readdirSync(dir)).toEqual([]);
  });

  it("a rename refused EACCES is not tried again: one attempt, SESSION_FILE_ERROR naming it, its copy gone", async () => {
    vi.mocked(renameSync).mockImplementation(() => {
      throw ioError("EACCES");
    });

    const error = await expectVaultError(
      () => plainManager().writeSession(liveSession()),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(error.message).toBe("Session file error: Failed to write session: EACCES");
    expect(vi.mocked(renameSync)).toHaveBeenCalledTimes(1);
    expect(readdirSync(dir)).toEqual([]);
  });

  it.runIf(process.platform === "win32")(
    "a write while another process holds the session file open for reading is renamed once that process lets go (win32: a rename over a file held open fails EPERM there)",
    async () => {
      const manager = plainManager();
      await manager.writeSession(liveSession());
      const holder = await holdOpen(sessionPath);
      const refusals: (string | undefined)[] = [];
      vi.mocked(renameSync).mockImplementation((from, to) => {
        try {
          actualFs.renameSync(from, to);
        } catch (err) {
          refusals.push((err as NodeJS.ErrnoException).code);
          holder.release();
          throw err;
        }
      });

      try {
        await manager.writeSession(liveSession(OTHER_SESSION_ID));
      } finally {
        await holder.done();
      }

      expect(refusals[0]).toBe("EPERM");
      expect((await manager.readStoredSession())?.session_id).toBe(OTHER_SESSION_ID);
    },
  );
});

describe("engine session monitor under a transient read failure", () => {
  it("keeps a live vault unlocked when the session file cannot be read", async () => {
    const engine = new VaultEngine({ dbPath: join(dir, "v.vault.db"), sessionPath });
    try {
      await engine.initVault("password");
      await engine.createSecret({
        name: "still-here",
        type: "api_key",
        value: new Uint8Array(Buffer.from("v")),
      });

      vi.mocked(open).mockRejectedValueOnce(ioError("EMFILE"));
      await internals<{ sessionMonitorTick: () => Promise<void> }>(engine).sessionMonitorTick();

      expect(engine.getState()).toBe(VaultState.UNLOCKED);
      // The KEK survived: the secret still decrypts.
      const value = await engine.getSecretValue("secret://still-here");
      expect(Buffer.from(value).toString()).toBe("v");
    } finally {
      await engine.destroy();
    }
  });

  it("control: a genuinely erased session file still seals the engine", async () => {
    const engine = new VaultEngine({ dbPath: join(dir, "v2.vault.db"), sessionPath });
    try {
      await engine.initVault("password");
      rmSync(sessionPath, { force: true });

      await internals<{ sessionMonitorTick: () => Promise<void> }>(engine).sessionMonitorTick();

      expect(engine.getState()).toBe(VaultState.SEALED);
    } finally {
      await engine.destroy();
    }
  });
});

/**
 * A session file the engine did not write is not the engine's session.
 *
 * A second process unlocking the same vault replaces `session.json` with its
 * own `session_id`; a file downgraded to `key_protection: "none"` under a
 * keystore protector is a sticky downgrade. Both used to sustain — and
 * be slid by — an engine holding the keys of a session that no longer exists.
 */
describe("engine session identity", () => {
  it("the monitor seals an engine whose session file now belongs to another session", async () => {
    const engine = new VaultEngine({ dbPath: join(dir, "v3.vault.db"), sessionPath });
    try {
      await engine.initVault("password");
      const file = JSON.parse(readFileSync(sessionPath, "utf8")) as Record<string, unknown>;
      file["session_id"] = "01890000-0000-7000-8000-00000000ffff";
      writeFileSync(sessionPath, JSON.stringify(file), "utf8");

      await internals<{ sessionMonitorTick: () => Promise<void> }>(engine).sessionMonitorTick();

      expect(engine.getState()).toBe(VaultState.SEALED);
    } finally {
      await engine.destroy();
    }
  });

  it("control: the monitor leaves an engine whose file only slid its expiry", async () => {
    const engine = new VaultEngine({ dbPath: join(dir, "v4.vault.db"), sessionPath });
    try {
      await engine.initVault("password");
      const file = JSON.parse(readFileSync(sessionPath, "utf8")) as Record<string, unknown>;
      file["expires_at"] = (file["expires_at"] as number) + 60_000;
      writeFileSync(sessionPath, JSON.stringify(file), "utf8");

      await internals<{ sessionMonitorTick: () => Promise<void> }>(engine).sessionMonitorTick();

      expect(engine.getState()).toBe(VaultState.UNLOCKED);
    } finally {
      await engine.destroy();
    }
  });

  it("a failed session rewrite in changePassword seals the engine", async () => {
    class FailAfterInitProtector implements SessionKeyProtector {
      readonly scheme = "dpapi" as const;
      failing = false;

      async protect(key: Uint8Array): Promise<Uint8Array> {
        if (this.failing) throw new Error("keystore helper timed out");
        return new Uint8Array(Buffer.concat([Buffer.from("WRAP:"), Buffer.from(key)]));
      }

      async unprotect(blob: Uint8Array): Promise<Uint8Array> {
        return new Uint8Array(Buffer.from(blob).subarray(5));
      }
    }

    const protector = new FailAfterInitProtector();
    const engine = new VaultEngine({
      dbPath: join(dir, "v5.vault.db"),
      sessionPath,
      sessionKeyProtector: protector,
    });
    try {
      await engine.initVault("password");
      protector.failing = true;

      await expectVaultError(
        () => engine.changePassword("password", "new-password"),
        ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
      );

      expect(engine.getState()).toBe(VaultState.SEALED);
    } finally {
      await engine.destroy();
    }
  });

  it("a lock() called while changePassword's session write is held waits for it: sealed after, no session file left", async () => {
    const wrapEntered = deferred();
    const releaseWrap = deferred();

    class GatedProtector implements SessionKeyProtector {
      readonly scheme = "dpapi" as const;
      gated = false;

      async protect(key: Uint8Array): Promise<Uint8Array> {
        if (this.gated) {
          this.gated = false;
          wrapEntered.resolve();
          await releaseWrap.promise;
        }
        return new Uint8Array(Buffer.concat([Buffer.from("WRAP:"), Buffer.from(key)]));
      }

      async unprotect(blob: Uint8Array): Promise<Uint8Array> {
        return new Uint8Array(Buffer.from(blob).subarray(5));
      }
    }

    const protector = new GatedProtector();
    const engine = new VaultEngine({
      dbPath: join(dir, "v6.vault.db"),
      sessionPath,
      sessionKeyProtector: protector,
    });
    try {
      await engine.initVault("password");
      const erase = vi.spyOn(
        internals<{ sessionManager: SessionManager }>(engine).sessionManager,
        "eraseSession",
      );
      protector.gated = true;

      const change = engine.changePassword("password", "new-password");
      await wrapEntered.promise;
      let settled = false;
      const locking = engine.lock().then(() => {
        settled = true;
      });
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(settled).toBe(false);
      expect(erase).toHaveBeenCalledTimes(0);

      releaseWrap.resolve();
      await change;
      await locking;

      expect(engine.getState()).toBe(VaultState.SEALED);
      expect(existsSync(sessionPath)).toBe(false);
    } finally {
      releaseWrap.resolve();
      await engine.destroy();
    }
  });
});
