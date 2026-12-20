import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import type { MakeDirectoryOptions, PathLike } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AuditEventType,
  SESSION_FILE_NAME,
  VAULT_DB_NAME,
  VAULT_VERSION,
  type SessionFile,
} from "@harpoc/shared";
import {
  SqliteStore,
  VaultEngine,
  createSessionKeyProtector,
  databaseHoldsVault,
} from "@harpoc/core";
import { expectAbsent } from "@harpoc/test-utils";

const { mockPromptPassword } = vi.hoisted(() => ({ mockPromptPassword: vi.fn() }));

vi.mock("../utils/prompt.js", () => ({ promptPassword: mockPromptPassword }));

// Core's session manager unlinks and makes its lock directory through this mock too: @harpoc/core
// links outside every node_modules, so vitest runs its built files itself.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, unlinkSync: vi.fn(actual.unlinkSync), mkdirSync: vi.fn(actual.mkdirSync) };
});

import { registerInitCommand } from "./init.js";
import { registerUnlockCommand } from "./unlock.js";
import { registerLockCommand } from "./lock.js";
import { buildCli, spyCli, type CliSpies } from "../__fixtures__/cli-harness.js";
import { sealedVault } from "../__fixtures__/sealed-vault.js";

const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");

const PASSWORD = "vault-commands-pw-1";
const UUID_V7 = /[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/;
const ERASED = "OK: Vault locked. No session could be loaded; the session file was erased.";
const FOREIGN_VAULT_META = "CREATE TABLE other.vault_meta (key TEXT, data TEXT);";
const LOAD_FAILURE_TEXT = "zq-foreign-load-failure";
const UNLINK_FAILURE_TEXT = "zq-foreign-unlink-failure";
const KEYSTORE_BY_DEFAULT =
  createSessionKeyProtector(process.platform, {
    ...process.env,
    HARPOC_SESSION_KEYSTORE: undefined,
  }).scheme !== "none";

let tempDir: string;
let vaultDir: string;
let spies: CliSpies;

function run(args: string[]): Promise<void> {
  return buildCli(
    (program) => {
      registerInitCommand(program);
      registerUnlockCommand(program);
      registerLockCommand(program);
    },
    ["--vault-dir", vaultDir],
  )(args);
}

function answer(...values: string[]): void {
  for (const value of values) mockPromptPassword.mockResolvedValueOnce(value);
}

const dbPath = (): string => join(vaultDir, VAULT_DB_NAME);
const sessionPath = (): string => join(vaultDir, SESSION_FILE_NAME);

/** A vault created through the engine and left unlocked (initVault writes the session file). */
async function unlockedVault(): Promise<void> {
  mkdirSync(vaultDir, { recursive: true });
  const engine = new VaultEngine({ dbPath: dbPath(), sessionPath: sessionPath() });
  await engine.initVault(PASSWORD);
  await engine.destroy();
}

/** A vault in `tempDir/other`, left unlocked: the path of its session file. */
async function otherVaultSession(): Promise<string> {
  const otherDir = join(tempDir, "other");
  mkdirSync(otherDir);
  const other = new VaultEngine({
    dbPath: join(otherDir, VAULT_DB_NAME),
    sessionPath: join(otherDir, SESSION_FILE_NAME),
  });
  try {
    await other.initVault(PASSWORD);
  } finally {
    await other.destroy();
  }
  return join(otherDir, SESSION_FILE_NAME);
}

/**
 * A rollback-mode database of another application at the vault's path, one table of its own and
 * what `extra` makes in it, made through a scratch store's handle: better-sqlite3 stays out of
 * this package.
 */
function foreignDatabase(extra = ""): void {
  mkdirSync(vaultDir, { recursive: true });
  const scratch = new SqliteStore(join(tempDir, "scratch.db"));
  try {
    scratch.db.prepare("ATTACH DATABASE ? AS other").run(dbPath());
    scratch.db.exec(
      `CREATE TABLE other.notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO other.notes (body) VALUES ('kept'); ${extra} DETACH DATABASE other;`,
    );
  } finally {
    scratch.close();
  }
}

/** The stored session file rewritten with `overrides`. */
function rewriteSession(overrides: Partial<SessionFile>): void {
  const stored = JSON.parse(readFileSync(sessionPath(), "utf8")) as SessionFile;
  writeFileSync(sessionPath(), JSON.stringify({ ...stored, ...overrides }));
}

beforeEach(() => {
  mockPromptPassword.mockReset();
  tempDir = join(tmpdir(), `harpoc-vc-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  vaultDir = join(tempDir, "vault");
  spies = spyCli();
});

afterEach(() => {
  vi.mocked(unlinkSync).mockReset();
  vi.mocked(mkdirSync).mockReset();
  spies.restore();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("harpoc init", () => {
  // The rows with a budget run the real 2 GiB Argon2id; "erases the session file" ran past cli's
  // 30 s on the loaded windows-latest Node 22 leg (ci.yml run 44122742613), so the budget is 120 s.
  it("creates the vault and its session, prompting twice", async () => {
    answer(PASSWORD, PASSWORD);
    await run(["init"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([
      [expect.stringMatching(new RegExp(`^OK: Vault created \\(${UUID_V7.source}\\)$`))],
    ]);
    expect(mockPromptPassword.mock.calls).toEqual([
      ["Choose a master password: "],
      ["Confirm password: "],
    ]);
    expect(existsSync(dbPath())).toBe(true);
    expect(existsSync(sessionPath())).toBe(true);
  }, 120_000);

  it("refuses an existing vault before prompting and leaves its database untouched", async () => {
    await sealedVault(vaultDir, PASSWORD);
    const before = readFileSync(dbPath());
    const entries = readdirSync(vaultDir);
    await expect(run(["init"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls[0]).toEqual([1]);
    expect(spies.errorSpy).toHaveBeenNthCalledWith(
      1,
      `Error: a vault already exists at ${dbPath()}.\n` +
        `Use 'harpoc unlock' to open it. To start over, delete the vault directory manually.`,
    );
    expect(mockPromptPassword).toHaveBeenCalledTimes(0);
    expect(readFileSync(dbPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir)).toEqual(entries);
  }, 120_000);

  const NO_VAULT = [
    ["a schema-only database (a store opened and closed)", () => new SqliteStore(dbPath()).close()],
    ["an empty file", () => writeFileSync(dbPath(), "")],
  ] as const;

  it.each(NO_VAULT)(
    "over %s prompts twice and creates the vault there",
    async (_, make) => {
      mkdirSync(vaultDir, { recursive: true });
      make();
      answer(PASSWORD, PASSWORD);

      await run(["init"]);

      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      expect(spies.errorSpy.mock.calls).toEqual([
        [expect.stringMatching(new RegExp(`^OK: Vault created \\(${UUID_V7.source}\\)$`))],
      ]);
      expect(mockPromptPassword).toHaveBeenCalledTimes(2);
      expect(databaseHoldsVault(dbPath())).toBe(true);
    },
    120_000,
  );

  it("refuses a file that is no database before prompting: DATABASE_ERROR naming SQLite's code, exit 1, the file untouched", async () => {
    mkdirSync(vaultDir, { recursive: true });
    writeFileSync(dbPath(), randomBytes(4096));
    const before = readFileSync(dbPath());

    await expect(run(["init"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [DATABASE_ERROR] Database error: Failed to open database (SQLITE_NOTADB)"],
    ]);
    expect(mockPromptPassword).toHaveBeenCalledTimes(0);
    expect(readFileSync(dbPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir)).toEqual([VAULT_DB_NAME]);
  });

  it("refuses a database that is no vault's before prompting: DATABASE_ERROR (not a vault), exit 1, the file untouched", async () => {
    foreignDatabase();
    const before = readFileSync(dbPath());
    expect([before[18], before[19]]).toEqual([1, 1]);

    await expect(run(["init"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [DATABASE_ERROR] Database error: Failed to open database (not a vault)"],
    ]);
    expect(mockPromptPassword).toHaveBeenCalledTimes(0);
    expect(readFileSync(dbPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir)).toEqual([VAULT_DB_NAME]);
  });

  it("refuses a database whose vault_meta is another application's before prompting: DATABASE_ERROR (not a vault), exit 1, the file untouched", async () => {
    foreignDatabase(FOREIGN_VAULT_META);
    const before = readFileSync(dbPath());
    expect([before[18], before[19]]).toEqual([1, 1]);

    await expect(run(["init"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [DATABASE_ERROR] Database error: Failed to open database (not a vault)"],
    ]);
    expect(mockPromptPassword).toHaveBeenCalledTimes(0);
    expect(readFileSync(dbPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir)).toEqual([VAULT_DB_NAME]);
  });

  it("refuses a mismatched confirmation and creates no database", async () => {
    answer(PASSWORD, "another-password");
    await expect(run(["init"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls[0]).toEqual([1]);
    expect(spies.errorSpy).toHaveBeenNthCalledWith(1, "Error: Passwords do not match.");
    expect(existsSync(dbPath())).toBe(false);
  });

  it("refuses an empty password before the confirmation and creates no database", async () => {
    answer("");
    await expect(run(["init"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls[0]).toEqual([1]);
    expect(spies.errorSpy).toHaveBeenNthCalledWith(1, "Error: Password cannot be empty.");
    expect(mockPromptPassword).toHaveBeenCalledTimes(1);
    expect(existsSync(dbPath())).toBe(false);
  });
});

describe("harpoc unlock", () => {
  it("writes the session file", async () => {
    await sealedVault(vaultDir, PASSWORD);
    expect(existsSync(sessionPath())).toBe(false);
    answer(PASSWORD);
    await run(["unlock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Vault unlocked."]]);
    expect(mockPromptPassword.mock.calls).toEqual([[]]);
    expect(existsSync(sessionPath())).toBe(true);
  }, 120_000);

  it("refuses a wrong password and writes no session", async () => {
    await sealedVault(vaultDir, PASSWORD);
    answer("wrong-password");
    await expect(run(["unlock"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([["Error: Invalid password."]]);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it("locks the account out after five wrong passwords, the right one included", async () => {
    await sealedVault(vaultDir, PASSWORD);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      for (let attempt = 0; attempt < 5; attempt++) {
        answer("wrong-password");
        await expect(run(["unlock"])).rejects.toThrow("process.exit");
      }
      answer(PASSWORD);
      await expect(run(["unlock"])).rejects.toThrow("process.exit");
    } finally {
      vi.useRealTimers();
    }
    expect(spies.exitSpy.mock.calls).toEqual(Array.from({ length: 6 }, () => [1]));
    expect(spies.errorSpy.mock.calls).toEqual([
      ...Array.from({ length: 5 }, () => ["Error: Invalid password."]),
      ["Error: Account locked. Try again in 30s."],
    ]);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it("over a file that is no database: DATABASE_ERROR naming SQLite's code, exit 1", async () => {
    mkdirSync(vaultDir, { recursive: true });
    writeFileSync(dbPath(), randomBytes(4096));
    answer(PASSWORD);

    await expect(run(["unlock"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [DATABASE_ERROR] Database error: Failed to open database (SQLITE_NOTADB)"],
    ]);
  });

  it("over a database that is no vault's: DATABASE_ERROR (not a vault), exit 1, the file untouched", async () => {
    foreignDatabase();
    const before = readFileSync(dbPath());
    answer(PASSWORD);

    await expect(run(["unlock"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [DATABASE_ERROR] Database error: Failed to open database (not a vault)"],
    ]);
    expect(readFileSync(dbPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir)).toEqual([VAULT_DB_NAME]);
  });

  it("over a database whose vault_meta is another application's: DATABASE_ERROR (not a vault), exit 1, the file untouched", async () => {
    foreignDatabase(FOREIGN_VAULT_META);
    const before = readFileSync(dbPath());
    answer(PASSWORD);

    await expect(run(["unlock"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [DATABASE_ERROR] Database error: Failed to open database (not a vault)"],
    ]);
    expect(readFileSync(dbPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir)).toEqual([VAULT_DB_NAME]);
  });
});

describe("harpoc lock", () => {
  it("erases the session file", async () => {
    await unlockedVault();
    expect(existsSync(sessionPath())).toBe(true);
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Vault locked."]]);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it("on a sealed vault it answers that there was no session file", async () => {
    await sealedVault(vaultDir, PASSWORD);
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Vault locked. There was no session file."]]);
    expect(existsSync(dbPath())).toBe(true);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it("over an expired session file erases it and writes no vault.lock row", async () => {
    await unlockedVault();
    rewriteSession({ expires_at: Date.now() - 1_000 });
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([[ERASED]]);
    expect(existsSync(sessionPath())).toBe(false);

    const reader = new VaultEngine({ dbPath: dbPath(), sessionPath: sessionPath() });
    try {
      await reader.unlock(PASSWORD);
      const locks = reader.queryAudit({ eventType: AuditEventType.VAULT_LOCK });
      expect(locks.map((row) => row.session_id)).toEqual([]);
    } finally {
      await reader.destroy();
    }
  }, 120_000);

  it("over a session file that is not JSON erases it", async () => {
    await sealedVault(vaultDir, PASSWORD);
    writeFileSync(sessionPath(), "not a session file");
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([[ERASED]]);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it.skipIf(!KEYSTORE_BY_DEFAULT)(
    "over a live none-protected session file, typed without HARPOC_SESSION_KEYSTORE=off, erases it (skipped where the default protector is the none protector, which loads it)",
    async () => {
      await unlockedVault();
      const stored = JSON.parse(readFileSync(sessionPath(), "utf8")) as SessionFile;
      expect(stored.key_protection).toBe("none");
      expect(Date.now() < stored.expires_at).toBe(true);
      const keystoreSwitch = process.env.HARPOC_SESSION_KEYSTORE;
      delete process.env.HARPOC_SESSION_KEYSTORE;
      try {
        await run(["lock"]);
      } finally {
        if (keystoreSwitch === undefined) delete process.env.HARPOC_SESSION_KEYSTORE;
        else process.env.HARPOC_SESSION_KEYSTORE = keystoreSwitch;
      }
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      expect(spies.errorSpy.mock.calls).toEqual([[ERASED]]);
      expect(existsSync(sessionPath())).toBe(false);
    },
    120_000,
  );

  it("on a --vault-dir that does not exist answers VAULT_NOT_FOUND at once and creates nothing", async () => {
    const started = Date.now();
    await expect(run(["lock"])).rejects.toThrow("process.exit");
    const elapsed = Date.now() - started;
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: No vault found. Run 'harpoc init' to create one."],
    ]);
    expect(elapsed).toBeLessThan(2_000);
    expect(existsSync(vaultDir)).toBe(false);
    expect(readdirSync(tempDir)).toEqual([]);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "in a vault directory it may not write (0500) the failed erase of a live session is SESSION_FILE_ERROR naming EACCES, exit 1 (POSIX, not as root)",
    async () => {
      await unlockedVault();
      chmodSync(vaultDir, 0o500);
      try {
        await expect(run(["lock"])).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
          "Error: [SESSION_FILE_ERROR] Session file error: Failed to erase session: EACCES",
        ]);
        expect(existsSync(sessionPath())).toBe(true);
      } finally {
        chmodSync(vaultDir, 0o700);
      }
    },
    120_000,
  );

  it("over a directory at the session path the failed erase is SESSION_FILE_ERROR naming its code, exit 1", async () => {
    await sealedVault(vaultDir, PASSWORD);
    mkdirSync(sessionPath());
    await expect(run(["lock"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        expect.stringMatching(
          /^Error: \[SESSION_FILE_ERROR\] Session file error: Failed to erase session: (EPERM|EISDIR)$/,
        ),
      ],
    ]);
    expect(statSync(sessionPath()).isDirectory()).toBe(true);
  }, 120_000);

  it.skipIf(process.platform === "win32")(
    "with a FIFO at the session path beside the database it answers at once that the session file was erased, the FIFO gone (POSIX: win32 has no mkfifo)",
    async () => {
      await sealedVault(vaultDir, PASSWORD);
      execFileSync("mkfifo", [sessionPath()], { timeout: 5_000 });
      const pending = run(["lock"]);
      try {
        const answered = await Promise.race([
          pending.then(() => "answered"),
          new Promise<string>((resolve) => setTimeout(() => resolve("waiting"), 3_000)),
        ]);
        expect(answered).toBe("answered");
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        expect(spies.errorSpy.mock.calls).toEqual([[ERASED]]);
        expect(existsSync(sessionPath())).toBe(false);
      } finally {
        try {
          closeSync(openSync(sessionPath(), constants.O_WRONLY | constants.O_NONBLOCK));
        } catch {
          /* no reader waits */
        }
        await pending.catch(() => undefined);
      }
    },
    120_000,
  );

  it("over a vault that refuses to open says why and still erases the session file", async () => {
    await unlockedVault();
    const store = new SqliteStore(dbPath());
    store.setMeta("vault_version", "99.0.0");
    store.close();
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        `Warning: [VAULT_CORRUPTED] Vault corrupted: Vault version 99.0.0 is newer than supported ${VAULT_VERSION}`,
      ],
      [ERASED],
    ]);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it.each([
    ["EIO", "EIO"],
    [LOAD_FAILURE_TEXT, "unknown error"],
  ])(
    "where loadSession throws an error with the code %s, lock warns naming %s and still locks",
    async (code, named) => {
      await sealedVault(vaultDir, PASSWORD);
      const load = vi
        .spyOn(VaultEngine.prototype, "loadSession")
        .mockRejectedValueOnce(Object.assign(new Error(LOAD_FAILURE_TEXT), { code }));
      try {
        await run(["lock"]);
      } finally {
        load.mockRestore();
      }
      expectAbsent(spies.stderr(), LOAD_FAILURE_TEXT, "stderr");
      expect(spies.errorSpy.mock.calls).toEqual([
        [`Warning: the session could not be loaded (${named})`],
        ["OK: Vault locked. There was no session file."],
      ]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    },
    120_000,
  );

  /** `step`, another process's, run once where lock's erase first makes the session lock's directory. */
  function atTheEraseLock(step: () => void): void {
    const lockPath = `${sessionPath()}.lock`;
    let pending = true;
    vi.mocked(mkdirSync).mockImplementation(((path: PathLike, options?: MakeDirectoryOptions) => {
      if (pending && path === lockPath) {
        pending = false;
        step();
      }
      return actualFs.mkdirSync(path, options);
    }) as typeof mkdirSync);
  }

  it("over a session another process writes while lock runs, its copy renamed into place as lock's erase takes the session lock, erases it and says the session file was erased", async () => {
    await unlockedVault();
    const copy = join(vaultDir, `.${SESSION_FILE_NAME}.tmp.999.0`);
    renameSync(sessionPath(), copy);
    atTheEraseLock(() => actualFs.renameSync(copy, sessionPath()));
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([[ERASED]]);
    expect(existsSync(sessionPath())).toBe(false);
    expect(existsSync(copy)).toBe(false);
  }, 120_000);

  it("over an expired session file another process erases before lock's erase, says there was no session file", async () => {
    await unlockedVault();
    rewriteSession({ expires_at: Date.now() - 1_000 });
    atTheEraseLock(() => actualFs.unlinkSync(sessionPath()));
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Vault locked. There was no session file."]]);
    expect(existsSync(sessionPath())).toBe(false);
  }, 120_000);

  it("over a session file beside no database erases it and creates nothing", async () => {
    const session = await otherVaultSession();
    mkdirSync(vaultDir);
    copyFileSync(session, sessionPath());
    await run(["lock"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([[ERASED]]);
    expect(existsSync(sessionPath())).toBe(false);
    expect(readdirSync(vaultDir)).toEqual([]);
  }, 120_000);

  it("over a session file beside no database whose unlink fails, the erase is SESSION_FILE_ERROR naming EACCES, exit 1, the file left", async () => {
    const session = await otherVaultSession();
    mkdirSync(vaultDir);
    copyFileSync(session, sessionPath());
    const actualUnlink = (await vi.importActual<typeof import("node:fs")>("node:fs")).unlinkSync;
    vi.mocked(unlinkSync).mockImplementation((path) => {
      if (path === sessionPath()) {
        throw Object.assign(new Error(UNLINK_FAILURE_TEXT), { code: "EACCES" });
      }
      actualUnlink(path);
    });
    try {
      await expect(run(["lock"])).rejects.toThrow("process.exit");
    } finally {
      vi.mocked(unlinkSync).mockImplementation(actualUnlink);
    }
    expectAbsent(spies.stderr(), UNLINK_FAILURE_TEXT, "stderr");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [SESSION_FILE_ERROR] Session file error: Failed to erase session: EACCES"],
    ]);
    expect(existsSync(sessionPath())).toBe(true);
  }, 120_000);

  it("over a session file beside no database whose session lock another holder keeps fresh, lock keeps the file, warns that the lock is held and answers VAULT_NOT_FOUND, exit 1", async () => {
    const session = await otherVaultSession();
    mkdirSync(vaultDir);
    copyFileSync(session, sessionPath());
    const before = readFileSync(sessionPath());
    const lockPath = `${sessionPath()}.lock`;
    mkdirSync(lockPath);
    const renew = setInterval(() => {
      const now = new Date();
      utimesSync(lockPath, now, now);
    }, 50);
    try {
      await expect(run(["lock"])).rejects.toThrow("process.exit");
    } finally {
      clearInterval(renew);
    }
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Warning: keeping the session file: the session lock at ${lockPath} is held`],
      ["Error: No vault found. Run 'harpoc init' to create one."],
    ]);
    expect(readFileSync(sessionPath()).equals(before)).toBe(true);
    expect(readdirSync(vaultDir).sort()).toEqual([SESSION_FILE_NAME, `${SESSION_FILE_NAME}.lock`]);
  }, 120_000);

  /** What stands at the session path: a link's target, a directory's entries, a file's bytes. */
  function atSessionPath(): string {
    const stats = lstatSync(sessionPath());
    if (stats.isSymbolicLink()) return `link to ${readlinkSync(sessionPath())}`;
    if (stats.isDirectory()) return `directory of [${readdirSync(sessionPath()).join(", ")}]`;
    return createHash("sha256").update(readFileSync(sessionPath())).digest("hex");
  }

  const NO_SESSION_FILE = [
    [
      "another tool's session.json",
      () => writeFileSync(sessionPath(), JSON.stringify({ token: "another-tool" })),
    ],
    ["a session.json that is not JSON", () => writeFileSync(sessionPath(), "not a session file")],
    ["a directory at the session path", () => mkdirSync(sessionPath())],
    [
      "a link at the session path",
      () => {
        const target = join(tempDir, "target");
        mkdirSync(target);
        writeFileSync(join(target, "kept"), "KEEP");
        // A junction needs no privilege on win32; elsewhere the type is ignored and a symlink is made.
        symlinkSync(target, sessionPath(), "junction");
      },
    ],
  ] as const;

  it.each(NO_SESSION_FILE)(
    "over %s beside no database answers VAULT_NOT_FOUND, exit 1, and touches nothing",
    async (_, plant) => {
      mkdirSync(vaultDir);
      plant();
      const before = atSessionPath();

      await expect(run(["lock"])).rejects.toThrow("process.exit");

      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        ["Error: No vault found. Run 'harpoc init' to create one."],
      ]);
      expect(atSessionPath()).toBe(before);
      expect(readdirSync(vaultDir)).toEqual([SESSION_FILE_NAME]);
    },
  );

  it("over a dangling link at the session path and a write's temporary copy beside no database answers VAULT_NOT_FOUND, exit 1, and touches neither", async () => {
    mkdirSync(vaultDir);
    // A junction needs no privilege on win32; elsewhere the type is ignored and a symlink is made.
    symlinkSync(join(tempDir, "gone"), sessionPath(), "junction");
    const copy = join(vaultDir, ".session.json.tmp.999.0");
    const copyBytes = randomBytes(64);
    writeFileSync(copy, copyBytes);
    const before = atSessionPath();

    await expect(run(["lock"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: No vault found. Run 'harpoc init' to create one."],
    ]);
    expect(readdirSync(vaultDir).sort()).toEqual([".session.json.tmp.999.0", SESSION_FILE_NAME]);
    expect(atSessionPath()).toBe(before);
    expect(readFileSync(copy).equals(copyBytes)).toBe(true);
  });

  it.skipIf(process.platform === "win32")(
    "over a symbolic link to a session file in another directory beside no database answers VAULT_NOT_FOUND, exit 1, the link and its target untouched (POSIX: a link to a file needs a privilege on win32)",
    async () => {
      const target = await otherVaultSession();
      const targetBytes = readFileSync(target);
      mkdirSync(vaultDir);
      symlinkSync(target, sessionPath());
      const before = atSessionPath();

      await expect(run(["lock"])).rejects.toThrow("process.exit");

      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        ["Error: No vault found. Run 'harpoc init' to create one."],
      ]);
      expect(readdirSync(vaultDir)).toEqual([SESSION_FILE_NAME]);
      expect(atSessionPath()).toBe(before);
      expect(readFileSync(target).equals(targetBytes)).toBe(true);
    },
    120_000,
  );
});
