import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { MakeDirectoryOptions, PathLike } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AuditEventType,
  type CallerContext,
  ErrorCode,
  SESSION_FILE_NAME,
  type SessionFile,
  VAULT_DB_NAME,
  VAULT_DIR_NAME,
  VaultError,
} from "@harpoc/shared";
import {
  resetJobWrapperProbeForTests,
  resolveJobWrapper,
  setJobWrapperUnavailableHandler,
  VaultEngine,
} from "@harpoc/core";
import { allZero, expectVaultError } from "@harpoc/test-utils";
import {
  createEngine,
  loadUnlockedEngine,
  refuseEmptyVaultDir,
  resolveSecretId,
  resolveVaultDir,
  unlockEngineWithKey,
  vaultDirEntries,
} from "./vault-loader.js";
import { registerLockCommand } from "../commands/lock.js";
import { registerSecretListCommand } from "../commands/secret/list.js";
import { buildCli, spyCli, type CliSpies } from "../__fixtures__/cli-harness.js";
import { sealedVault } from "../__fixtures__/sealed-vault.js";

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, homedir: vi.fn(actual.homedir) };
});

// Core's session manager makes its lock directory through this mock too: @harpoc/core links
// outside every node_modules, so vitest runs its built files itself.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, mkdirSync: vi.fn(actual.mkdirSync) };
});

const actualFs = await vi.importActual<typeof import("node:fs")>("node:fs");

let tempDir: string;

beforeEach(() => {
  tempDir = join(tmpdir(), `harpoc-vl-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
});

afterEach(() => {
  vi.mocked(homedir).mockReset();
  vi.mocked(mkdirSync).mockReset();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

const FLAG_AS_PATH =
  "--vault-dir: a flag, not a path (give a path that starts with a dash as ./-name)";
const LEADING_WHITE_SPACE =
  "--vault-dir: a path that begins with white space (give such a directory by its absolute path)";
const LOCK_DIR_FAILURE = "zq-foreign-lock-dir-failure";

function lockDirAttempts(sessionPath: string): number {
  return vi.mocked(mkdirSync).mock.calls.filter(([p]) => p === `${sessionPath}.lock`).length;
}

/** Run `fn` with `dir` as the working directory, restored afterwards. */
function inCwd<T>(dir: string, fn: () => T): T {
  const saved = process.cwd();
  process.chdir(dir);
  try {
    return fn();
  } finally {
    process.chdir(saved);
  }
}

describe("resolveVaultDir", () => {
  it("returns explicit path when provided", () => {
    const explicit = join(tempDir, "custom-vault");
    expect(resolveVaultDir(explicit)).toBe(explicit);
  });

  it.each(["", "  "])("refuses an empty --vault-dir (%j) as INVALID_INPUT", async (value) => {
    const err = await expectVaultError(() => resolveVaultDir(value), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe("--vault-dir: empty path");
  });

  it.each(["--http", "-x", "--json"])(
    "refuses a flag Commander took as the --vault-dir path (%j) as INVALID_INPUT",
    async (value) => {
      const err = await expectVaultError(() => resolveVaultDir(value), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(FLAG_AS_PATH);
    },
  );

  it("accepts a dash-led path written as ./-name", () => {
    expect(resolveVaultDir("./-vault")).toBe("./-vault");
  });

  it.each([
    ["a space", " x"],
    ["a tab", "\tx"],
    ["a no-break space", "\u00a0x"],
  ])(
    "refuses a --vault-dir that begins with white space (%s) as INVALID_INPUT",
    async (_, value) => {
      const err = await expectVaultError(() => resolveVaultDir(value), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(LEADING_WHITE_SPACE);
    },
  );

  it("takes a --vault-dir that ends with white space as given", () => {
    expect(resolveVaultDir("x ")).toBe("x ");
  });

  it("falls back to the home vault with no flag and no .harpoc in the working directory", () => {
    const cwd = join(tempDir, "cwd");
    mkdirSync(cwd);
    vi.mocked(homedir).mockReturnValue(join(tempDir, "home"));
    expect(inCwd(cwd, () => resolveVaultDir())).toBe(join(homedir(), VAULT_DIR_NAME));
  });

  it("prefers a .harpoc directory in the working directory over the home vault", () => {
    const cwd = join(tempDir, "cwd");
    mkdirSync(join(cwd, VAULT_DIR_NAME), { recursive: true });
    mkdirSync(join(tempDir, "home", VAULT_DIR_NAME), { recursive: true });
    vi.mocked(homedir).mockReturnValue(join(tempDir, "home"));
    const [resolved, expected] = inCwd(cwd, () => [
      resolveVaultDir(),
      join(process.cwd(), VAULT_DIR_NAME),
    ]);
    expect(resolved).toBe(expected);
    expect(resolved).not.toBe(join(homedir(), VAULT_DIR_NAME));
  });
});

describe("refuseEmptyVaultDir (the root preAction hook)", () => {
  let spies: CliSpies;

  const run = buildCli((program) => {
    program.hook("preAction", refuseEmptyVaultDir);
    registerLockCommand(program);
    registerSecretListCommand(program.command("secret"));
  });

  beforeEach(() => {
    vi.mocked(homedir).mockReturnValue(join(tempDir, "home"));
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it('refuses `lock --vault-dir ""` with the INVALID_INPUT line and exit 1', async () => {
    await expect(run(["--vault-dir", "", "lock"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([["Error: [INVALID_INPUT] --vault-dir: empty path"]]);
  });

  it('refuses `secret list --vault-dir "  " --json` through the JSON envelope', async () => {
    await expect(run(["secret", "list", "--vault-dir", "  ", "--json"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "INVALID_INPUT", message: "--vault-dir: empty path" })],
    ]);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it.each([
    { label: "lock --vault-dir --http", args: ["--vault-dir", "--http", "lock"] },
    { label: "lock --vault-dir -x", args: ["--vault-dir", "-x", "lock"] },
    { label: "secret list --vault-dir --json", args: ["secret", "list", "--vault-dir", "--json"] },
  ])("refuses $label with the INVALID_INPUT line and exit 1", async ({ args }) => {
    await expect(run(args)).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${FLAG_AS_PATH}`]]);
  });

  it("refuses `secret list --json --vault-dir -x` through the JSON envelope", async () => {
    await expect(run(["secret", "list", "--json", "--vault-dir", "-x"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "INVALID_INPUT", message: FLAG_AS_PATH })],
    ]);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("refuses `lock --vault-dir=-x` with the INVALID_INPUT line and exit 1", async () => {
    await expect(run(["--vault-dir=-x", "lock"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${FLAG_AS_PATH}`]]);
  });

  it('refuses `lock --vault-dir " x"` with the INVALID_INPUT line and exit 1', async () => {
    await expect(run(["--vault-dir", " x", "lock"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${LEADING_WHITE_SPACE}`]]);
  });
});

describe("vaultDirEntries", () => {
  it("answers a regular file at the session path as one", () => {
    writeFileSync(join(tempDir, SESSION_FILE_NAME), "");
    expect(vaultDirEntries(tempDir)).toEqual({ regularFile: true, database: false });
  });

  it.skipIf(process.platform === "win32")(
    "answers nothing there where the vault directory is a file (ENOTDIR; POSIX: win32 answers ENOENT for a path through a file)",
    () => {
      const file = join(tempDir, "not-a-directory");
      writeFileSync(file, "");
      expect(vaultDirEntries(file)).toEqual({ regularFile: false, database: false });
    },
  );
});

describe("createEngine", () => {
  it("returns a VaultEngine instance", () => {
    const engine = createEngine(tempDir);
    expect(engine).toBeInstanceOf(VaultEngine);
  });

  it("wires the job-wrapper warning seam to console.error", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      createEngine(tempDir);
      // The engine installed the loader's callback process-wide; drive the module to its
      // first win32 unavailable verdict through the seams — no csc on the candidate list.
      resetJobWrapperProbeForTests();
      await resolveJobWrapper({
        platform: "win32",
        cacheDirs: [tempDir],
        compilerCandidates: [],
        probeBinary: () => false,
      });
      expect(errorSpy).toHaveBeenCalledWith(
        "Warning: the Windows job wrapper is unavailable (csc.exe not found under Microsoft.NET Framework v4.0.30319); spawns run on the taskkill tier and strict_tree_exit secrets refuse",
      );
    } finally {
      errorSpy.mockRestore();
      setJobWrapperUnavailableHandler(null);
      resetJobWrapperProbeForTests();
    }
  });
});

describe("loadUnlockedEngine", () => {
  /** A vault whose session file a setup engine wrote, then rewritten with `overrides`; its path. */
  async function vaultWithSession(overrides: Partial<SessionFile>): Promise<string> {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const setupEngine = new VaultEngine({ dbPath, sessionPath });
    try {
      await setupEngine.initVault("test-password");
    } finally {
      await setupEngine.destroy();
    }
    const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    writeFileSync(sessionPath, JSON.stringify({ ...stored, ...overrides }));
    return sessionPath;
  }

  it("returns unlocked engine when session is active", async () => {
    // First init a vault to create a valid session
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const setupEngine = new VaultEngine({ dbPath, sessionPath });
    await setupEngine.initVault("test-password");
    await setupEngine.destroy();

    // Now load via the utility
    const engine = await loadUnlockedEngine(tempDir);
    expect(engine.getState()).toBe("unlocked");
    await engine.destroy();
  });

  it("throws VAULT_LOCKED when no valid session exists", async () => {
    await sealedVault(tempDir, "test-password");

    await expectVaultError(() => loadUnlockedEngine(tempDir), ErrorCode.VAULT_LOCKED);
  });

  it("over an expired session file rejects VAULT_LOCKED and erases the file", async () => {
    const sessionPath = await vaultWithSession({ expires_at: Date.now() - 1_000 });

    await expectVaultError(() => loadUnlockedEngine(tempDir), ErrorCode.VAULT_LOCKED);

    expect(existsSync(sessionPath)).toBe(false);
  });

  it("over a live session file of another vault rejects VAULT_LOCKED and leaves the file as it was", async () => {
    const sessionPath = await vaultWithSession({ vault_id: "another-vault" });
    const before = readFileSync(sessionPath);

    await expectVaultError(() => loadUnlockedEngine(tempDir), ErrorCode.VAULT_LOCKED);

    expect(readFileSync(sessionPath).equals(before)).toBe(true);
  });

  it("beside an expired session file whose lock directory cannot be made (EACCES) the load rejects VAULT_LOCKED after one attempt at the lock, one warning, the file kept", async () => {
    const sessionPath = await vaultWithSession({ expires_at: Date.now() - 1_000 });
    vi.mocked(mkdirSync).mockClear();
    vi.mocked(mkdirSync).mockImplementation(((path: PathLike, options?: MakeDirectoryOptions) => {
      if (path === `${sessionPath}.lock`) {
        throw Object.assign(new Error(LOCK_DIR_FAILURE), { code: "EACCES" });
      }
      return actualFs.mkdirSync(path, options);
    }) as typeof mkdirSync);
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      await expectVaultError(() => loadUnlockedEngine(tempDir), ErrorCode.VAULT_LOCKED);

      expect(lockDirAttempts(sessionPath)).toBe(1);
      expect(errorSpy.mock.calls).toEqual([
        [
          `Warning: keeping the session file: the session lock at ${sessionPath}.lock could not be taken (EACCES)`,
        ],
      ]);
      expect(existsSync(sessionPath)).toBe(true);
    } finally {
      errorSpy.mockRestore();
    }
  }, 30_000);

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "in a vault directory it may not write (0500) an expired file's erase warns once at once and the load still rejects VAULT_LOCKED (POSIX, not as root)",
    async () => {
      const sessionPath = await vaultWithSession({ expires_at: Date.now() - 1_000 });
      vi.mocked(mkdirSync).mockClear();
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      chmodSync(tempDir, 0o500);
      try {
        await expectVaultError(() => loadUnlockedEngine(tempDir), ErrorCode.VAULT_LOCKED);

        expect(lockDirAttempts(sessionPath)).toBe(1);
        expect(errorSpy.mock.calls).toEqual([
          [
            `Warning: keeping the session file: the session lock at ${sessionPath}.lock could not be taken (EACCES)`,
          ],
        ]);
      } finally {
        chmodSync(tempDir, 0o700);
        errorSpy.mockRestore();
      }
    },
  );

  it("in memory mode installs the administrator's session and leaves its file on lock", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const setupEngine = new VaultEngine({ dbPath, sessionPath });
    try {
      await setupEngine.initVault("test-password");
    } finally {
      await setupEngine.destroy();
    }

    const engine = await loadUnlockedEngine(tempDir, { sessionMode: "memory" });
    try {
      expect(engine.getState()).toBe("unlocked");
      await engine.lock();
      expect(engine.getState()).toBe("sealed");
      expect(existsSync(sessionPath)).toBe(true);
    } finally {
      await engine.destroy();
    }
  });
});

describe("unlockEngineWithKey", () => {
  const KEY_BYTES = Array.from({ length: 32 }, (_, i) => i + 1);
  // Every assertion on a key is a boolean: a red never echoes a byte of it.

  it("hands the key itself to unlockWithKey, returns that engine and wipes the key after the call", async () => {
    let seen: number[] | undefined;
    const unlock = vi
      .spyOn(VaultEngine.prototype, "unlockWithKey")
      .mockImplementation(async (bytes: Uint8Array) => {
        seen = Array.from(bytes);
      });
    const key = Uint8Array.from(KEY_BYTES);
    try {
      const engine = await unlockEngineWithKey(tempDir, key);
      try {
        expect(engine).toBeInstanceOf(VaultEngine);
        expect(unlock).toHaveBeenCalledTimes(1);
        expect(unlock.mock.calls[0]?.[0] === key).toBe(true);
        expect(unlock.mock.contexts[0]).toBe(engine);
        expect(seen !== undefined && Buffer.from(seen).equals(Buffer.from(KEY_BYTES))).toBe(true);
        expect(allZero(key)).toBe(true);
      } finally {
        await engine.destroy();
      }
    } finally {
      unlock.mockRestore();
    }
  });

  it("a refused unlock destroys that engine, wipes the key and rethrows the refusal", async () => {
    const refusal = VaultError.invalidUnlockKey();
    const unlock = vi.spyOn(VaultEngine.prototype, "unlockWithKey").mockRejectedValue(refusal);
    const destroy = vi.spyOn(VaultEngine.prototype, "destroy");
    const key = Uint8Array.from(KEY_BYTES);
    try {
      const err = await expectVaultError(
        () => unlockEngineWithKey(tempDir, key),
        ErrorCode.INVALID_UNLOCK_KEY,
      );

      expect(err).toBe(refusal);
      expect(destroy).toHaveBeenCalledTimes(1);
      expect(destroy.mock.contexts[0]).toBe(unlock.mock.contexts[0]);
      expect(allZero(key)).toBe(true);
    } finally {
      unlock.mockRestore();
      destroy.mockRestore();
    }
  });

  it("unlocks a real sealed vault from the key it enrolled, and wipes the key", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const setupEngine = new VaultEngine({ dbPath, sessionPath });
    let key: Uint8Array;
    try {
      await setupEngine.initVault("test-password");
      key = await setupEngine.enrollUnlockKey();
      await setupEngine.lock();
    } finally {
      await setupEngine.destroy();
    }

    const engine = await unlockEngineWithKey(tempDir, key);
    try {
      expect(engine.getState()).toBe("unlocked");
      expect(allZero(key)).toBe(true);
    } finally {
      await engine.destroy();
    }
  });

  it("in memory mode unlocks a real sealed vault from its key and writes no session file", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const setupEngine = new VaultEngine({ dbPath, sessionPath });
    let key: Uint8Array;
    try {
      await setupEngine.initVault("test-password");
      key = await setupEngine.enrollUnlockKey();
      await setupEngine.lock();
    } finally {
      await setupEngine.destroy();
    }
    expect(existsSync(sessionPath)).toBe(false);

    const engine = await unlockEngineWithKey(tempDir, key, { sessionMode: "memory" });
    try {
      expect(engine.getState()).toBe("unlocked");
      expect(existsSync(sessionPath)).toBe(false);
    } finally {
      await engine.destroy();
    }
  });
});

describe("resolveSecretId", () => {
  it("returns the internal UUID for a valid handle", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const engine = new VaultEngine({ dbPath, sessionPath });
    await engine.initVault("test-password");

    await engine.createSecret({
      name: "my-secret",
      type: "api_key",
      value: new Uint8Array(Buffer.from("val")),
    });

    const id = await resolveSecretId(engine, "secret://my-secret");
    // UUID format: 8-4-4-4-12
    expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

    await engine.destroy();
  });

  it("throws when vault is not unlocked", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const engine = new VaultEngine({ dbPath, sessionPath });

    await expectVaultError(() => resolveSecretId(engine, "secret://any"), ErrorCode.VAULT_LOCKED);
  });

  it("a failed probe with a caller leaves an attributed secret.read row", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const engine = new VaultEngine({ dbPath, sessionPath });
    await engine.initVault("test-password");
    const caller: CallerContext = {
      principal_type: "agent",
      principal_id: "bob",
      interface: "cli",
    };

    await expectVaultError(
      () => resolveSecretId(engine, "secret://nope", caller),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const row = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .find((r) => !r.success);
    expect(row?.principal_id).toBe("bob");
    expect(row?.secret_id).toBeNull();
    expect(row?.detail).toEqual({
      handle: "secret://nope",
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "cli",
    });

    await engine.destroy();
  });

  it("a failed probe lands under the event type the command passes", async () => {
    const dbPath = join(tempDir, VAULT_DB_NAME);
    const sessionPath = join(tempDir, "session.json");
    const engine = new VaultEngine({ dbPath, sessionPath });
    await engine.initVault("test-password");
    const caller: CallerContext = {
      principal_type: "agent",
      principal_id: "bob",
      interface: "cli",
    };

    await expectVaultError(
      () => resolveSecretId(engine, "secret://nope", caller, AuditEventType.CERT_RENEW),
      ErrorCode.SECRET_NOT_FOUND,
    );

    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_READ })).toHaveLength(0);
    const row = engine.queryAudit({ eventType: AuditEventType.CERT_RENEW }).find((r) => !r.success);
    expect(row?.principal_id).toBe("bob");
    expect(row?.secret_id).toBeNull();
    expect(row?.detail).toEqual({
      handle: "secret://nope",
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "cli",
    });

    await engine.destroy();
  });
});
