import {
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
  writeFileSync,
  statSync,
  readdirSync,
} from "node:fs";
import { open } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { DEFAULT_SESSION_TTL_MS, ErrorCode, MAX_SESSION_TTL_MS, VaultError } from "@harpoc/shared";
import { SessionManager } from "./session-manager.js";
import { NoneSessionKeyProtector, createSessionKeyProtector } from "./session-key-protector.js";
import type { SessionKeyProtector } from "./session-key-protector.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, open: vi.fn(actual.open) };
});

const actualFsPromises =
  await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");

const MARKER = "zq-foreign-text-marker";
const KEY_MATERIAL = Buffer.from("harpoc-session-key-material").toString("base64");
const NO_KEYSTORE =
  'the session file was written with key_protection "none": no key store was found on this host';

let sessionDir: string;
let sessionPath: string;
let manager: SessionManager;

function makeValidSession(overrides: Partial<SessionFile> = {}): SessionFile {
  const now = Date.now();
  const b64 = Buffer.from('a]$%^&*(){}:";<>?/.,test').toString("base64");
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
    ...overrides,
  };
}

beforeEach(() => {
  sessionDir = join(tmpdir(), `harpoc-test-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(sessionDir, { recursive: true });
  sessionPath = join(sessionDir, "session.json");
  manager = new SessionManager(sessionPath);
});

afterEach(() => {
  vi.mocked(open).mockReset();
  // Clean up
  rmSync(sessionDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("writeSession / readSession roundtrip", () => {
  it("writes and reads back a valid session", async () => {
    const session = makeValidSession();
    await manager.writeSession(session);

    const read = await manager.readSession();
    expect(read).not.toBeNull();
    expect(read?.session_id).toBe("test-session");
    expect(read?.vault_id).toBe("test-vault");
  });

  it("creates the file", async () => {
    const session = makeValidSession();
    await manager.writeSession(session);
    expect(existsSync(sessionPath)).toBe(true);
  });
});

describe("readSession", () => {
  it("returns null for missing file", async () => {
    const result = await manager.readSession();
    expect(result).toBeNull();
  });

  it("returns null for corrupted JSON", async () => {
    writeFileSync(sessionPath, "not-json{{{", "utf8");
    const result = await manager.readSession();
    expect(result).toBeNull();
  });

  it("returns null for invalid schema", async () => {
    writeFileSync(sessionPath, JSON.stringify({ version: 99 }), "utf8");
    const result = await manager.readSession();
    expect(result).toBeNull();
  });

  it("returns null for expired session", async () => {
    const session = makeValidSession({ expires_at: Date.now() - 1000 });
    await manager.writeSession(session);

    const result = await manager.readSession();
    expect(result).toBeNull();
  });
});

/** A valid session's text padded with trailing spaces to `bytes` bytes: JSON that parses at any length. */
function paddedSession(bytes: number, overrides: Partial<SessionFile> = {}): string {
  const text = JSON.stringify(makeValidSession(overrides));
  return text + " ".repeat(bytes - Buffer.byteLength(text));
}

describe("the reader's bound", () => {
  const OVER_BOUND = "the session file is over 64 KiB: not read, kept";
  let told: string[];

  beforeEach(() => {
    told = [];
    manager = new SessionManager(sessionPath, {
      protector: new NoneSessionKeyProtector(),
      onPermissionRepairFailure: (error) => told.push(error.message),
    });
  });

  it("a session file of 65 536 bytes reads; one of 65 537 reads as none", async () => {
    writeFileSync(sessionPath, paddedSession(65_536));
    expect((await manager.readStoredSession())?.session_id).toBe("test-session");

    writeFileSync(sessionPath, paddedSession(65_537));
    expect(await manager.readStoredSession()).toBeNull();
  });

  it("a padded session past 64 KiB reads as none ten times, told once, the file kept; after a read that succeeds it is told again", async () => {
    const padded = paddedSession(70_000);
    writeFileSync(sessionPath, padded);

    const reads: (SessionFile | null)[] = [];
    for (let i = 0; i < 10; i++) reads.push(await manager.readStoredSession());

    expect(reads).toEqual(Array<null>(10).fill(null));
    expect(told).toEqual([OVER_BOUND]);
    expect(readFileSync(sessionPath, "utf8")).toBe(padded);

    writeFileSync(sessionPath, JSON.stringify(makeValidSession()));
    expect(await manager.readStoredSession()).not.toBeNull();
    writeFileSync(sessionPath, padded);
    expect(await manager.readStoredSession()).toBeNull();
    expect(told).toEqual([OVER_BOUND, OVER_BOUND]);
  });

  it("a padded session past 64 KiB is no session to any reader: no load and no slide, the file byte-identical; expired, every conditional erase keeps it, told once in all, and eraseSession() erases it", async () => {
    const live = paddedSession(70_000);
    writeFileSync(sessionPath, live);

    expect(await manager.readSession()).toBeNull();
    expect(await manager.extendSession(DEFAULT_SESSION_TTL_MS, true)).toBeNull();
    expect(readFileSync(sessionPath, "utf8")).toBe(live);

    const expired = paddedSession(70_000, { expires_at: Date.now() - 1_000 });
    writeFileSync(sessionPath, expired);
    expect(await manager.eraseSessionIf({ expired: true })).toBe("kept");
    expect(
      await manager.eraseSessionIf(
        { expired: true, sessionIds: ["test-session"] },
        { tellUnreadable: true },
      ),
    ).toBe("kept");
    expect(readFileSync(sessionPath, "utf8")).toBe(expired);
    expect(told).toEqual([OVER_BOUND]);

    expect(await manager.eraseSession()).toBe("erased");
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("a file whose handle's stat reads 10 bytes but whose bytes pass 64 KiB reads as none, told once", async () => {
    writeFileSync(sessionPath, paddedSession(70_000));
    vi.mocked(open).mockImplementationOnce(async (...args: Parameters<typeof open>) => {
      const handle = await actualFsPromises.open(...args);
      const stat = handle.stat.bind(handle);
      handle.stat = (async () => Object.assign(await stat(), { size: 10 })) as FileHandle["stat"];
      return handle;
    });

    expect(await manager.readStoredSession()).toBeNull();
    expect(told).toEqual([OVER_BOUND]);
  });
});

describe("extendSession", () => {
  it("extends the expiry", async () => {
    const now = Date.now();
    const session = makeValidSession({ expires_at: now + 5000 });
    await manager.writeSession(session);

    const extended = await manager.extendSession(DEFAULT_SESSION_TTL_MS);
    expect(extended).not.toBeNull();
    expect(extended?.expires_at).toBeGreaterThan(now + 5000);
  });

  it("caps at max_expires_at", async () => {
    const now = Date.now();
    const session = makeValidSession({
      expires_at: now + 5000,
      max_expires_at: now + 10000,
    });
    await manager.writeSession(session);

    // Try to extend by a very long TTL
    const extended = await manager.extendSession(MAX_SESSION_TTL_MS);
    expect(extended).not.toBeNull();
    expect(extended?.expires_at).toBeLessThanOrEqual(now + 10000);
  });

  it("returns null for missing session", async () => {
    const result = await manager.extendSession();
    expect(result).toBeNull();
  });

  it("returns null for expired session", async () => {
    const session = makeValidSession({ expires_at: Date.now() - 1000 });
    await manager.writeSession(session);

    const result = await manager.extendSession();
    expect(result).toBeNull();
  });
});

describe("eraseSession", () => {
  it("deletes the session file", async () => {
    const session = makeValidSession();
    await manager.writeSession(session);
    expect(existsSync(sessionPath)).toBe(true);

    await manager.eraseSession();
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("does not throw for missing file", async () => {
    await expect(manager.eraseSession()).resolves.toBe("absent");
  });
});

describe("createSessionData", () => {
  it("creates a session with correct structure", () => {
    const b64 = Buffer.from("test").toString("base64");
    const session = SessionManager.createSessionData(
      "sid",
      "vid",
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
    );

    expect(session.version).toBe(1);
    expect(session.session_id).toBe("sid");
    expect(session.vault_id).toBe("vid");
    expect(session.expires_at).toBeGreaterThan(session.created_at);
    expect(session.max_expires_at).toBeGreaterThan(session.expires_at);
    expect(session.max_expires_at - session.created_at).toBe(MAX_SESSION_TTL_MS);
    expect(session.wrapped_audit_key).toBe(b64);
  });

  it("accepts custom TTL", () => {
    const b64 = Buffer.from("test").toString("base64");
    const session = SessionManager.createSessionData(
      "sid",
      "vid",
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      b64,
      5000,
    );

    expect(session.expires_at - session.created_at).toBe(5000);
  });
});

// Platform-gated by construction, not by provisioning: POSIX has file modes,
// Windows has the icacls ACL (its real-path pin is session-manager.permissions.test.ts).
describe("file permissions", () => {
  it.skipIf(process.platform === "win32")(
    "session file has mode 0o600 after write (Unix only)",
    async () => {
      const session = makeValidSession();
      await manager.writeSession(session);

      const stats = statSync(sessionPath);
      // 0o600 = owner read/write only
      expect(stats.mode & 0o777).toBe(0o600);
    },
  );

  it.skipIf(process.platform !== "win32")(
    "writes the session file through the icacls step on Windows (Windows only)",
    async () => {
      const session = makeValidSession();
      // writeSession internally calls icacls on Windows — should not throw
      await manager.writeSession(session);
      expect(existsSync(sessionPath)).toBe(true);
    },
  );
});

describe("secure erase", () => {
  /**
   * Both cases below assert only that the file is gone, so replacing the
   * random-byte overwrite with a bare `unlinkSync` stayed green while `harpoc
   * lock` left the raw session key recoverable from the freed blocks — the one
   * property the erase exists for.
   *
   * A descriptor held open across the erase survives the unlink, so the bytes
   * the erase actually wrote to disk can be read back without mocking `node:fs`.
   */
  it("overwrites the key material before unlinking", async () => {
    const session = makeValidSession({ session_key: KEY_MATERIAL });
    await manager.writeSession(session);

    const before = readFileSync(sessionPath);
    expect(before.toString("utf8")).toContain(KEY_MATERIAL);

    const held = openSync(sessionPath, "r");
    let after: Buffer;
    try {
      await manager.eraseSession();
      after = Buffer.alloc(fstatSync(held).size);
      readSync(held, after, 0, after.length, 0);
    } finally {
      closeSync(held);
    }

    expect(existsSync(sessionPath)).toBe(false);
    expect(after.length).toBe(before.length);
    expectAbsent(after.toString("utf8"), KEY_MATERIAL);
    expect(after.toString("binary")).not.toContain("session_key");
    expect(after.equals(before)).toBe(false);
  });

  it("file is deleted after eraseSession", async () => {
    const session = makeValidSession();
    await manager.writeSession(session);
    expect(existsSync(sessionPath)).toBe(true);

    await manager.eraseSession();
    expect(existsSync(sessionPath)).toBe(false);
  });

  it("eraseSession is idempotent (double-call does not throw)", async () => {
    const session = makeValidSession();
    await manager.writeSession(session);

    expect(await manager.eraseSession()).toBe("erased");
    await expect(manager.eraseSession()).resolves.toBe("absent");
  });

  it("after erase, neither a tmp file nor the lock directory remains", async () => {
    const session = makeValidSession();
    await manager.writeSession(session);
    await manager.eraseSession();

    const remaining = readdirSync(sessionDir).filter(
      (f) => f.includes(".tmp") || f.endsWith(".lock"),
    );
    expect(remaining).toHaveLength(0);
  });
});

describe("session-key protection", () => {
  class FakeKeystoreProtector implements SessionKeyProtector {
    readonly scheme = "dpapi" as const;
    protectCalls = 0;
    unprotectCalls = 0;
    failProtect = false;
    failUnprotect = false;

    async protect(key: Uint8Array): Promise<Uint8Array> {
      this.protectCalls++;
      if (this.failProtect) throw new Error("keystore unavailable");
      return new Uint8Array(Buffer.concat([Buffer.from("WRAP:"), Buffer.from(key)]));
    }

    async unprotect(blob: Uint8Array): Promise<Uint8Array> {
      this.unprotectCalls++;
      if (this.failUnprotect) throw new Error("keystore unavailable");
      const buf = Buffer.from(blob);
      if (!buf.subarray(0, 5).equals(Buffer.from("WRAP:"))) throw new Error("not a wrapped blob");
      return new Uint8Array(buf.subarray(5));
    }
  }

  function readRawFile(): SessionFile {
    return JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
  }

  it("wraps the session key at rest and unwraps it on read", async () => {
    const protector = new FakeKeystoreProtector();
    const mgr = new SessionManager(sessionPath, { protector });
    const session = makeValidSession();

    await mgr.writeSession(session);

    const raw = readRawFile();
    expect(raw.key_protection).toBe("dpapi");
    expect(Object.is(raw.session_key, session.session_key)).toBe(false);
    expect(Buffer.from(raw.session_key, "base64").subarray(0, 5).toString()).toBe("WRAP:");

    const read = await mgr.readSession();
    expect(read?.session_key).toBe(session.session_key);
    expect(read?.key_protection).toBe("none");
    expect(protector.protectCalls).toBe(1);
    expect(protector.unprotectCalls).toBe(1);
  });

  it("readStoredSession returns the wrapped form without a keystore call", async () => {
    const protector = new FakeKeystoreProtector();
    const mgr = new SessionManager(sessionPath, { protector });
    const session = makeValidSession();
    await mgr.writeSession(session);

    const stored = await mgr.readStoredSession();
    expect(stored?.key_protection).toBe("dpapi");
    expect(Object.is(stored?.session_key, session.session_key)).toBe(false);
    expect(protector.unprotectCalls).toBe(0);
  });

  it("extendSession slides expiry without any keystore roundtrip", async () => {
    const protector = new FakeKeystoreProtector();
    const mgr = new SessionManager(sessionPath, { protector });
    const now = Date.now();
    const session = makeValidSession({ expires_at: now + 5000 });
    await mgr.writeSession(session);
    expect(protector.protectCalls).toBe(1);

    const extended = await mgr.extendSession(DEFAULT_SESSION_TTL_MS);
    expect(extended).not.toBeNull();
    expect(extended?.expires_at).toBeGreaterThan(now + 5000);
    expect(protector.protectCalls).toBe(1);
    expect(protector.unprotectCalls).toBe(0);

    const raw = readRawFile();
    expect(raw.key_protection).toBe("dpapi");
    const read = await mgr.readSession();
    expect(read?.session_key).toBe(session.session_key);
  });

  it("refuses the write with SESSION_KEYSTORE_UNAVAILABLE when the keystore fails, writing nothing", async () => {
    const protector = new FakeKeystoreProtector();
    protector.failProtect = true;
    const mgr = new SessionManager(sessionPath, { protector });

    const err = await expectVaultError(
      () => mgr.writeSession(makeValidSession()),
      ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    );
    expect(err.message).toContain("the dpapi keystore could not protect the session key");
    expect(err.message).toContain("HARPOC_SESSION_KEYSTORE=off");
    expect(existsSync(sessionPath)).toBe(false);
    expect(readdirSync(sessionDir)).toEqual([]);
  });

  it("names the keystore's failure only where the protector threw a VaultError, nothing of any other error", async () => {
    const failures: unknown[] = [
      new Error(MARKER),
      VaultError.sessionFileError("Keychain read failed (exit 36)"),
    ];
    const messages: string[] = [];
    for (const failure of failures) {
      const mgr = new SessionManager(sessionPath, {
        protector: {
          scheme: "dpapi",
          protect: async () => {
            throw failure;
          },
          unprotect: async (blob) => blob,
        },
      });
      const err = await expectVaultError(
        () => mgr.writeSession(makeValidSession()),
        ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      messages.push(err.message);
    }

    for (const message of messages) expectAbsent(message, MARKER);
    expect(messages).toEqual([
      "Session keystore unavailable: the dpapi keystore could not protect the session key. Repair the keystore and unlock again, or set HARPOC_SESSION_KEYSTORE=off to keep the session under file permissions only",
      "Session keystore unavailable: the dpapi keystore could not protect the session key (Session file error: Keychain read failed (exit 36)). Repair the keystore and unlock again, or set HARPOC_SESSION_KEYSTORE=off to keep the session under file permissions only",
    ]);
    expect(readdirSync(sessionDir)).toEqual([]);
  });

  it("fails closed (null) when unwrapping fails", async () => {
    const protector = new FakeKeystoreProtector();
    const mgr = new SessionManager(sessionPath, { protector });
    await mgr.writeSession(makeValidSession());

    protector.failUnprotect = true;
    expect(await mgr.readSession()).toBeNull();
    expect(await mgr.readStoredSession()).not.toBeNull();
  });

  it("fails closed (null) when the stored scheme does not match the protector", async () => {
    const wrapped = new SessionManager(sessionPath, { protector: new FakeKeystoreProtector() });
    await wrapped.writeSession(makeValidSession());

    // The default manager in tests runs the none protector (HARPOC_SESSION_KEYSTORE=off).
    const plain = new SessionManager(sessionPath);
    expect(await plain.readSession()).toBeNull();
  });

  it("refuses a file without key_protection (null → re-unlock), never unwrapping", async () => {
    const protector = new FakeKeystoreProtector();
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { key_protection: _omitted, ...session } = makeValidSession();
    writeFileSync(sessionPath, JSON.stringify(session, null, 2), "utf8");

    const mgr = new SessionManager(sessionPath, { protector });
    const read = await mgr.readSession();
    expect(read).toBeNull();
    expect(protector.unprotectCalls).toBe(0);
  });

  it("refuses a none-tagged file under a keystore protector (null → re-unlock), never unwrapping", async () => {
    const session = makeValidSession();
    await new SessionManager(sessionPath).writeSession(session);
    expect(readRawFile().key_protection).toBe("none");

    const protector = new FakeKeystoreProtector();
    const wrapped = new SessionManager(sessionPath, { protector });
    expect(await wrapped.readSession()).toBeNull();
    expect(protector.unprotectCalls).toBe(0);

    // The file is left for the process that wrote it under the opt-out: the
    // none protector (HARPOC_SESSION_KEYSTORE=off in tests) still reads it.
    expect(existsSync(sessionPath)).toBe(true);
    expect((await new SessionManager(sessionPath).readSession())?.session_key).toBe(
      session.session_key,
    );
  });

  const PROTECTORS: [string, () => SessionKeyProtector, boolean][] = [
    [
      "the factory's pick on Linux with no key store",
      () => createSessionKeyProtector("linux", {}, () => false),
      true,
    ],
    [
      "the factory's pick on a platform with none (freebsd)",
      () => createSessionKeyProtector("freebsd", {}, () => false),
      true,
    ],
    [
      "the factory's pick under HARPOC_SESSION_KEYSTORE=off",
      () => createSessionKeyProtector("linux", { HARPOC_SESSION_KEYSTORE: "off" }, () => false),
      false,
    ],
    ["a none protector a caller built", () => new NoneSessionKeyProtector(), false],
  ];

  it.each(PROTECTORS)(
    "a write under %s tells the seam the no-key-store line once, after the file stands: $2",
    async (_, make, tells) => {
      const told: string[] = [];
      const stood: boolean[] = [];
      const mgr = new SessionManager(sessionPath, {
        protector: make(),
        onPermissionRepairFailure: (e) => {
          told.push(e.message);
          stood.push(existsSync(sessionPath));
        },
      });

      await mgr.writeSession(makeValidSession({ expires_at: Date.now() + 5_000 }));

      const written = readRawFile();
      expect(written.key_protection).toBe("none");
      expect(told).toEqual(tells ? [NO_KEYSTORE] : []);
      expect(stood).toEqual(tells ? [true] : []);

      await mgr.extendSession(60_000, true);

      expect(readRawFile().expires_at).toBeGreaterThan(written.expires_at);
      expect(told).toEqual(tells ? [NO_KEYSTORE] : []);
    },
  );
});
