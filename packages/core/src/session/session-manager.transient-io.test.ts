import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, VaultState } from "@harpoc/shared";
import { VaultEngine } from "../vault-engine.js";
import { SessionManager } from "./session-manager.js";
import type { SessionKeyProtector } from "./session-key-protector.js";
import { ioError } from "../__fixtures__/files.js";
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
  return { ...actual, readFile: vi.fn(actual.readFile) };
});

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

/** A live session file at the session path, so the reader's open succeeds and reaches `readFile`. */
function plantLiveSession(): void {
  writeFileSync(
    sessionPath,
    JSON.stringify(
      SessionManager.createSessionData(
        "transient-io-session",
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
      ),
    ),
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  dir = join(tmpdir(), `harpoc-io-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(dir, { recursive: true });
  sessionPath = join(dir, "session.json");
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("SessionManager transient read failures", () => {
  it("throws SESSION_FILE_ERROR instead of reporting the session as absent", async () => {
    plantLiveSession();
    vi.mocked(readFile).mockRejectedValueOnce(ioError("EMFILE"));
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
    vi.mocked(readFile).mockRejectedValueOnce(ioError("EIO"));
    expect(await new SessionManager(sessionPath).readSession()).toBeNull();
  });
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

      vi.mocked(readFile).mockRejectedValueOnce(ioError("EMFILE"));
      await (engine as unknown as { sessionMonitorTick: () => Promise<void> }).sessionMonitorTick();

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

      await (engine as unknown as { sessionMonitorTick: () => Promise<void> }).sessionMonitorTick();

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

      await (engine as unknown as { sessionMonitorTick: () => Promise<void> }).sessionMonitorTick();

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

      await (engine as unknown as { sessionMonitorTick: () => Promise<void> }).sessionMonitorTick();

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
        (engine as unknown as { sessionManager: SessionManager }).sessionManager,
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
