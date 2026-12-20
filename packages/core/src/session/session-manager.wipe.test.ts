import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile, SessionKeyProtectionScheme } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { SessionManager } from "./session-manager.js";
import { NoneSessionKeyProtector } from "./session-key-protector.js";
import type { SessionKeyProtector } from "./session-key-protector.js";
import { allZero, expectVaultError } from "@harpoc/test-utils";

/** Protector that records the raw key it was handed, then fails. */
class RecordingFailingProtector implements SessionKeyProtector {
  readonly scheme: SessionKeyProtectionScheme = "dpapi";
  captured: Uint8Array | null = null;

  async protect(key: Uint8Array): Promise<Uint8Array> {
    this.captured = key; // same reference the finally-block wipes
    throw new Error("keystore unavailable");
  }

  async unprotect(blob: Uint8Array): Promise<Uint8Array> {
    return blob;
  }
}

let tempDir: string;
let sessionPath: string;

const sampleSession = (): SessionFile =>
  SessionManager.createSessionData(
    "01890000-0000-7000-8000-000000000000",
    "vault-1",
    Buffer.from(new Uint8Array(32).fill(7)).toString("base64"),
    "a",
    "b",
    "c",
    "d",
    "e",
    "f",
    "g",
    "h",
    "i",
  );

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "harpoc-sm-wipe-"));
  sessionPath = join(tempDir, "session.json");
});

afterEach(() => {
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("writeSession raw-key wiping on protector failure", () => {
  it("wipes the raw session key and refuses the write when protect() throws", async () => {
    const protector = new RecordingFailingProtector();
    const manager = new SessionManager(sessionPath, { protector });

    await expectVaultError(
      () => manager.writeSession(sampleSession()),
      ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    );

    // The raw key buffer handed to the (failing) protector must be zeroed.
    expect(protector.captured).toBeInstanceOf(Uint8Array);
    expect(allZero(protector.captured as Uint8Array)).toBe(true);

    // Fail closed: nothing is written, unwrapped or otherwise.
    expect(existsSync(sessionPath)).toBe(false);
  });
});

describe("the reader's buffer", () => {
  it("holds no byte of the session file after a read: one buffer of 64 KiB and one byte, zero", async () => {
    const manager = new SessionManager(sessionPath, { protector: new NoneSessionKeyProtector() });
    const b64 = Buffer.from("wrapped").toString("base64");
    await manager.writeSession({
      ...sampleSession(),
      wrapped_kek: b64,
      wrapped_kek_iv: b64,
      wrapped_kek_tag: b64,
      wrapped_jwt_key: b64,
      wrapped_jwt_key_iv: b64,
      wrapped_jwt_key_tag: b64,
      wrapped_audit_key: b64,
      wrapped_audit_key_iv: b64,
      wrapped_audit_key_tag: b64,
    });
    const alloc = vi.spyOn(Buffer, "alloc");
    try {
      expect(await manager.readStoredSession()).not.toBeNull();

      const buffers = alloc.mock.results
        .map((result) => result.value as Buffer)
        .filter((buffer) => buffer.length === 65_537);
      expect(buffers).toHaveLength(1);
      expect(allZero(buffers[0] as Buffer)).toBe(true);
    } finally {
      alloc.mockRestore();
    }
  });
});
