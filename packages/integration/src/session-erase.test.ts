import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync } from "node:fs";
import { describe, it, expect, afterEach } from "vitest";
import { createTestVault, destroyTestVault } from "./helpers/engine-factory.js";
import type { TestVault } from "./helpers/engine-factory.js";
import { expectAbsent } from "@harpoc/test-utils";

/**
 * The core unit pin covers `SessionManager.eraseSession`
 * directly; this one walks the path an operator takes — unlock writes a
 * session file, `lock()` erases it — and asserts the same property on the
 * bytes that were actually on disk. A descriptor held open across the lock
 * keeps the file reachable after the unlink, so its bytes can be read back.
 */

const PASSWORD = "session-erase-test-pw";

let vault: TestVault | undefined;

afterEach(async () => {
  if (vault) await destroyTestVault(vault);
  vault = undefined;
});

describe("session file secure erase", () => {
  it("lock() leaves no session key material in the freed blocks", async () => {
    vault = createTestVault();
    await vault.engine.initVault(PASSWORD);

    const before = readFileSync(vault.sessionPath);
    const parsed = JSON.parse(before.toString("utf8")) as {
      session_key: string;
      wrapped_kek: string;
    };
    expect(parsed.session_key.length).toBeGreaterThan(0);

    const held = openSync(vault.sessionPath, "r");
    let after: Buffer;
    try {
      await vault.engine.lock();
      after = Buffer.alloc(fstatSync(held).size);
      readSync(held, after, 0, after.length, 0);
    } finally {
      closeSync(held);
    }

    expect(existsSync(vault.sessionPath)).toBe(false);

    expect(after.length).toBe(before.length);
    expectAbsent(after.toString("utf8"), parsed.session_key);
    expectAbsent(after.toString("utf8"), parsed.wrapped_kek);
    expect(after.equals(before)).toBe(false);
  });
});
