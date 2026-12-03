import { chmodSync, existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { SqliteStore } from "./sqlite-store.js";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, chmodSync: vi.fn(actual.chmodSync) };
});

const NODE_TEXT = "no such file or directory";

let dir: string;
let store: SqliteStore | undefined;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-dbmode-"));
});

afterEach(() => {
  store?.close();
  store = undefined;
  vi.mocked(chmodSync).mockReset();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("database file mode at creation", () => {
  it.runIf(process.platform !== "win32")(
    "is 0600 on disk even when the trailing chmod is a no-op",
    () => {
      vi.mocked(chmodSync).mockImplementation(() => undefined);
      const previous = process.umask(0o022);
      try {
        const dbPath = join(dir, "modes.vault.db");
        store = new SqliteStore(dbPath);
        expect(statSync(dbPath).mode & 0o777).toBe(0o600);
      } finally {
        process.umask(previous);
      }
    },
  );

  it.runIf(process.platform !== "win32")(
    "opens a pre-existing database whose mode cannot be changed (chmod refused EPERM)",
    () => {
      const dbPath = join(dir, "foreign-mode.vault.db");
      new SqliteStore(dbPath).close();
      vi.mocked(chmodSync).mockClear();
      vi.mocked(chmodSync).mockImplementation(() => {
        throw Object.assign(new Error("EPERM: operation not permitted"), { code: "EPERM" });
      });

      store = new SqliteStore(dbPath);
      store.setMeta("probe", "ok");

      expect(store.getMeta("probe")).toBe("ok");
      expect(chmodSync).toHaveBeenCalledWith(dbPath, 0o600);
    },
  );

  it("does not create a file for an in-memory store", () => {
    store = new SqliteStore(":memory:");
    expect(existsSync(":memory:")).toBe(false);
  });

  // The empty path is not the in-memory sentinel — the 0600 pre-create
  // opens `""`, which is ENOENT, and the store refuses. Pinned so the refusal
  // cannot quietly become SQLite's anonymous on-disk temporary database.
  it("refuses an empty path as a database error", async () => {
    const err = await expectVaultError(() => new SqliteStore(""), ErrorCode.DATABASE_ERROR);

    expectAbsent(err.message, NODE_TEXT);
    expect(err.message).toBe("Database error: Failed to open database (ENOENT)");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });
});
