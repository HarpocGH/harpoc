import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { generateRandomBytes } from "../crypto/random.js";
import { SqliteStore } from "../storage/sqlite-store.js";
import { UNWRITTEN_TEXT } from "../__fixtures__/unwritten-row.js";
import { AuditLogger } from "./audit-logger.js";
import { isRecordedRefusal, isUnwrittenRow, unwrittenRow } from "./unwritten-row.js";

const STORE_TEXT = "disk I/O error";
const MARK_NAMES = ["unwrittenRow", "isUnwrittenRow", "isRecordedRefusal"];

let store: SqliteStore;
let logger: AuditLogger;

beforeEach(() => {
  store = new SqliteStore(":memory:");
  logger = new AuditLogger(store, generateRandomBytes(32));
});

afterEach(() => {
  vi.restoreAllMocks();
  store.close();
});

describe("AuditLogger.log: a row that cannot be written", () => {
  it.each([
    {
      failing: "the insert",
      arrange: () =>
        vi.spyOn(store, "insertAuditEvent").mockImplementation(() => {
          throw new Error(STORE_TEXT);
        }),
    },
    {
      failing: "the transaction",
      arrange: () =>
        vi.spyOn(store, "transaction").mockImplementation(() => {
          throw new Error(STORE_TEXT);
        }),
    },
  ])("$failing throws: INTERNAL_ERROR with the fixed text, marked", async ({ arrange }) => {
    arrange();

    const err = await expectVaultError(
      () => logger.log({ eventType: AuditEventType.SECRET_READ, detail: { operation: "x" } }),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).toBe(UNWRITTEN_TEXT);
    expect(isUnwrittenRow(err)).toBe(true);
    expect(err.message).not.toContain(STORE_TEXT);
    expect(JSON.stringify(err.details ?? null)).not.toContain(STORE_TEXT);
    expect(String(err.cause)).not.toContain(STORE_TEXT);
  });

  it("a sealed logger still throws VAULT_LOCKED, unmarked", async () => {
    logger.seal();

    const err = await expectVaultError(
      () => logger.log({ eventType: AuditEventType.SECRET_READ }),
      ErrorCode.VAULT_LOCKED,
    );

    expect(isUnwrittenRow(err)).toBe(false);
  });
});

describe("the unwritten-row mark", () => {
  it("a recorded refusal is a VaultError that is not marked", () => {
    expect(isRecordedRefusal(VaultError.vaultLocked())).toBe(true);
    expect(isRecordedRefusal(unwrittenRow())).toBe(false);
    expect(isRecordedRefusal(new Error("x"))).toBe(false);
  });

  it("is private to core: the package exports none of its names", async () => {
    const exported = Object.keys(await import("../index.js"));

    expect(exported.filter((name) => MARK_NAMES.includes(name))).toStrictEqual([]);
  });
});
