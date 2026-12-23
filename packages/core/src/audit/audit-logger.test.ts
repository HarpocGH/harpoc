import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AAD_AUDIT_DETAIL_V2, AuditEventType } from "@harpoc/shared";
import { allZero } from "@harpoc/test-utils";
import { encryptedFor, resetDecrypted } from "../__fixtures__/aes-gcm-recorder.js";
import { expectUnwritten } from "../__fixtures__/unwritten-row.js";
import { generateRandomBytes } from "../crypto/random.js";
import { SqliteStore } from "../storage/sqlite-store.js";
import { AuditLogger } from "./audit-logger.js";
import { AuditQuery } from "./audit-query.js";

vi.mock("../crypto/aes-gcm.js", async (importOriginal) =>
  (await import("../__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

let store: SqliteStore;
let auditKey: Uint8Array;
let logger: AuditLogger;

beforeEach(() => {
  store = new SqliteStore(":memory:");
  auditKey = generateRandomBytes(32);
  logger = new AuditLogger(store, auditKey);
});

afterEach(() => {
  vi.restoreAllMocks();
  resetDecrypted();
  store.close();
});

describe("AuditLogger", () => {
  it("logs an event and returns its ID", () => {
    const id = logger.log({
      eventType: AuditEventType.SECRET_CREATE,
      secretId: "s1",
      success: true,
    });

    expect(id).toBeGreaterThan(0);
  });

  it("stores detail as ciphertext + iv + tag, never the plaintext JSON", () => {
    const detail = { url: "https://api.example.com", method: "GET" };
    logger.log({ eventType: AuditEventType.SECRET_USE, detail });

    const events = store.queryAuditLog();
    expect(events[0]?.detail_iv).not.toBeNull();
    expect(events[0]?.detail_tag).not.toBeNull();
    const stored = Buffer.from(events[0]?.detail_encrypted ?? new Uint8Array());
    expect(stored.length).toBeGreaterThan(0);
    expect(stored.includes(Buffer.from(JSON.stringify(detail), "utf8"))).toBe(false);
    expect(stored.includes(Buffer.from("api.example.com", "utf8"))).toBe(false);
  });

  it("stores null detail when no detail provided", () => {
    logger.log({ eventType: AuditEventType.VAULT_UNLOCK });

    const events = store.queryAuditLog();
    expect(events[0]?.detail_encrypted).toBeNull();
  });

  it("stores all metadata fields", () => {
    logger.log({
      eventType: AuditEventType.ACCESS_DENIED,
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      ipAddress: "127.0.0.1",
      sessionId: "sess-1",
      success: false,
    });

    const events = store.queryAuditLog();
    const event = events[0];
    expect(event?.event_type).toBe("access.denied");
    expect(event?.secret_id).toBe("s1");
    expect(event?.principal_type).toBe("agent");
    expect(event?.principal_id).toBe("agent-1");
    expect(event?.ip_address).toBe("127.0.0.1");
    expect(event?.session_id).toBe("sess-1");
    expect(event?.success).toBe(false);
  });

  it("defaults success to true", () => {
    logger.log({ eventType: AuditEventType.VAULT_LOCK });

    const events = store.queryAuditLog();
    expect(events[0]?.success).toBe(true);
  });
});

describe("AuditLogger.log: the buffer of a row's detail", () => {
  const NOW = 1_790_000_000_000;
  const DETAIL = { handle: "secret://p/n", host: "zq-detail-host.example" };
  const TEXT = JSON.stringify(DETAIL);
  const AAD = AAD_AUDIT_DETAIL_V2(AuditEventType.SECRET_USE, NOW, "s1");
  const logDetail = (): number =>
    logger.log({ eventType: AuditEventType.SECRET_USE, secretId: "s1", detail: DETAIL });

  beforeEach(() => {
    vi.spyOn(Date, "now").mockReturnValue(NOW);
  });

  it("is one, handed to encrypt, and zeroed once the row is written", () => {
    logDetail();

    const handed = encryptedFor(AAD);
    expect(handed.map((bytes) => bytes.length)).toEqual([Buffer.byteLength(TEXT)]);
    expect(handed.map(allZero)).toEqual([true]);
    expect(new AuditQuery(store, auditKey).query()[0]?.detail).toEqual(DETAIL);
  });

  it("is zeroed where the insert throws", async () => {
    const insert = vi.spyOn(store, "insertAuditEvent").mockImplementation(() => {
      throw new Error("disk I/O error");
    });

    await expectUnwritten(logDetail);

    expect(insert).toHaveBeenCalledOnce();
    const handed = encryptedFor(AAD);
    expect(handed.map((bytes) => bytes.length)).toEqual([Buffer.byteLength(TEXT)]);
    expect(handed.map(allZero)).toEqual([true]);
  });

  it("has no second copy: no Buffer.from call is handed the detail's text", () => {
    const from = vi.spyOn(Buffer, "from");

    logDetail();

    const texts = (from.mock.calls as unknown[][]).filter(([source]) => source === TEXT);
    expect(from.mock.calls.length).toBeGreaterThan(0);
    expect(texts.length).toBe(0);
  });
});

describe("success filter", () => {
  beforeEach(() => {
    logger.log({ eventType: AuditEventType.SECRET_READ, success: true });
    logger.log({ eventType: AuditEventType.ACCESS_DENIED, success: false });
  });

  it("queryAuditLog({ success: false }) returns only failures", () => {
    const failures = store.queryAuditLog({ success: false });
    expect(failures).toHaveLength(1);
    expect(failures[0]?.event_type).toBe("access.denied");
  });

  it("queryAuditLog({ success: true }) excludes failures", () => {
    const ok = store.queryAuditLog({ success: true });
    expect(ok).toHaveLength(1);
    expect(ok[0]?.event_type).toBe("secret.read");
  });

  it("absent success returns all rows", () => {
    expect(store.queryAuditLog()).toHaveLength(2);
  });

  it("AuditQuery.query passes success through", () => {
    const q = new AuditQuery(store, auditKey);
    const events = q.query({ success: false });
    expect(events).toHaveLength(1);
    expect(events[0]?.success).toBe(false);
  });
});
