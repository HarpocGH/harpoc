import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AAD_AUDIT_DETAIL_V2, AuditEventType, ErrorCode } from "@harpoc/shared";
import { allZero, copiesOf, expectVaultError } from "@harpoc/test-utils";
import { decryptedFor, resetDecrypted } from "../__fixtures__/aes-gcm-recorder.js";
import { encrypt } from "../crypto/aes-gcm.js";
import { generateRandomBytes } from "../crypto/random.js";
import { SqliteStore } from "../storage/sqlite-store.js";
import { deriveAuditChainKey } from "./audit-chain.js";
import { AuditLogger, type AuditLogOptions } from "./audit-logger.js";
import {
  AuditQuery,
  type AuditCounts,
  type AuditQueryOptions,
  type DecryptedAuditEvent,
} from "./audit-query.js";

vi.mock("./audit-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./audit-chain.js")>();
  return { ...actual, deriveAuditChainKey: vi.fn(actual.deriveAuditChainKey) };
});

vi.mock("../crypto/aes-gcm.js", async (importOriginal) =>
  (await import("../__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

let store: SqliteStore;
let auditKey: Uint8Array;
let logger: AuditLogger;
let query: AuditQuery;

beforeEach(() => {
  store = new SqliteStore(":memory:");
  auditKey = generateRandomBytes(32);
  logger = new AuditLogger(store, auditKey);
  query = new AuditQuery(store, auditKey);
});

afterEach(() => {
  store.close();
});

describe("AuditQuery", () => {
  it("roundtrips encrypted detail", () => {
    logger.log({
      eventType: AuditEventType.SECRET_USE,
      detail: { url: "https://api.example.com", method: "POST" },
    });

    const events = query.query();
    expect(events.length).toBe(1);
    expect(events[0]?.detail).toEqual({
      url: "https://api.example.com",
      method: "POST",
    });
  });

  it("returns null detail when no detail was stored", () => {
    logger.log({ eventType: AuditEventType.VAULT_UNLOCK });

    const events = query.query();
    expect(events[0]?.detail).toBeNull();
  });

  it("filters by secretId", () => {
    logger.log({ eventType: AuditEventType.SECRET_READ, secretId: "s1" });
    logger.log({ eventType: AuditEventType.SECRET_READ, secretId: "s2" });

    const events = query.query({ secretId: "s1" });
    expect(events.length).toBe(1);
  });

  it("filters by event type", () => {
    logger.log({ eventType: AuditEventType.VAULT_UNLOCK });
    logger.log({ eventType: AuditEventType.SECRET_CREATE });

    const events = query.query({ eventType: AuditEventType.VAULT_UNLOCK });
    expect(events.length).toBe(1);
    expect(events[0]?.event_type).toBe("vault.unlock");
  });

  it("excludeEventType drops the rows of that type", () => {
    logger.log({ eventType: AuditEventType.VAULT_READ });
    logger.log({ eventType: AuditEventType.VAULT_UNLOCK });

    const events = query.query({ excludeEventType: AuditEventType.VAULT_READ });
    expect(events.map((event) => event.event_type)).toEqual(["vault.unlock"]);
  });

  it("respects limit", () => {
    for (let i = 0; i < 5; i++) {
      logger.log({ eventType: AuditEventType.SECRET_READ });
    }

    const events = query.query({ limit: 2 });
    expect(events.length).toBe(2);
  });

  it("filters by combined secretId and eventType", () => {
    logger.log({ eventType: AuditEventType.SECRET_READ, secretId: "s1" });
    logger.log({ eventType: AuditEventType.SECRET_CREATE, secretId: "s1" });
    logger.log({ eventType: AuditEventType.SECRET_READ, secretId: "s2" });

    const events = query.query({
      secretId: "s1",
      eventType: AuditEventType.SECRET_READ,
    });
    expect(events).toHaveLength(1);
    expect(events[0]?.event_type).toBe("secret.read");
    expect(events[0]?.secret_id).toBe("s1");
  });

  it("filters by principal type and id", () => {
    logger.log({
      eventType: AuditEventType.SECRET_READ,
      principalType: "agent",
      principalId: "alpha",
    });
    logger.log({
      eventType: AuditEventType.SECRET_READ,
      principalType: "agent",
      principalId: "beta",
    });
    logger.log({
      eventType: AuditEventType.SECRET_READ,
      principalType: "user",
      principalId: "alpha",
    });
    logger.log({ eventType: AuditEventType.SECRET_READ });

    expect(query.query({ principalType: "agent", principalId: "alpha" })).toHaveLength(1);
    expect(query.query({ principalType: "agent" })).toHaveLength(2);
    expect(query.query({ principalId: "alpha" })).toHaveLength(2);
    expect(query.query({ principalType: "agent", principalId: "ghost" })).toHaveLength(0);
  });

  it("combines the principal filter with the event type", () => {
    logger.log({
      eventType: AuditEventType.SECRET_READ,
      principalType: "agent",
      principalId: "alpha",
    });
    logger.log({
      eventType: AuditEventType.POLICY_GRANT,
      principalType: "agent",
      principalId: "alpha",
    });

    const events = query.query({
      principalType: "agent",
      principalId: "alpha",
      eventType: AuditEventType.POLICY_GRANT,
    });
    expect(events).toHaveLength(1);
    expect(events[0]?.event_type).toBe("policy.grant");
  });

  it("returns empty array when no events match filters", () => {
    logger.log({ eventType: AuditEventType.SECRET_READ, secretId: "s1" });

    const events = query.query({ secretId: "nonexistent" });
    expect(events).toHaveLength(0);
  });

  it("omits raw encrypted fields from result", () => {
    logger.log({
      eventType: AuditEventType.SECRET_USE,
      detail: { test: true },
    });

    const events = query.query();
    const event = events[0];
    if (event === undefined) throw new Error("expected an audit event");
    expect(event).not.toHaveProperty("detail_encrypted");
    expect(event).not.toHaveProperty("detail_iv");
    expect(event).not.toHaveProperty("detail_tag");
  });

  it("verifyChain leaves no chain key behind", () => {
    logger.log({ eventType: AuditEventType.VAULT_UNLOCK });
    const derive = vi.mocked(deriveAuditChainKey);
    derive.mockClear();

    expect(query.verifyChain()).toEqual({ valid: true, checked: 1, firstBrokenId: null });
    expect(derive).toHaveBeenCalledOnce();
    const chainKey = derive.mock.results[0]?.value as Uint8Array;
    expect(allZero(chainKey)).toBe(true);
  });
});

describe("AuditQuery.query: the buffer of a row's detail", () => {
  const NOW = 1_790_000_000_000;
  const DETAIL = { handle: "secret://p/n", host: "zq-detail-host.example" };
  const AAD = AAD_AUDIT_DETAIL_V2(AuditEventType.SECRET_USE, NOW, "s1");

  /** A `secret.use` row of `s1` at `NOW` whose detail seals `text` under the row's own AAD. */
  function plantRow(text: string): void {
    const sealed = encrypt(auditKey, new TextEncoder().encode(text), AAD);
    store.insertAuditEvent(
      {
        timestamp: NOW,
        event_type: AuditEventType.SECRET_USE,
        secret_id: "s1",
        principal_type: null,
        principal_id: null,
        detail_encrypted: sealed.ciphertext,
        detail_iv: sealed.iv,
        detail_tag: sealed.tag,
        ip_address: null,
        session_id: null,
        success: true,
      },
      new Uint8Array(32),
    );
  }

  afterEach(() => {
    vi.restoreAllMocks();
    resetDecrypted();
  });

  it("is one, returned by decrypt, and zeroed once the detail is read", () => {
    const text = JSON.stringify(DETAIL);
    plantRow(text);

    const events = query.query();

    const returned = decryptedFor(AAD);
    expect(returned.map((bytes) => bytes.length)).toEqual([Buffer.byteLength(text)]);
    expect(returned.map(allZero)).toEqual([true]);
    expect(events.map((event) => [event.detail, event.detail_unreadable])).toEqual([
      [DETAIL, false],
    ]);
  });

  it("is zeroed where the plaintext is no JSON: that row alone reads unreadable", () => {
    const text = "zq-no-json{{{";
    plantRow(text);
    logger.log({ eventType: AuditEventType.VAULT_UNLOCK, detail: { operation: "x" } });

    const events = query.query();

    const returned = decryptedFor(AAD);
    expect(returned.map((bytes) => bytes.length)).toEqual([Buffer.byteLength(text)]);
    expect(returned.map(allZero)).toEqual([true]);
    expect(
      events.map((event) => [event.event_type, event.detail, event.detail_unreadable]),
    ).toEqual([
      [AuditEventType.VAULT_UNLOCK, { operation: "x" }, false],
      [AuditEventType.SECRET_USE, null, true],
    ]);
  });

  it("has no second copy: no Buffer.from call is handed that buffer alone", () => {
    plantRow(JSON.stringify(DETAIL));
    const from = vi.spyOn(Buffer, "from");

    query.query();

    const returned = decryptedFor(AAD);
    expect(returned.length).toBe(1);
    expect(copiesOf(from, returned[0] as Uint8Array).length).toBe(0);
  });
});

describe("AuditQuery.count", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function logAt(timestamp: number, options: AuditLogOptions): void {
    vi.setSystemTime(timestamp);
    logger.log(options);
  }

  function seedTrail(): void {
    logAt(1000, { eventType: AuditEventType.VAULT_UNLOCK });
    logAt(1500, {
      eventType: AuditEventType.SECRET_READ,
      secretId: "s1",
      principalType: "agent",
      principalId: "alpha",
    });
    logAt(2000, {
      eventType: AuditEventType.SECRET_READ,
      secretId: "s2",
      principalType: "agent",
      principalId: "beta",
      success: false,
    });
    logAt(2500, {
      eventType: AuditEventType.SECRET_USE,
      secretId: "s1",
      principalType: "user",
      principalId: "alpha",
      detail: { context: "http" },
    });
    logAt(3000, {
      eventType: AuditEventType.ACCESS_DENIED,
      principalType: "agent",
      principalId: "alpha",
      success: false,
    });
    logAt(3500, { eventType: AuditEventType.VAULT_READ, detail: { operation: "audit_query" } });
  }

  const countedByHand = (events: DecryptedAuditEvent[]): AuditCounts => {
    const byEvent = new Map<string, AuditCounts["by_event"][number]>();
    for (const event of events) {
      const count = byEvent.get(event.event_type) ?? {
        event_type: event.event_type,
        succeeded: 0,
        failed: 0,
      };
      if (event.success) count.succeeded += 1;
      else count.failed += 1;
      byEvent.set(event.event_type, count);
    }
    return {
      total: events.length,
      by_event: [...byEvent.values()].sort((a, b) => (a.event_type < b.event_type ? -1 : 1)),
    };
  };

  it.each<[string, AuditQueryOptions]>([
    ["secretId", { secretId: "s1" }],
    ["eventType", { eventType: AuditEventType.SECRET_READ }],
    ["excludeEventType", { excludeEventType: AuditEventType.SECRET_READ }],
    ["since", { since: 2000 }],
    ["until", { until: 2000 }],
    ["success true", { success: true }],
    ["success false", { success: false }],
    ["principalType", { principalType: "agent" }],
    ["principalId", { principalId: "alpha" }],
    ["principalType and principalId", { principalType: "agent", principalId: "alpha" }],
    ["visibleSecretIds", { visibleSecretIds: ["s1"] }],
  ])(
    "the counts under %s equal a listing without a limit grouped by hand, a part of the trail",
    (_filter, options) => {
      seedTrail();

      const counts = query.count(options);

      expect(counts).toEqual(countedByHand(query.query(options)));
      expect(counts.total).toBeGreaterThan(0);
      expect(counts.total).toBeLessThan(query.count().total);
    },
  );

  it("without a filter the counts cover the whole trail", () => {
    seedTrail();
    expect(query.count()).toEqual(countedByHand(query.query()));
    expect(query.count().total).toBe(6);
  });

  it("a limit in the options is ignored: the counts cover every row the filters admit", () => {
    seedTrail();
    expect(query.count({ limit: 1 })).toEqual(query.count());
    expect(query.count({ success: false, limit: 1 })).toEqual(
      countedByHand(query.query({ success: false })),
    );
    expect(query.count({ success: false }).total).toBe(2);
  });

  it.each<[string, unknown]>([
    ["0", 0],
    ["-1", -1],
    ["1.5", 1.5],
    ['"5"', "5"],
    ["true", true],
    ["NaN", NaN],
    ["{}", {}],
    ["2 ** 53", 2 ** 53],
    ["5n", 5n],
  ])(
    "a limit of %s is refused INVALID_INPUT by the count as by the query, before a statement is prepared",
    async (_value, limit) => {
      seedTrail();
      const prepare = vi.spyOn(store.db, "prepare");
      const options = { limit } as AuditQueryOptions;

      const listing = await expectVaultError(() => query.query(options), ErrorCode.INVALID_INPUT);
      const count = await expectVaultError(() => query.count(options), ErrorCode.INVALID_INPUT);

      expect(listing.message).toBe("limit must be a whole number of at least 1");
      expect(count.message).toBe(listing.message);
      expect(prepare).toHaveBeenCalledTimes(0);
    },
  );

  it("a limit of Number.MAX_SAFE_INTEGER passes the count's door and is ignored as any valid limit", () => {
    seedTrail();
    expect(query.count({ limit: Number.MAX_SAFE_INTEGER })).toEqual(query.count());
    expect(query.count({ success: false, limit: Number.MAX_SAFE_INTEGER }).total).toBe(2);
  });

  it("an empty trail counts { total: 0, by_event: [] }", () => {
    expect(query.count()).toEqual({ total: 0, by_event: [] });
  });

  it("until: 0 is a filter: a trail stamped after the epoch lists no row and counts none", () => {
    seedTrail();

    expect(query.query({ until: 0 })).toEqual([]);
    expect(query.count({ until: 0 })).toEqual({ total: 0, by_event: [] });
    expect(query.count().total).toBe(6);
  });

  it("since: 0 is a filter: every row from the epoch on is listed and counted, a row stamped before it left out", () => {
    store.insertAuditEvent(
      {
        timestamp: -1,
        event_type: AuditEventType.VAULT_UNLOCK,
        secret_id: null,
        principal_type: null,
        principal_id: null,
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: null,
        success: true,
      },
      new Uint8Array(32),
    );
    seedTrail();

    const listed = query.query({ since: 0 });

    expect(listed.map((event) => event.timestamp)).toEqual([3500, 3000, 2500, 2000, 1500, 1000]);
    expect(query.count({ since: 0 })).toEqual(countedByHand(listed));
    expect(query.count().total).toBe(7);
  });

  it.each<[string, AuditQueryOptions]>([
    ["since", { since: NaN }],
    ["until", { until: NaN }],
  ])("%s: NaN is refused INVALID_INPUT by the query and the count", async (field, options) => {
    seedTrail();

    const listing = await expectVaultError(() => query.query(options), ErrorCode.INVALID_INPUT);
    const count = await expectVaultError(() => query.count(options), ErrorCode.INVALID_INPUT);

    expect(listing.message).toBe(
      `${field} must be a number other than NaN, a string of decimal digits or a bigint within 64 bits`,
    );
    expect(count.message).toBe(listing.message);
  });

  it("0n is a filter at 0 as 0 is: until: 0n lists and counts the row stamped before the epoch alone, since: 0n every row from the epoch on", () => {
    store.insertAuditEvent(
      {
        timestamp: -1,
        event_type: AuditEventType.VAULT_UNLOCK,
        secret_id: null,
        principal_type: null,
        principal_id: null,
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: null,
        success: true,
      },
      new Uint8Array(32),
    );
    seedTrail();
    const zero = 0n as unknown as number;

    const before = query.query({ until: zero });
    const after = query.query({ since: zero });

    expect(before.map((event) => event.timestamp)).toEqual([-1]);
    expect(query.count({ until: zero })).toEqual(countedByHand(before));
    expect(after.map((event) => event.timestamp)).toEqual([3500, 3000, 2500, 2000, 1500, 1000]);
    expect(query.count({ since: zero })).toEqual(countedByHand(after));
    expect(query.count().total).toBe(7);
  });

  const EVERY_ROW = [3500, 3000, 2500, 2000, 1500, 1000];

  it.each<[string, AuditQueryOptions, number[]]>([
    ["until as a digit string", { until: "2000" as unknown as number }, [2000, 1500, 1000]],
    ["since at the 64-bit ceiling, 2^63 - 1", { since: (2n ** 63n - 1n) as unknown as number }, []],
    ["until at the 64-bit floor, -2^63", { until: -(2n ** 63n) as unknown as number }, []],
    ["until: -5", { until: -5 }, []],
    ["until: 1500.5", { until: 1500.5 }, [1500, 1000]],
    ["since: Infinity", { since: Infinity }, []],
    ["until: -Infinity", { until: -Infinity }, []],
    ["since: null, absent", { since: null as unknown as number }, EVERY_ROW],
  ])(
    "%s stays taken: the query lists the rows it admits and the count counts them",
    (_value, options, timestamps) => {
      seedTrail();

      const listed = query.query(options);

      expect(listed.map((event) => event.timestamp)).toEqual(timestamps);
      expect(query.count(options)).toEqual(countedByHand(listed));
    },
  );

  it.each<[string, AuditQueryOptions]>([
    ["a digit string", { since: "2500" as unknown as number }],
    ["a bigint", { since: 2500n as unknown as number }],
  ])(
    "since handed untyped as %s still filters: the rows from it on are listed and counted",
    (_value, options) => {
      seedTrail();

      const listed = query.query(options);

      expect(listed.map((event) => event.timestamp)).toEqual([3500, 3000, 2500]);
      expect(query.count(options)).toEqual(countedByHand(listed));
      expect(query.count().total).toBe(6);
    },
  );
});
