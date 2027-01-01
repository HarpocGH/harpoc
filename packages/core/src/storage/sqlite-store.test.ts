import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AccessPolicy, AuditEvent, Secret } from "@harpoc/shared";
import { AuditEventType, ErrorCode, SecretStatus, SecretType } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import type {
  AuditFilter,
  CertificateRow,
  ConnectionConfigRow,
  InjectionPolicyRow,
  McpServerRow,
  OAuthTokenRow,
} from "./sqlite-store.js";
import { SqliteStore } from "./sqlite-store.js";

let store: SqliteStore;
const LINK = new Uint8Array(32).fill(7);
const MARKER = "zq-foreign-text-marker";

function makeSecret(overrides: Partial<Secret> = {}): Secret {
  const now = Date.now();
  const id = `secret-${Math.random().toString(36).slice(2)}`;
  return {
    id,
    name_encrypted: new Uint8Array([1, 2, 3]),
    name_iv: new Uint8Array(12),
    name_tag: new Uint8Array(16),
    type: SecretType.API_KEY,
    project: null,
    wrapped_dek: new Uint8Array([4, 5, 6]),
    dek_iv: new Uint8Array(12),
    dek_tag: new Uint8Array(16),
    ciphertext: new Uint8Array([7, 8, 9]),
    ct_iv: new Uint8Array(12),
    ct_tag: new Uint8Array(16),
    metadata_encrypted: null,
    metadata_iv: null,
    metadata_tag: null,
    created_at: now,
    updated_at: now,
    expires_at: null,
    rotated_at: null,
    version: 1,
    status: SecretStatus.ACTIVE,
    name_hmac: `hmac-${id}`,
    ...overrides,
  };
}

function makePolicy(secretId: string, overrides: Partial<AccessPolicy> = {}): AccessPolicy {
  return {
    id: `policy-${Math.random().toString(36).slice(2)}`,
    secret_id: secretId,
    principal_type: "agent" as const,
    principal_id: "agent-1",
    permissions: ["read" as const, "use" as const],
    created_at: Date.now(),
    expires_at: null,
    created_by: "user",
    ...overrides,
  };
}

beforeEach(() => {
  store = new SqliteStore(":memory:");
});

afterEach(() => {
  store.close();
});

describe("PRAGMAs", () => {
  it("sets WAL journal mode (returns 'memory' for :memory: DBs)", () => {
    // WAL is set via PRAGMA but :memory: databases always report "memory"
    const result = store.db.pragma("journal_mode") as { journal_mode: string }[];
    expect(["wal", "memory"]).toContain(result[0]?.journal_mode);
  });

  it("enables foreign keys", () => {
    const result = store.db.pragma("foreign_keys") as { foreign_keys: number }[];
    expect(result[0]?.foreign_keys).toBe(1);
  });

  it("sets synchronous to FULL (2)", () => {
    const result = store.db.pragma("synchronous") as { synchronous: number }[];
    expect(result[0]?.synchronous).toBe(2);
  });

  it("sets busy_timeout", () => {
    const result = store.db.pragma("busy_timeout") as { timeout: number }[];
    expect(result[0]?.timeout).toBe(5000);
  });
});

describe("vault_meta", () => {
  it("gets and sets key-value pairs", () => {
    store.setMeta("test_key", "test_value");
    expect(store.getMeta("test_key")).toBe("test_value");
  });

  it("returns undefined for missing key", () => {
    expect(store.getMeta("nonexistent")).toBeUndefined();
  });

  it("overwrites existing values", () => {
    store.setMeta("key", "value1");
    store.setMeta("key", "value2");
    expect(store.getMeta("key")).toBe("value2");
  });

  it("deletes a key", () => {
    store.setMeta("doomed", "value");
    store.deleteMeta("doomed");
    expect(store.getMeta("doomed")).toBeUndefined();
  });

  it("deleting a missing key is a no-op that leaves the other keys", () => {
    store.setMeta("kept", "value");
    expect(() => store.deleteMeta("never-set")).not.toThrow();
    expect(store.getMeta("kept")).toBe("value");
  });

  it("claimBootstrapMark writes its row once", () => {
    const id = "secret-a";

    expect(store.claimBootstrapMark(id, "c1", 1000)).toBe(true);
    expect(store.claimBootstrapMark(id, "c2", 2000)).toBe(false);

    expect(store.getMeta("ssh_bootstrap_mark:" + id)).toBe('{"claim":"c1","at":1000}');
    expect(store.claimBootstrapMark("secret-b", "c2", 2000)).toBe(true);
  });

  it("readBootstrapMark answers none, the claim with its time, and a value that is no mark as a mark nobody holds", () => {
    expect(store.readBootstrapMark("secret-a")).toBeUndefined();

    store.claimBootstrapMark("secret-a", "c1", 1000);
    expect(store.readBootstrapMark("secret-a")).toEqual({ claim: "c1", at: 1000 });
    expect(store.readBootstrapMark("secret-b")).toBeUndefined();

    for (const value of [
      "x",
      "null",
      "[]",
      '"c1"',
      '{"claim":"c1"}',
      '{"at":1000}',
      '{"claim":1,"at":1000}',
      '{"claim":"c1","at":"1000"}',
      '{"claim":"c1","at":1e999}',
    ]) {
      store.setMeta("ssh_bootstrap_mark:secret-b", value);
      expect(store.readBootstrapMark("secret-b")).toEqual({ claim: "", at: 0 });
    }
  });

  it("clearBootstrapMark removes the row and says whether it did", () => {
    store.claimBootstrapMark("secret-a", "c1", 1000);
    store.claimBootstrapMark("secret-b", "c2", 2000);

    expect(store.clearBootstrapMark("secret-a")).toBe(true);
    expect(store.clearBootstrapMark("secret-a")).toBe(false);

    expect(store.getMeta("ssh_bootstrap_mark:secret-a")).toBeUndefined();
    expect(store.readBootstrapMark("secret-b")).toEqual({ claim: "c2", at: 2000 });
    expect(store.claimBootstrapMark("secret-a", "c3", 3000)).toBe(true);
  });
});

describe("secrets CRUD", () => {
  it("inserts and retrieves a secret", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const retrieved = store.getSecret(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.id).toBe(secret.id);
    expect(retrieved?.type).toBe(SecretType.API_KEY);
    expect(retrieved?.status).toBe(SecretStatus.ACTIVE);
    expect(retrieved?.version).toBe(1);
    expect(Buffer.from(retrieved?.ciphertext ?? []).equals(Buffer.from(secret.ciphertext))).toBe(
      true,
    );
  });

  it("returns undefined for missing secret", () => {
    expect(store.getSecret("nonexistent")).toBeUndefined();
  });

  it("lists secrets with no filter", () => {
    store.insertSecret(makeSecret());
    store.insertSecret(makeSecret());

    const secrets = store.listSecrets();
    expect(secrets.length).toBe(2);
  });

  it("filters by project", () => {
    store.insertSecret(makeSecret({ project: "proj-a" }));
    store.insertSecret(makeSecret({ project: "proj-b" }));

    const result = store.listSecrets({ project: "proj-a" });
    expect(result.length).toBe(1);
    expect(result[0]?.project).toBe("proj-a");
  });

  it("filters by type", () => {
    store.insertSecret(makeSecret({ type: SecretType.API_KEY }));
    store.insertSecret(makeSecret({ type: SecretType.CERTIFICATE }));

    const result = store.listSecrets({ type: SecretType.CERTIFICATE });
    expect(result.length).toBe(1);
    expect(result[0]?.type).toBe("certificate");
  });

  it("filters by status", () => {
    store.insertSecret(makeSecret({ status: SecretStatus.ACTIVE }));
    store.insertSecret(makeSecret({ status: SecretStatus.REVOKED }));

    const result = store.listSecrets({ status: SecretStatus.ACTIVE });
    expect(result.length).toBe(1);
  });

  it("updates secret fields", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const newCiphertext = new Uint8Array([10, 11, 12]);
    store.updateSecret(secret.id, {
      ciphertext: newCiphertext,
      version: 2,
      status: SecretStatus.ACTIVE,
      updated_at: Date.now(),
    });

    const updated = store.getSecret(secret.id);
    expect(updated?.version).toBe(2);
    expect(Buffer.from(updated?.ciphertext ?? []).equals(Buffer.from(newCiphertext))).toBe(true);
  });

  it("rejects update with invalid column name", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    expect(() => store.updateSecret(secret.id, { "DROP TABLE secrets; --": "x" } as never)).toThrow(
      "Invalid column name",
    );
  });

  it("deletes a secret", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const deleted = store.deleteSecret(secret.id);
    expect(deleted).toBe(true);
    expect(store.getSecret(secret.id)).toBeUndefined();
  });

  it("returns false when deleting nonexistent secret", () => {
    expect(store.deleteSecret("nonexistent")).toBe(false);
  });

  it("handles metadata fields as nullable blobs", () => {
    const secret = makeSecret({
      metadata_encrypted: new Uint8Array([42]),
      metadata_iv: new Uint8Array(12).fill(1),
      metadata_tag: new Uint8Array(16).fill(2),
    });
    store.insertSecret(secret);

    const retrieved = store.getSecret(secret.id);
    expect(retrieved?.metadata_encrypted).toBeInstanceOf(Uint8Array);
    expect(retrieved?.metadata_encrypted?.length).toBe(1);
  });
});

describe("access_policies CRUD", () => {
  it("inserts and retrieves a policy", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const policy = makePolicy(secret.id);
    store.insertPolicy(policy);

    const retrieved = store.getPolicy(policy.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.secret_id).toBe(secret.id);
    expect(retrieved?.permissions).toEqual(["read", "use"]);
  });

  it("lists policies by secret_id", () => {
    const s1 = makeSecret();
    const s2 = makeSecret();
    store.insertSecret(s1);
    store.insertSecret(s2);

    store.insertPolicy(makePolicy(s1.id));
    store.insertPolicy(makePolicy(s1.id));
    store.insertPolicy(makePolicy(s2.id));

    expect(store.listPolicies(s1.id).length).toBe(2);
    expect(store.listPolicies(s2.id).length).toBe(1);
  });

  it("lists policies by principal", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    store.insertPolicy(makePolicy(secret.id, { principal_type: "agent", principal_id: "agent-x" }));

    const result = store.listPoliciesByPrincipal("agent", "agent-x");
    expect(result.length).toBe(1);
  });

  it("deletes a policy", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    const policy = makePolicy(secret.id);
    store.insertPolicy(policy);

    expect(store.deletePolicy(policy.id)).toBe(true);
    expect(store.getPolicy(policy.id)).toBeUndefined();
  });

  it("cascades on secret delete", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.insertPolicy(makePolicy(secret.id));

    store.deleteSecret(secret.id);
    expect(store.listPolicies(secret.id).length).toBe(0);
  });
});

describe("audit_log", () => {
  it("orders rows that share a timestamp by id, newest first", () => {
    const sameMillisecond: Omit<AuditEvent, "id"> = {
      timestamp: 1_700_000_000_000,
      event_type: AuditEventType.SECRET_READ,
      secret_id: "s1",
      principal_type: "user",
      principal_id: "user-1",
      detail_encrypted: null,
      detail_iv: null,
      detail_tag: null,
      ip_address: null,
      session_id: "sess-1",
      success: true,
    };
    const first = store.insertAuditEvent(sameMillisecond, LINK);
    const second = store.insertAuditEvent(sameMillisecond, LINK);
    const third = store.insertAuditEvent(sameMillisecond, LINK);

    expect(store.queryAuditLog().map((event) => event.id)).toEqual([third, second, first]);
    expect(store.queryAuditLog({ limit: 1 })[0]?.id).toBe(third);
    expect(store.queryAuditLog({ secretId: "s1" }).map((event) => event.id)).toEqual([
      third,
      second,
      first,
    ]);
    expect(store.queryAuditLog({ secretId: "s1", limit: 1 })[0]?.id).toBe(third);
  });

  it("inserts and queries audit events", () => {
    const eventId = store.insertAuditEvent(
      {
        timestamp: Date.now(),
        event_type: AuditEventType.SECRET_CREATE,
        secret_id: "s1",
        principal_type: "user",
        principal_id: "user-1",
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: "sess-1",
        success: true,
      },
      LINK,
    );

    expect(eventId).toBeGreaterThan(0);

    const events = store.queryAuditLog();
    expect(events.length).toBe(1);
    expect(events[0]?.event_type).toBe("secret.create");
    expect(events[0]?.success).toBe(true);
  });

  it("filters by secretId", () => {
    store.insertAuditEvent(
      {
        timestamp: Date.now(),
        event_type: AuditEventType.SECRET_READ,
        secret_id: "s1",
        principal_type: null,
        principal_id: null,
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: null,
        success: true,
      },
      LINK,
    );
    store.insertAuditEvent(
      {
        timestamp: Date.now(),
        event_type: AuditEventType.SECRET_READ,
        secret_id: "s2",
        principal_type: null,
        principal_id: null,
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: null,
        success: true,
      },
      LINK,
    );

    expect(store.queryAuditLog({ secretId: "s1" }).length).toBe(1);
  });

  it("filters by event type", () => {
    store.insertAuditEvent(
      {
        timestamp: Date.now(),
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
      LINK,
    );
    store.insertAuditEvent(
      {
        timestamp: Date.now(),
        event_type: AuditEventType.SECRET_CREATE,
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
      LINK,
    );

    expect(store.queryAuditLog({ eventType: AuditEventType.VAULT_UNLOCK }).length).toBe(1);
  });

  it("excludeEventType drops every row of that type, success or failure", () => {
    const row = (eventType: AuditEventType, success: boolean) => ({
      timestamp: Date.now(),
      event_type: eventType,
      secret_id: null,
      principal_type: null,
      principal_id: null,
      detail_encrypted: null,
      detail_iv: null,
      detail_tag: null,
      ip_address: null,
      session_id: null,
      success,
    });
    store.insertAuditEvent(row(AuditEventType.VAULT_READ, true), LINK);
    store.insertAuditEvent(row(AuditEventType.VAULT_READ, false), LINK);
    store.insertAuditEvent(row(AuditEventType.VAULT_UNLOCK, true), LINK);

    expect(
      store
        .queryAuditLog({ excludeEventType: AuditEventType.VAULT_READ })
        .map((event) => event.event_type),
    ).toEqual([AuditEventType.VAULT_UNLOCK]);
  });

  it("excludeEventType applies before the limit: newer excluded rows spend none of its slots", () => {
    const row = (timestamp: number, eventType: AuditEventType) => ({
      timestamp,
      event_type: eventType,
      secret_id: null,
      principal_type: null,
      principal_id: null,
      detail_encrypted: null,
      detail_iv: null,
      detail_tag: null,
      ip_address: null,
      session_id: null,
      success: true,
    });
    store.insertAuditEvent(row(1000, AuditEventType.SECRET_CREATE), LINK);
    store.insertAuditEvent(row(2000, AuditEventType.SECRET_CREATE), LINK);
    for (const timestamp of [3000, 4000, 5000]) {
      store.insertAuditEvent(row(timestamp, AuditEventType.VAULT_READ), LINK);
    }

    expect(store.queryAuditLog({ limit: 2 }).map((event) => event.timestamp)).toEqual([5000, 4000]);
    expect(
      store
        .queryAuditLog({ excludeEventType: AuditEventType.VAULT_READ, limit: 2 })
        .map((event) => event.timestamp),
    ).toEqual([2000, 1000]);
  });

  it("filters by time range", () => {
    store.insertAuditEvent(
      {
        timestamp: 1000,
        event_type: AuditEventType.SECRET_USE,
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
      LINK,
    );
    store.insertAuditEvent(
      {
        timestamp: 2000,
        event_type: AuditEventType.SECRET_USE,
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
      LINK,
    );
    store.insertAuditEvent(
      {
        timestamp: 3000,
        event_type: AuditEventType.SECRET_USE,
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
      LINK,
    );

    expect(store.queryAuditLog({ since: 1500, until: 2500 }).length).toBe(1);
  });

  const REFUSED_TIMES: Array<[string, unknown]> = [
    ["NaN", NaN],
    ["an empty string", ""],
    ["false", false],
    ["true", true],
    ["a padded digit string", " 1500 "],
    ["a signed digit string", "+1500"],
    ["a text in exponent form", "1e3"],
    ["a negative number's text", "-5"],
    ["a fraction's text", "1000.5"],
    ["a date text", "2026-12-01"],
    ["a Buffer", Buffer.from("1")],
    ["a Date", new Date(1500)],
    ["a Number object", Object(1500)],
    ["an array of one number", [1500]],
    ["an array of two numbers", [1500, 2500]],
    ["an object", {}],
    ["a bigint above 64 bits", 2n ** 63n],
    ["a bigint below 64 bits", -(2n ** 63n) - 1n],
  ];

  it.each(
    (["since", "until"] as const).flatMap((field) =>
      REFUSED_TIMES.map(([kind, value]) => [field, kind, value] as const),
    ),
  )(
    "%s as %s is refused INVALID_INPUT by the listing and the count, before a statement is prepared",
    async (field, _kind, value) => {
      store.insertAuditEvent(
        {
          timestamp: 2000,
          event_type: AuditEventType.SECRET_USE,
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
        LINK,
      );
      const prepare = vi.spyOn(store.db, "prepare");
      const filter = { [field]: value } as AuditFilter;

      const listing = await expectVaultError(
        () => store.queryAuditLog(filter),
        ErrorCode.INVALID_INPUT,
      );
      const count = await expectVaultError(
        () => store.countAuditLog(filter),
        ErrorCode.INVALID_INPUT,
      );

      expect(listing.message).toBe(
        `${field} must be a number other than NaN, a string of decimal digits or a bigint within 64 bits`,
      );
      expect(count.message).toBe(listing.message);
      expect(prepare).toHaveBeenCalledTimes(0);
    },
  );

  const pageRow = (timestamp: number, secretId: string | null) => ({
    timestamp,
    event_type: AuditEventType.SECRET_READ,
    secret_id: secretId,
    principal_type: null,
    principal_id: null,
    detail_encrypted: null,
    detail_iv: null,
    detail_tag: null,
    ip_address: null,
    session_id: null,
    success: true,
  });

  const LIMIT_REFUSAL = "limit must be a whole number of at least 1";
  const SECRET_ID_REFUSAL = "secretId must be a string";

  it.each<[string, Record<string, unknown>, string]>([
    ["a limit of 0", { limit: 0 }, LIMIT_REFUSAL],
    ["a limit of -1", { limit: -1 }, LIMIT_REFUSAL],
    ["a limit of 1.5", { limit: 1.5 }, LIMIT_REFUSAL],
    ['a limit of "5"', { limit: "5" }, LIMIT_REFUSAL],
    ["a limit of true", { limit: true }, LIMIT_REFUSAL],
    ["a limit of NaN", { limit: NaN }, LIMIT_REFUSAL],
    ["a limit of {}", { limit: {} }, LIMIT_REFUSAL],
    ["a limit of 2 ** 53, no safe integer", { limit: 2 ** 53 }, LIMIT_REFUSAL],
    ["a limit of 5n, no number", { limit: 5n }, LIMIT_REFUSAL],
    ["a secretId of true", { secretId: true }, SECRET_ID_REFUSAL],
    ["a secretId of 7", { secretId: 7 }, SECRET_ID_REFUSAL],
  ])(
    "%s is refused INVALID_INPUT by the listing and the count, before a statement is prepared",
    async (_case, fields, text) => {
      store.insertAuditEvent(pageRow(2000, "s1"), LINK);
      const prepare = vi.spyOn(store.db, "prepare");
      const filter = fields as AuditFilter;

      const listing = await expectVaultError(
        () => store.queryAuditLog(filter),
        ErrorCode.INVALID_INPUT,
      );
      const count = await expectVaultError(
        () => store.countAuditLog(filter),
        ErrorCode.INVALID_INPUT,
      );

      expect(listing.message).toBe(text);
      expect(count.message).toBe(text);
      expect(prepare).toHaveBeenCalledTimes(0);
    },
  );

  it.each<[string, Record<string, unknown>]>([
    ["a limit of undefined", { limit: undefined }],
    ["a limit of null", { limit: null }],
    ["a secretId of undefined", { secretId: undefined }],
    ["a secretId of null", { secretId: null }],
  ])(
    "%s is taken as absent: the listing and the count answer what they do without it",
    (_case, fields) => {
      store.insertAuditEvent(pageRow(1000, "s1"), LINK);
      store.insertAuditEvent(pageRow(2000, "s2"), LINK);
      store.insertAuditEvent(pageRow(3000, null), LINK);
      const filter = fields as AuditFilter;

      expect(store.queryAuditLog(filter).map((event) => event.timestamp)).toEqual([
        3000, 2000, 1000,
      ]);
      expect(store.countAuditLog(filter)).toEqual([
        { event_type: AuditEventType.SECRET_READ, succeeded: 3, failed: 0 },
      ]);
    },
  );

  it("respects limit", () => {
    for (let i = 0; i < 5; i++) {
      store.insertAuditEvent(
        {
          timestamp: Date.now() + i,
          event_type: AuditEventType.SECRET_READ,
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
        LINK,
      );
    }

    expect(store.queryAuditLog({ limit: 3 }).length).toBe(3);
  });

  it("applies visibleSecretIds before the limit", () => {
    const row = (timestamp: number, secretId: string | null) => ({
      timestamp,
      event_type: AuditEventType.SECRET_READ,
      secret_id: secretId,
      principal_type: null,
      principal_id: null,
      detail_encrypted: null,
      detail_iv: null,
      detail_tag: null,
      ip_address: null,
      session_id: null,
      success: true,
    });
    store.insertAuditEvent(row(1000, "id-a"), LINK);
    store.insertAuditEvent(row(2000, "id-b"), LINK);

    // Without the filter the newest row (B) wins the single slot; with it, the
    // limit is spent on a row the caller may actually see.
    expect(store.queryAuditLog({ limit: 1 })[0]?.secret_id).toBe("id-b");
    const scoped = store.queryAuditLog({ visibleSecretIds: ["id-a"], limit: 1 });
    expect(scoped).toHaveLength(1);
    expect(scoped[0]?.secret_id).toBe("id-a");
  });

  it("an empty visibleSecretIds list leaves only the secret-less rows", () => {
    const row = (secretId: string | null) => ({
      timestamp: Date.now(),
      event_type: AuditEventType.SECRET_READ,
      secret_id: secretId,
      principal_type: null,
      principal_id: null,
      detail_encrypted: null,
      detail_iv: null,
      detail_tag: null,
      ip_address: null,
      session_id: null,
      success: true,
    });
    store.insertAuditEvent(row("id-a"), LINK);
    store.insertAuditEvent(row(null), LINK);

    const scoped = store.queryAuditLog({ visibleSecretIds: [] });
    expect(scoped).toHaveLength(1);
    expect(scoped[0]?.secret_id).toBeNull();
  });

  it("a visibility list past the SQL variable ceiling is filtered in JS — before the limit, in timestamp order", () => {
    const row = (timestamp: number, secretId: string | null) => ({
      timestamp,
      event_type: AuditEventType.SECRET_READ,
      secret_id: secretId,
      principal_type: null,
      principal_id: null,
      detail_encrypted: null,
      detail_iv: null,
      detail_tag: null,
      ip_address: null,
      session_id: null,
      success: true,
    });
    store.insertAuditEvent(row(1000, "id-a"), LINK);
    store.insertAuditEvent(row(3000, "id-b"), LINK);
    store.insertAuditEvent(row(2000, "id-a"), LINK);
    store.insertAuditEvent(row(500, null), LINK);
    const visible = ["id-a", ...Array.from({ length: 40_000 }, (_, i) => `unseen-${i}`)];

    expect(store.queryAuditLog({ visibleSecretIds: visible }).map((e) => e.timestamp)).toEqual([
      2000, 1000, 500,
    ]);
    const limited = store.queryAuditLog({ visibleSecretIds: visible, limit: 1 });
    expect(limited).toHaveLength(1);
    expect(limited[0]?.secret_id).toBe("id-a");
    expect(limited[0]?.timestamp).toBe(2000);
  });

  it("stores encrypted detail blobs", () => {
    const detail = new Uint8Array([42, 43, 44]);
    const iv = new Uint8Array(12).fill(1);
    const tag = new Uint8Array(16).fill(2);

    store.insertAuditEvent(
      {
        timestamp: Date.now(),
        event_type: AuditEventType.SECRET_USE,
        secret_id: null,
        principal_type: null,
        principal_id: null,
        detail_encrypted: detail,
        detail_iv: iv,
        detail_tag: tag,
        ip_address: null,
        session_id: null,
        success: true,
      },
      LINK,
    );

    const events = store.queryAuditLog();
    expect(events[0]?.detail_encrypted).toBeInstanceOf(Uint8Array);
    expect(Buffer.from(events[0]?.detail_encrypted ?? []).equals(Buffer.from(detail))).toBe(true);
  });

  it("stores success=false", () => {
    store.insertAuditEvent(
      {
        timestamp: Date.now(),
        event_type: AuditEventType.ACCESS_DENIED,
        secret_id: null,
        principal_type: null,
        principal_id: null,
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: null,
        success: false,
      },
      LINK,
    );

    const events = store.queryAuditLog();
    expect(events[0]?.success).toBe(false);
  });

  it("orders by timestamp DESC", () => {
    store.insertAuditEvent(
      {
        timestamp: 1000,
        event_type: AuditEventType.SECRET_READ,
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
      LINK,
    );
    store.insertAuditEvent(
      {
        timestamp: 3000,
        event_type: AuditEventType.SECRET_CREATE,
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
      LINK,
    );

    const events = store.queryAuditLog();
    expect(events[0]?.timestamp).toBe(3000);
    expect(events[1]?.timestamp).toBe(1000);
  });
});

describe("audit_log visibility — failed rows without a secret_id and read rows", () => {
  const HIDDEN_WHEN_FAILED: AuditEventType[] = [
    AuditEventType.SECRET_CREATE,
    AuditEventType.SECRET_READ,
    AuditEventType.SECRET_USE,
    AuditEventType.SECRET_ROTATE,
    AuditEventType.SECRET_EXPIRE,
    AuditEventType.SECRET_REVOKE,
    AuditEventType.SECRET_DELETE,
    AuditEventType.SECRET_CHECK,
    AuditEventType.POLICY_GRANT,
    AuditEventType.POLICY_REVOKE,
    AuditEventType.POLICY_INTERPRETER_REFUSED,
    AuditEventType.POLICY_INTERPRETER_ACKNOWLEDGED,
    AuditEventType.OAUTH_AUTHORIZE,
    AuditEventType.OAUTH_CALLBACK,
    AuditEventType.OAUTH_REFRESH,
    AuditEventType.CERT_ISSUE,
    AuditEventType.CERT_RENEW,
    AuditEventType.CERT_REVOKE,
    AuditEventType.MCP_SPAWN,
    AuditEventType.MCP_CRASH,
    AuditEventType.MCP_TERMINATE,
    AuditEventType.ACCESS_DENIED,
  ];
  const VAULT_LEVEL: AuditEventType[] = [
    AuditEventType.VAULT_UNLOCK,
    AuditEventType.VAULT_LOCK,
    AuditEventType.VAULT_PASSWORD_CHANGE,
    AuditEventType.TOKEN_CREATE,
    AuditEventType.TOKEN_REVOKE,
    AuditEventType.SYNC_PUSH,
    AuditEventType.SYNC_PULL,
    AuditEventType.SYNC_CONFLICT,
    AuditEventType.SERVER_START,
    AuditEventType.SERVER_STOP,
    AuditEventType.AGENT_REGISTER,
    AuditEventType.AGENT_UPDATE,
    AuditEventType.AGENT_ACTIVATE,
    AuditEventType.AGENT_DEACTIVATE,
    AuditEventType.AGENT_DELETE,
    AuditEventType.VAULT_UNLOCK_KEY_ENROLL,
    AuditEventType.VAULT_UNLOCK_KEY_REVOKE,
    AuditEventType.VAULT_BACKUP,
  ];
  const HIDDEN_FROM_SCOPED_READERS: AuditEventType[] = [
    AuditEventType.VAULT_READ,
    AuditEventType.PROXY_PASS,
  ];
  const BEYOND_SQL_CEILING = ["id-a", ...Array.from({ length: 40_000 }, (_, i) => `unseen-${i}`)];

  function insert(
    eventType: AuditEventType,
    secretId: string | null,
    success: boolean,
    timestamp = 1000,
  ): void {
    store.insertAuditEvent(
      {
        timestamp,
        event_type: eventType,
        secret_id: secretId,
        principal_type: null,
        principal_id: null,
        detail_encrypted: null,
        detail_iv: null,
        detail_tag: null,
        ip_address: null,
        session_id: null,
        success,
      },
      LINK,
    );
  }

  function insertFailedSecretless(): void {
    for (const type of [...HIDDEN_WHEN_FAILED, ...VAULT_LEVEL]) insert(type, null, false);
  }

  const failedSecretlessTypes = (events: AuditEvent[]): string[] =>
    events
      .filter((event) => event.secret_id === null && !event.success)
      .map((event) => event.event_type)
      .sort();

  it("self-check: the three lists classify all 42 audit event types exactly once", () => {
    const classified = [...HIDDEN_WHEN_FAILED, ...VAULT_LEVEL, ...HIDDEN_FROM_SCOPED_READERS];
    expect(classified).toHaveLength(42);
    expect(new Set(classified).size).toBe(42);
    expect([...classified].sort()).toEqual([...Object.values(AuditEventType)].sort());
  });

  it("a scoped read hides every failed secret-less row of a per-secret type or access.denied and keeps the vault-level ones", () => {
    insertFailedSecretless();
    expect(failedSecretlessTypes(store.queryAuditLog({ visibleSecretIds: ["id-a"] }))).toEqual(
      [...VAULT_LEVEL].sort(),
    );
  });

  it("the empty-list scope hides the same rows", () => {
    insertFailedSecretless();
    expect(failedSecretlessTypes(store.queryAuditLog({ visibleSecretIds: [] }))).toEqual(
      [...VAULT_LEVEL].sort(),
    );
  });

  it("a visibility list past the SQL variable ceiling (the JS filter) hides the same rows", () => {
    insertFailedSecretless();
    expect(
      failedSecretlessTypes(store.queryAuditLog({ visibleSecretIds: BEYOND_SQL_CEILING })),
    ).toEqual([...VAULT_LEVEL].sort());
  });

  it("control: a scoped read keeps every successful secret-less row of the hidden-when-failed and vault-level lists", () => {
    for (const type of [...HIDDEN_WHEN_FAILED, ...VAULT_LEVEL]) insert(type, null, true);
    for (const visibleSecretIds of [["id-a"], [], BEYOND_SQL_CEILING]) {
      expect(store.queryAuditLog({ visibleSecretIds })).toHaveLength(40);
    }
  });

  it("control: a scoped read keeps a failed row of a secret it may see and drops one of a secret it may not", () => {
    insert(AuditEventType.SECRET_REVOKE, "id-a", false);
    insert(AuditEventType.SECRET_REVOKE, "id-b", false);
    for (const visibleSecretIds of [["id-a"], BEYOND_SQL_CEILING]) {
      expect(store.queryAuditLog({ visibleSecretIds }).map((event) => event.secret_id)).toEqual([
        "id-a",
      ]);
    }
  });

  it("limit counts visible rows only: newer hidden rows spend none of a scoped read's slots", () => {
    insert(AuditEventType.SECRET_READ, "id-a", false, 1000);
    for (const timestamp of [2000, 3000, 4000]) {
      insert(AuditEventType.ACCESS_DENIED, null, false, timestamp);
    }
    for (const visibleSecretIds of [["id-a"], BEYOND_SQL_CEILING]) {
      const limited = store.queryAuditLog({ visibleSecretIds, limit: 1 });
      expect(limited).toHaveLength(1);
      expect(limited[0]?.secret_id).toBe("id-a");
    }
  });

  it("control: an unscoped read returns every failed secret-less row", () => {
    insertFailedSecretless();
    expect(failedSecretlessTypes(store.queryAuditLog())).toEqual(
      [...HIDDEN_WHEN_FAILED, ...VAULT_LEVEL].sort(),
    );
  });

  it("a scoped read hides every vault.read row, success or failure, and keeps the other rows", () => {
    insert(AuditEventType.VAULT_READ, null, true);
    insert(AuditEventType.VAULT_READ, null, false);
    insert(AuditEventType.VAULT_READ, "id-a", true);
    insert(AuditEventType.VAULT_UNLOCK, null, true);
    for (const visibleSecretIds of [["id-a"], []]) {
      expect(store.queryAuditLog({ visibleSecretIds }).map((event) => event.event_type)).toEqual([
        AuditEventType.VAULT_UNLOCK,
      ]);
    }
  });

  it("a visibility list past the SQL variable ceiling (the JS filter) hides every vault.read row, success or failure", () => {
    insert(AuditEventType.VAULT_READ, null, true);
    insert(AuditEventType.VAULT_READ, null, false);
    insert(AuditEventType.VAULT_READ, "id-a", true);
    insert(AuditEventType.VAULT_UNLOCK, null, true);
    expect(
      store
        .queryAuditLog({ visibleSecretIds: BEYOND_SQL_CEILING })
        .map((event) => event.event_type),
    ).toEqual([AuditEventType.VAULT_UNLOCK]);
  });

  it("a scoped read hides every proxy.pass row, success or failure, and keeps the other rows", () => {
    insert(AuditEventType.PROXY_PASS, null, true);
    insert(AuditEventType.PROXY_PASS, null, false);
    insert(AuditEventType.VAULT_UNLOCK, null, true);
    for (const visibleSecretIds of [["id-a"], []]) {
      expect(store.queryAuditLog({ visibleSecretIds }).map((event) => event.event_type)).toEqual([
        AuditEventType.VAULT_UNLOCK,
      ]);
    }
  });

  it("a visibility list past the SQL variable ceiling (the JS filter) hides every proxy.pass row, success or failure", () => {
    insert(AuditEventType.PROXY_PASS, null, true);
    insert(AuditEventType.PROXY_PASS, null, false);
    insert(AuditEventType.VAULT_UNLOCK, null, true);
    expect(
      store
        .queryAuditLog({ visibleSecretIds: BEYOND_SQL_CEILING })
        .map((event) => event.event_type),
    ).toEqual([AuditEventType.VAULT_UNLOCK]);
  });

  it("control: an unscoped read returns the vault.read rows, success and failure", () => {
    insert(AuditEventType.VAULT_READ, null, true);
    insert(AuditEventType.VAULT_READ, null, false);
    expect(store.queryAuditLog().map((event) => [event.event_type, event.success])).toEqual([
      [AuditEventType.VAULT_READ, false],
      [AuditEventType.VAULT_READ, true],
    ]);
  });

  const countedByHand = (
    events: AuditEvent[],
  ): { event_type: string; succeeded: number; failed: number }[] => {
    const counts = new Map<string, { event_type: string; succeeded: number; failed: number }>();
    for (const event of events) {
      const count = counts.get(event.event_type) ?? {
        event_type: event.event_type,
        succeeded: 0,
        failed: 0,
      };
      if (event.success) count.succeeded += 1;
      else count.failed += 1;
      counts.set(event.event_type, count);
    }
    return [...counts.values()].sort((a, b) => (a.event_type < b.event_type ? -1 : 1));
  };

  function insertMixedTrail(): void {
    insertFailedSecretless();
    for (const type of [...HIDDEN_WHEN_FAILED, ...VAULT_LEVEL, ...HIDDEN_FROM_SCOPED_READERS]) {
      insert(type, null, true);
    }
    for (const type of HIDDEN_FROM_SCOPED_READERS) insert(type, null, false);
    for (const secretId of ["id-a", "id-b"]) {
      insert(AuditEventType.SECRET_READ, secretId, true);
      insert(AuditEventType.SECRET_USE, secretId, false);
    }
  }

  it("countAuditLog counts what the listing holds, by event type: scoped on the SQL path and past the SQL variable ceiling, and unscoped", () => {
    insertMixedTrail();
    const unscoped = store.countAuditLog();
    for (const visibleSecretIds of [["id-a"], [], BEYOND_SQL_CEILING]) {
      const scoped = store.countAuditLog({ visibleSecretIds });
      expect(scoped).toEqual(countedByHand(store.queryAuditLog({ visibleSecretIds })));
      expect(scoped).not.toEqual(unscoped);
    }
    expect(unscoped).toEqual(countedByHand(store.queryAuditLog()));
  });

  it("countAuditLog applies a filter beside the scope as the listing does, on both paths", () => {
    insertMixedTrail();
    const filters = [
      { success: false },
      { eventType: AuditEventType.SECRET_USE },
      { excludeEventType: AuditEventType.VAULT_UNLOCK },
    ];
    for (const visibleSecretIds of [["id-a"], BEYOND_SQL_CEILING]) {
      for (const filter of filters) {
        expect(store.countAuditLog({ ...filter, visibleSecretIds })).toEqual(
          countedByHand(store.queryAuditLog({ ...filter, visibleSecretIds })),
        );
      }
    }
  });

  it("a scoped reader whose every row is hidden counts none, on both paths; the unscoped reader counts them", () => {
    for (const type of HIDDEN_FROM_SCOPED_READERS) {
      insert(type, null, true);
      insert(type, null, false);
    }
    insert(AuditEventType.ACCESS_DENIED, null, false);
    insert(AuditEventType.SECRET_READ, "id-b", true);
    for (const visibleSecretIds of [["id-a"], [], BEYOND_SQL_CEILING]) {
      expect(store.countAuditLog({ visibleSecretIds })).toEqual([]);
    }
    expect(store.countAuditLog()).toEqual([
      { event_type: AuditEventType.ACCESS_DENIED, succeeded: 0, failed: 1 },
      { event_type: AuditEventType.PROXY_PASS, succeeded: 1, failed: 1 },
      { event_type: AuditEventType.SECRET_READ, succeeded: 1, failed: 0 },
      { event_type: AuditEventType.VAULT_READ, succeeded: 1, failed: 1 },
    ]);
  });
});

describe("transaction", () => {
  it("commits on success", () => {
    store.transaction(() => {
      store.setMeta("tx-key", "tx-value");
    });
    expect(store.getMeta("tx-key")).toBe("tx-value");
  });

  it("rolls back on error", () => {
    try {
      store.transaction(() => {
        store.setMeta("rollback-key", "value");
        throw new Error("abort");
      });
    } catch {
      // expected
    }
    expect(store.getMeta("rollback-key")).toBeUndefined();
  });
});

describe("revoked_tokens", () => {
  it("inserts and queries a revoked token", () => {
    store.insertRevokedToken("jti-abc", Date.now() + 3_600_000);
    expect(store.isTokenRevoked("jti-abc")).toBe(true);
    expect(store.isTokenRevoked("jti-unknown")).toBe(false);
  });

  it("INSERT OR IGNORE on duplicate jti", () => {
    const expiresAt = Date.now() + 3_600_000;
    store.insertRevokedToken("jti-dup", expiresAt);
    store.insertRevokedToken("jti-dup", expiresAt + 100); // should not throw
    expect(store.isTokenRevoked("jti-dup")).toBe(true);
  });

  it("prunes expired tokens", () => {
    const past = Date.now() - 100_000;
    const future = Date.now() + 3_600_000;
    store.insertRevokedToken("jti-expired", past);
    store.insertRevokedToken("jti-active", future);

    const pruned = store.pruneExpiredTokens();
    expect(pruned).toBe(1);
    expect(store.isTokenRevoked("jti-expired")).toBe(false);
    expect(store.isTokenRevoked("jti-active")).toBe(true);
  });

  it("counts an entry past its own expiry as absent before any prune, one at it as standing", () => {
    const expiresAt = Date.now() + 60_000;
    store.insertRevokedToken("jti-ended", expiresAt);

    expect(
      [expiresAt - 1, expiresAt, expiresAt + 1].map((now) =>
        store.isTokenRevoked("jti-ended", now),
      ),
    ).toEqual([true, true, false]);
    store.insertRevokedToken("jti-past", Date.now() - 1);
    expect(store.isTokenRevoked("jti-past")).toBe(false);
  });

  it("the baseline creates the revoked_tokens table", () => {
    const row = store.db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='revoked_tokens'")
      .get() as { name: string } | undefined;
    expect(row?.name).toBe("revoked_tokens");
  });
});

// ---------------------------------------------------------------------------
// OAuth token helpers
// ---------------------------------------------------------------------------

function makeOAuthToken(secretId: string, overrides: Partial<OAuthTokenRow> = {}): OAuthTokenRow {
  return {
    secret_id: secretId,
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: "https://github.com/login/oauth/access_token",
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id_encrypted: new Uint8Array([10, 20, 30]),
    client_id_iv: new Uint8Array(12).fill(1),
    client_id_tag: new Uint8Array(16).fill(2),
    client_secret_encrypted: null,
    client_secret_iv: null,
    client_secret_tag: null,
    scopes: null,
    refresh_token_encrypted: null,
    refresh_token_iv: null,
    refresh_token_tag: null,
    access_token_encrypted: null,
    access_token_iv: null,
    access_token_tag: null,
    access_token_expires_at: null,
    redirect_uri: null,
    pkce_method: "S256",
    token_endpoint_auth_method: "client_secret_post",
    ...overrides,
  };
}

function makeCertificate(
  secretId: string,
  overrides: Partial<CertificateRow> = {},
): CertificateRow {
  return {
    secret_id: secretId,
    subject: "CN=example.com",
    issuer: null,
    serial_number: null,
    not_before: null,
    not_after: null,
    private_key_encrypted: new Uint8Array([40, 50, 60]),
    private_key_iv: new Uint8Array(12).fill(3),
    private_key_tag: new Uint8Array(16).fill(4),
    certificate_pem: null,
    chain_pem: null,
    csr_pem: null,
    auto_renew: false,
    renew_before_days: 30,
    acme_account_encrypted: null,
    acme_account_iv: null,
    acme_account_tag: null,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// oauth_tokens CRUD
// ---------------------------------------------------------------------------

describe("oauth_tokens CRUD", () => {
  it("inserts and retrieves an OAuth token record", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);

    const oauthRow = makeOAuthToken(secret.id);
    store.insertOAuthToken(oauthRow);

    const retrieved = store.getOAuthToken(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.secret_id).toBe(secret.id);
    expect(retrieved?.provider).toBe("github");
    expect(retrieved?.grant_type).toBe("authorization_code");
    expect(retrieved?.token_endpoint).toBe("https://github.com/login/oauth/access_token");
    expect(retrieved?.pkce_method).toBe("S256");
  });

  it("returns undefined for missing OAuth token", () => {
    expect(store.getOAuthToken("nonexistent")).toBeUndefined();
  });

  it("roundtrips token_endpoint_auth_method (never null on the v1.5 baseline)", () => {
    const basicSecret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(basicSecret);
    store.insertOAuthToken(
      makeOAuthToken(basicSecret.id, { token_endpoint_auth_method: "client_secret_basic" }),
    );
    expect(store.getOAuthToken(basicSecret.id)?.token_endpoint_auth_method).toBe(
      "client_secret_basic",
    );

    const postSecret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(postSecret);
    store.insertOAuthToken(makeOAuthToken(postSecret.id));
    expect(store.getOAuthToken(postSecret.id)?.token_endpoint_auth_method).toBe(
      "client_secret_post",
    );
  });

  it("stores and retrieves encrypted client_id blob", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);

    const oauthRow = makeOAuthToken(secret.id);
    store.insertOAuthToken(oauthRow);

    const retrieved = store.getOAuthToken(secret.id);
    expect(retrieved?.client_id_encrypted).toBeInstanceOf(Uint8Array);
    expect(
      Buffer.from(retrieved?.client_id_encrypted ?? []).equals(
        Buffer.from(oauthRow.client_id_encrypted),
      ),
    ).toBe(true);
  });

  it("stores nullable encrypted fields as null", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);

    store.insertOAuthToken(makeOAuthToken(secret.id));

    const retrieved = store.getOAuthToken(secret.id);
    expect(retrieved?.client_secret_encrypted).toBeNull();
    expect(retrieved?.refresh_token_encrypted).toBeNull();
    expect(retrieved?.access_token_encrypted).toBeNull();
  });

  it("stores and retrieves all encrypted optional fields", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);

    const oauthRow = makeOAuthToken(secret.id, {
      client_secret_encrypted: new Uint8Array([11, 22]),
      client_secret_iv: new Uint8Array(12).fill(5),
      client_secret_tag: new Uint8Array(16).fill(6),
      refresh_token_encrypted: new Uint8Array([33, 44]),
      refresh_token_iv: new Uint8Array(12).fill(7),
      refresh_token_tag: new Uint8Array(16).fill(8),
      access_token_encrypted: new Uint8Array([55, 66]),
      access_token_iv: new Uint8Array(12).fill(9),
      access_token_tag: new Uint8Array(16).fill(10),
      access_token_expires_at: Date.now() + 3600_000,
      scopes: '["repo","user"]',
      redirect_uri: "http://localhost:19876/oauth/callback",
    });
    store.insertOAuthToken(oauthRow);

    const retrieved = store.getOAuthToken(secret.id);
    expect(retrieved?.client_secret_encrypted).toBeInstanceOf(Uint8Array);
    expect(retrieved?.refresh_token_encrypted).toBeInstanceOf(Uint8Array);
    expect(retrieved?.access_token_encrypted).toBeInstanceOf(Uint8Array);
    expect(retrieved?.scopes).toBe('["repo","user"]');
    expect(retrieved?.redirect_uri).toBe("http://localhost:19876/oauth/callback");
    expect(retrieved?.access_token_expires_at).toBe(oauthRow.access_token_expires_at);
  });

  it("updates token fields", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);
    store.insertOAuthToken(makeOAuthToken(secret.id));

    const newAccessToken = new Uint8Array([99, 88, 77]);
    const newIv = new Uint8Array(12).fill(11);
    const newTag = new Uint8Array(16).fill(12);
    const expiresAt = Date.now() + 7200_000;

    store.updateOAuthToken(secret.id, {
      access_token_encrypted: newAccessToken,
      access_token_iv: newIv,
      access_token_tag: newTag,
      access_token_expires_at: expiresAt,
    });

    const retrieved = store.getOAuthToken(secret.id);
    expect(
      Buffer.from(retrieved?.access_token_encrypted ?? []).equals(Buffer.from(newAccessToken)),
    ).toBe(true);
    expect(retrieved?.access_token_expires_at).toBe(expiresAt);
  });

  it("rejects update with invalid column name", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);
    store.insertOAuthToken(makeOAuthToken(secret.id));

    expect(() => store.updateOAuthToken(secret.id, { "DROP TABLE; --": "x" } as never)).toThrow(
      "Invalid column name",
    );
  });

  it("cascades delete when secret is deleted", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN });
    store.insertSecret(secret);
    store.insertOAuthToken(makeOAuthToken(secret.id));

    store.deleteSecret(secret.id);
    expect(store.getOAuthToken(secret.id)).toBeUndefined();
  });

  it("getExpiringOAuthTokens returns tokens expiring within window", () => {
    const s1 = makeSecret({ type: SecretType.OAUTH_TOKEN, status: SecretStatus.ACTIVE });
    const s2 = makeSecret({ type: SecretType.OAUTH_TOKEN, status: SecretStatus.ACTIVE });
    const s3 = makeSecret({ type: SecretType.OAUTH_TOKEN, status: SecretStatus.ACTIVE });
    store.insertSecret(s1);
    store.insertSecret(s2);
    store.insertSecret(s3);

    // Expiring in 2 minutes
    store.insertOAuthToken(
      makeOAuthToken(s1.id, { access_token_expires_at: Date.now() + 2 * 60 * 1000 }),
    );
    // Expiring in 10 minutes
    store.insertOAuthToken(
      makeOAuthToken(s2.id, { access_token_expires_at: Date.now() + 10 * 60 * 1000 }),
    );
    // No expiry set
    store.insertOAuthToken(makeOAuthToken(s3.id, { access_token_expires_at: null }));

    // Query for tokens expiring within 5 minutes
    const expiring = store.getExpiringOAuthTokens(5 * 60 * 1000);
    expect(expiring).toHaveLength(1);
    expect(expiring[0]?.secret_id).toBe(s1.id);
  });

  it("getExpiringOAuthTokens excludes revoked secrets", () => {
    const secret = makeSecret({ type: SecretType.OAUTH_TOKEN, status: SecretStatus.REVOKED });
    store.insertSecret(secret);
    store.insertOAuthToken(
      makeOAuthToken(secret.id, { access_token_expires_at: Date.now() + 60_000 }),
    );

    const expiring = store.getExpiringOAuthTokens(5 * 60 * 1000);
    expect(expiring).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// certificates CRUD
// ---------------------------------------------------------------------------

describe("certificates CRUD", () => {
  it("inserts and retrieves a certificate record", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);

    const certRow = makeCertificate(secret.id);
    store.insertCertificate(certRow);

    const retrieved = store.getCertificate(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.secret_id).toBe(secret.id);
    expect(retrieved?.subject).toBe("CN=example.com");
    expect(retrieved?.auto_renew).toBe(false);
    expect(retrieved?.renew_before_days).toBe(30);
  });

  it("returns undefined for missing certificate", () => {
    expect(store.getCertificate("nonexistent")).toBeUndefined();
  });

  it("stores and retrieves encrypted private key blob", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);

    const certRow = makeCertificate(secret.id);
    store.insertCertificate(certRow);

    const retrieved = store.getCertificate(secret.id);
    expect(retrieved?.private_key_encrypted).toBeInstanceOf(Uint8Array);
    expect(
      Buffer.from(retrieved?.private_key_encrypted ?? []).equals(
        Buffer.from(certRow.private_key_encrypted),
      ),
    ).toBe(true);
  });

  it("stores all optional fields", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);

    const now = Date.now();
    const certRow = makeCertificate(secret.id, {
      issuer: "CN=Let's Encrypt",
      serial_number: "0123456789abcdef",
      not_before: now - 86_400_000,
      not_after: now + 90 * 86_400_000,
      certificate_pem: "-----BEGIN CERTIFICATE-----\nMII...",
      chain_pem: "-----BEGIN CERTIFICATE-----\nMII...",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nMII...",
      auto_renew: true,
      renew_before_days: 14,
      acme_account_encrypted: new Uint8Array([70, 80]),
      acme_account_iv: new Uint8Array(12).fill(11),
      acme_account_tag: new Uint8Array(16).fill(12),
    });
    store.insertCertificate(certRow);

    const retrieved = store.getCertificate(secret.id);
    expect(retrieved?.issuer).toBe("CN=Let's Encrypt");
    expect(retrieved?.serial_number).toBe("0123456789abcdef");
    expect(retrieved?.not_before).toBe(certRow.not_before);
    expect(retrieved?.not_after).toBe(certRow.not_after);
    expect(retrieved?.certificate_pem).toBe(certRow.certificate_pem);
    expect(retrieved?.chain_pem).toBe(certRow.chain_pem);
    expect(retrieved?.csr_pem).toBe(certRow.csr_pem);
    expect(retrieved?.auto_renew).toBe(true);
    expect(retrieved?.renew_before_days).toBe(14);
    expect(retrieved?.acme_account_encrypted).toBeInstanceOf(Uint8Array);
  });

  it("updates certificate fields", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);
    store.insertCertificate(makeCertificate(secret.id));

    const newExpiry = Date.now() + 365 * 86_400_000;
    store.updateCertificate(secret.id, {
      issuer: "CN=Updated Issuer",
      not_after: newExpiry,
      certificate_pem: "-----BEGIN CERTIFICATE-----\nUpdated...",
      auto_renew: true,
    });

    const retrieved = store.getCertificate(secret.id);
    expect(retrieved?.issuer).toBe("CN=Updated Issuer");
    expect(retrieved?.not_after).toBe(newExpiry);
    expect(retrieved?.certificate_pem).toBe("-----BEGIN CERTIFICATE-----\nUpdated...");
    expect(retrieved?.auto_renew).toBe(true);
  });

  it("the key and account columns update as bytes", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);
    store.insertCertificate(makeCertificate(secret.id));
    const columns = {
      private_key_encrypted: Uint8Array.of(0, 1, 2, 0xff).subarray(1),
      private_key_iv: new Uint8Array(12).fill(21),
      private_key_tag: new Uint8Array(16).fill(22),
      acme_account_encrypted: Uint8Array.of(0, 0x80, 4).subarray(1),
      acme_account_iv: new Uint8Array(12).fill(23),
      acme_account_tag: new Uint8Array(16).fill(24),
    };

    store.updateCertificate(secret.id, columns);

    expect(store.getCertificate(secret.id)).toEqual(makeCertificate(secret.id, columns));
    const names = Object.keys(columns);
    expect(
      store.db
        .prepare(`SELECT ${names.map((name) => `typeof(${name})`).join(", ")} FROM certificates`)
        .raw()
        .get(),
    ).toEqual(names.map(() => "blob"));
  });

  it("rejects update with invalid column name", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);
    store.insertCertificate(makeCertificate(secret.id));

    expect(() => store.updateCertificate(secret.id, { "DROP TABLE; --": "x" } as never)).toThrow(
      "Invalid column name",
    );
  });

  it("cascades delete when secret is deleted", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE });
    store.insertSecret(secret);
    store.insertCertificate(makeCertificate(secret.id));

    store.deleteSecret(secret.id);
    expect(store.getCertificate(secret.id)).toBeUndefined();
  });

  it("getExpiringCertificates returns certs expiring within window", () => {
    const s1 = makeSecret({ type: SecretType.CERTIFICATE, status: SecretStatus.ACTIVE });
    const s2 = makeSecret({ type: SecretType.CERTIFICATE, status: SecretStatus.ACTIVE });
    const s3 = makeSecret({ type: SecretType.CERTIFICATE, status: SecretStatus.ACTIVE });
    store.insertSecret(s1);
    store.insertSecret(s2);
    store.insertSecret(s3);

    const dayMs = 86_400_000;
    // Expiring in 10 days
    store.insertCertificate(makeCertificate(s1.id, { not_after: Date.now() + 10 * dayMs }));
    // Expiring in 60 days
    store.insertCertificate(makeCertificate(s2.id, { not_after: Date.now() + 60 * dayMs }));
    // No expiry
    store.insertCertificate(makeCertificate(s3.id, { not_after: null }));

    // Query for certs expiring within 30 days
    const expiring = store.getExpiringCertificates(30);
    expect(expiring).toHaveLength(1);
    expect(expiring[0]?.secret_id).toBe(s1.id);
  });

  it("getExpiringCertificates excludes revoked secrets", () => {
    const secret = makeSecret({ type: SecretType.CERTIFICATE, status: SecretStatus.REVOKED });
    store.insertSecret(secret);
    store.insertCertificate(makeCertificate(secret.id, { not_after: Date.now() + 86_400_000 }));

    const expiring = store.getExpiringCertificates(30);
    expect(expiring).toHaveLength(0);
  });

  it("certificates table has indexes", () => {
    const indexes = store.db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='certificates' ORDER BY name",
      )
      .all() as { name: string }[];
    const names = indexes.map((i) => i.name);
    expect(names).toContain("idx_certs_expiry");
    expect(names).toContain("idx_certs_subject");
  });
});

// ---------------------------------------------------------------------------
// injection_policies CRUD
// ---------------------------------------------------------------------------

function makeInjectionPolicyRow(
  secretId: string,
  overrides: Partial<InjectionPolicyRow> = {},
): InjectionPolicyRow {
  const now = Date.now();
  return {
    secret_id: secretId,
    policy_encrypted: new Uint8Array([1, 2, 3, 4]),
    policy_iv: new Uint8Array(12).fill(7),
    policy_tag: new Uint8Array(16).fill(8),
    created_at: now,
    updated_at: now,
    ...overrides,
  };
}

describe("injection_policies CRUD", () => {
  it("upserts and retrieves a policy", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const row = makeInjectionPolicyRow(secret.id);
    store.upsertInjectionPolicy(row);

    const retrieved = store.getInjectionPolicy(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.secret_id).toBe(secret.id);
    expect(
      Buffer.from(retrieved?.policy_encrypted ?? []).equals(Buffer.from(row.policy_encrypted)),
    ).toBe(true);
  });

  it("returns undefined for missing policy", () => {
    expect(store.getInjectionPolicy("nonexistent")).toBeUndefined();
  });

  it("upsert overwrites the blob but preserves created_at", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const first = makeInjectionPolicyRow(secret.id, { created_at: 1000, updated_at: 1000 });
    store.upsertInjectionPolicy(first);

    const updated = makeInjectionPolicyRow(secret.id, {
      policy_encrypted: new Uint8Array([9, 9, 9]),
      created_at: 5000, // ignored on conflict
      updated_at: 5000,
    });
    store.upsertInjectionPolicy(updated);

    const retrieved = store.getInjectionPolicy(secret.id);
    expect(retrieved?.created_at).toBe(1000);
    expect(retrieved?.updated_at).toBe(5000);
    expect(Buffer.from(retrieved?.policy_encrypted ?? []).equals(Buffer.from([9, 9, 9]))).toBe(
      true,
    );
  });

  it("deletes a policy", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.upsertInjectionPolicy(makeInjectionPolicyRow(secret.id));

    expect(store.deleteInjectionPolicy(secret.id)).toBe(true);
    expect(store.getInjectionPolicy(secret.id)).toBeUndefined();
  });

  it("returns false when deleting a nonexistent policy", () => {
    expect(store.deleteInjectionPolicy("nonexistent")).toBe(false);
  });

  it("cascades delete when secret is deleted", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.upsertInjectionPolicy(makeInjectionPolicyRow(secret.id));

    store.deleteSecret(secret.id);
    expect(store.getInjectionPolicy(secret.id)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// mcp_servers CRUD
// ---------------------------------------------------------------------------

function makeMcpServerRow(secretId: string, overrides: Partial<McpServerRow> = {}): McpServerRow {
  const now = Date.now();
  return {
    secret_id: secretId,
    config_encrypted: new Uint8Array([1, 2, 3, 4]),
    config_iv: new Uint8Array(12).fill(7),
    config_tag: new Uint8Array(16).fill(8),
    created_at: now,
    updated_at: now,
    ...overrides,
  };
}

describe("mcp_servers CRUD", () => {
  it("upserts and retrieves a config", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const row = makeMcpServerRow(secret.id);
    store.upsertMcpServer(row);

    const retrieved = store.getMcpServer(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.secret_id).toBe(secret.id);
    expect(
      Buffer.from(retrieved?.config_encrypted ?? []).equals(Buffer.from(row.config_encrypted)),
    ).toBe(true);
  });

  it("returns undefined for missing config", () => {
    expect(store.getMcpServer("nonexistent")).toBeUndefined();
  });

  it("upsert overwrites the blob but preserves created_at", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const first = makeMcpServerRow(secret.id, { created_at: 1000, updated_at: 1000 });
    store.upsertMcpServer(first);

    const updated = makeMcpServerRow(secret.id, {
      config_encrypted: new Uint8Array([9, 9, 9]),
      created_at: 5000, // ignored on conflict
      updated_at: 5000,
    });
    store.upsertMcpServer(updated);

    const retrieved = store.getMcpServer(secret.id);
    expect(retrieved?.created_at).toBe(1000);
    expect(retrieved?.updated_at).toBe(5000);
    expect(Buffer.from(retrieved?.config_encrypted ?? []).equals(Buffer.from([9, 9, 9]))).toBe(
      true,
    );
  });

  it("deletes a config", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.upsertMcpServer(makeMcpServerRow(secret.id));

    expect(store.deleteMcpServer(secret.id)).toBe(true);
    expect(store.getMcpServer(secret.id)).toBeUndefined();
  });

  it("returns false when deleting a nonexistent config", () => {
    expect(store.deleteMcpServer("nonexistent")).toBe(false);
  });

  it("cascades delete when secret is deleted", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.upsertMcpServer(makeMcpServerRow(secret.id));

    store.deleteSecret(secret.id);
    expect(store.getMcpServer(secret.id)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// connection_configs CRUD
// ---------------------------------------------------------------------------

function makeConnectionConfigRow(
  secretId: string,
  overrides: Partial<ConnectionConfigRow> = {},
): ConnectionConfigRow {
  const now = Date.now();
  return {
    secret_id: secretId,
    config_encrypted: new Uint8Array([1, 2, 3, 4]),
    config_iv: new Uint8Array(12).fill(7),
    config_tag: new Uint8Array(16).fill(8),
    created_at: now,
    updated_at: now,
    ...overrides,
  };
}

describe("connection_configs CRUD", () => {
  it("upserts and retrieves a config", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    const row = makeConnectionConfigRow(secret.id);
    store.upsertConnectionConfig(row);

    const retrieved = store.getConnectionConfig(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.secret_id).toBe(secret.id);
    expect(
      Buffer.from(retrieved?.config_encrypted ?? []).equals(Buffer.from(row.config_encrypted)),
    ).toBe(true);
  });

  it("returns undefined for missing config", () => {
    expect(store.getConnectionConfig("nonexistent")).toBeUndefined();
  });

  it("upsert overwrites the blob but preserves created_at", () => {
    const secret = makeSecret();
    store.insertSecret(secret);

    store.upsertConnectionConfig(
      makeConnectionConfigRow(secret.id, { created_at: 1000, updated_at: 1000 }),
    );
    store.upsertConnectionConfig(
      makeConnectionConfigRow(secret.id, {
        config_encrypted: new Uint8Array([9, 9, 9]),
        created_at: 5000, // ignored on conflict
        updated_at: 5000,
      }),
    );

    const retrieved = store.getConnectionConfig(secret.id);
    expect(retrieved?.created_at).toBe(1000);
    expect(retrieved?.updated_at).toBe(5000);
    expect(Buffer.from(retrieved?.config_encrypted ?? []).equals(Buffer.from([9, 9, 9]))).toBe(
      true,
    );
  });

  it("deletes a config", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.upsertConnectionConfig(makeConnectionConfigRow(secret.id));

    expect(store.deleteConnectionConfig(secret.id)).toBe(true);
    expect(store.getConnectionConfig(secret.id)).toBeUndefined();
  });

  it("returns false when deleting a nonexistent config", () => {
    expect(store.deleteConnectionConfig("nonexistent")).toBe(false);
  });

  it("cascades delete when secret is deleted", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    store.upsertConnectionConfig(makeConnectionConfigRow(secret.id));

    store.deleteSecret(secret.id);
    expect(store.getConnectionConfig(secret.id)).toBeUndefined();
  });
});

describe("a failed insert or upsert names SQLite's code, never the driver's text", () => {
  const writes: { words: string; write: (target: SqliteStore) => void }[] = [
    { words: "Failed to insert secret", write: (target) => target.insertSecret(makeSecret()) },
    {
      words: "Failed to insert OAuth token",
      write: (target) => target.insertOAuthToken(makeOAuthToken("secret-x")),
    },
    {
      words: "Failed to insert certificate",
      write: (target) => target.insertCertificate(makeCertificate("secret-x")),
    },
    {
      words: "Failed to upsert injection policy",
      write: (target) => target.upsertInjectionPolicy(makeInjectionPolicyRow("secret-x")),
    },
    {
      words: "Failed to upsert MCP server config",
      write: (target) => target.upsertMcpServer(makeMcpServerRow("secret-x")),
    },
    {
      words: "Failed to upsert connection config",
      write: (target) => target.upsertConnectionConfig(makeConnectionConfigRow("secret-x")),
    },
  ];

  const failures = [
    {
      kind: "a SQLite code",
      failure: (): Error => Object.assign(new Error(MARKER), { code: "SQLITE_FULL" }),
      named: "SQLITE_FULL",
    },
    {
      kind: "an unlisted code",
      failure: (): Error => Object.assign(new Error(MARKER), { code: `sqlite_full; ${MARKER}` }),
      named: "unknown",
    },
    {
      kind: "a code getter that throws",
      failure: (): Error =>
        Object.defineProperty(new Error(MARKER), "code", {
          get() {
            throw new Error(MARKER);
          },
        }),
      named: "unknown",
    },
  ];

  it.each(
    writes.flatMap(({ words, write }) =>
      failures.map(({ kind, failure, named }) => ({ words, write, kind, failure, named })),
    ),
  )("$words, $kind: DATABASE_ERROR ending ($named)", async ({ words, write, failure, named }) => {
    vi.spyOn(store.db, "prepare").mockImplementationOnce(
      () =>
        ({
          run: () => {
            throw failure();
          },
        }) as unknown as ReturnType<typeof store.db.prepare>,
    );

    const err = await expectVaultError(() => write(store), ErrorCode.DATABASE_ERROR);

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe(`Database error: ${words} (${named})`);
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });
});

describe("concurrent access", () => {
  it("two in-memory stores are independent", () => {
    const store2 = new SqliteStore(":memory:");

    store.setMeta("store1-key", "value");
    expect(store2.getMeta("store1-key")).toBeUndefined();

    store2.close();
  });
});

describe("concurrent file-based WAL access", () => {
  let fileDir: string;
  let filePath: string;
  let fileStore1: SqliteStore;
  let fileStore2: SqliteStore;

  beforeEach(() => {
    fileDir = join(tmpdir(), `harpoc-wal-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    mkdirSync(fileDir, { recursive: true });
    filePath = join(fileDir, "test.vault.db");
    fileStore1 = new SqliteStore(filePath);
    fileStore2 = new SqliteStore(filePath);
  });

  afterEach(() => {
    fileStore1.close();
    fileStore2.close();
    rmSync(fileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("two stores share data via same file", () => {
    fileStore1.setMeta("shared-key", "shared-value");
    expect(fileStore2.getMeta("shared-key")).toBe("shared-value");
  });

  it("WAL mode is set for file-based DB", () => {
    const result = fileStore1.db.pragma("journal_mode") as { journal_mode: string }[];
    expect(result[0]?.journal_mode).toBe("wal");
  });

  it("concurrent reader sees writer's inserts", () => {
    const secret = makeSecret();
    fileStore1.insertSecret(secret);

    const retrieved = fileStore2.getSecret(secret.id);
    expect(retrieved).toBeDefined();
    expect(retrieved?.id).toBe(secret.id);
  });
});

describe("JSON columns are read strictly", () => {
  const TOKEN_ROW = {
    jti: "jti-strict-1",
    subject: "agent-1",
    principal_type: "agent" as const,
    agent_id: null,
    scope: ["read" as const, "use" as const],
    project: null,
    secrets: ["secret-a"],
    label: null,
    issued_at: Date.now(),
    expires_at: Date.now() + 60_000,
    revoked_at: null,
  };

  it("a policy whose permissions column holds an unknown value is VAULT_CORRUPTED naming the column", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    const policy = makePolicy(secret.id);
    store.insertPolicy(policy);
    store.db
      .prepare("UPDATE access_policies SET permissions = ? WHERE id = ?")
      .run('["read","fly"]', policy.id);
    expect(() => store.getPolicy(policy.id)).toThrow(
      expect.objectContaining({
        code: ErrorCode.VAULT_CORRUPTED,
        message: expect.stringContaining(
          `access_policies.permissions for ${policy.id} is malformed`,
        ),
      }),
    );
  });

  it("a policy whose permissions column is not JSON is VAULT_CORRUPTED, never a SyntaxError", () => {
    const secret = makeSecret();
    store.insertSecret(secret);
    const policy = makePolicy(secret.id);
    store.insertPolicy(policy);
    store.db
      .prepare("UPDATE access_policies SET permissions = ? WHERE id = ?")
      .run("not json", policy.id);
    expect(() => store.getPolicy(policy.id)).toThrow(
      expect.objectContaining({
        code: ErrorCode.VAULT_CORRUPTED,
        message: expect.stringContaining("is not JSON"),
      }),
    );
  });

  it("an issued token whose scope or secrets column is malformed is VAULT_CORRUPTED naming the column", () => {
    store.insertIssuedToken(TOKEN_ROW);
    store.db
      .prepare("UPDATE issued_tokens SET scope = ? WHERE jti = ?")
      .run('["fly"]', TOKEN_ROW.jti);
    expect(() => store.getIssuedToken(TOKEN_ROW.jti)).toThrow(
      expect.objectContaining({
        message: expect.stringContaining(`issued_tokens.scope for ${TOKEN_ROW.jti} is malformed`),
      }),
    );
    store.db
      .prepare("UPDATE issued_tokens SET scope = ?, secrets = ? WHERE jti = ?")
      .run('["read"]', '[""]', TOKEN_ROW.jti);
    expect(() => store.getIssuedToken(TOKEN_ROW.jti)).toThrow(
      expect.objectContaining({
        message: expect.stringContaining(`issued_tokens.secrets for ${TOKEN_ROW.jti} is malformed`),
      }),
    );
  });
});
