import { X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import type {
  CallerContext,
  ExpiringCertificateInfo,
  ExpiringOAuthTokenInfo,
  OAuthProviderConfig,
  Permission,
  PrincipalType,
} from "@harpoc/shared";
import type { DecryptedAuditEvent } from "./audit/audit-query.js";
import type { SqliteStore } from "./storage/sqlite-store.js";
import { PROXY_CA_HANDLE, VaultEngine } from "./vault-engine.js";
import { nonReadAuditCount, registerAgents, storeOf } from "./__fixtures__/engine-seams.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { expectAbsent } from "@harpoc/test-utils";

/**
 * The expiring-status projections hand out metadata only: no encrypted
 * column ever leaves core, and the result is policy-filtered exactly like
 * `listSecrets`, silently.
 */

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 86_400_000;
const ACCESS_TOKEN_VALUE = "at-1";
const REFRESH_TOKEN_VALUE = "rt-1";
const MY_CLIENT_SECRET = "my-client-secret";
const PEM_ARMOR = "PRIVATE KEY";

let tempDir: string;
let dbPath: string;
let engine: VaultEngine;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-expiring-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  engine = new VaultEngine({ dbPath, sessionPath: join(tempDir, "session.json") });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function oauthConfig(overrides?: Partial<OAuthProviderConfig>): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: "https://github.com/login/oauth/access_token",
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "my-client-id",
    client_secret: "my-client-secret",
    scopes: ["repo"],
    ...overrides,
  };
}

function agent(id: string, project?: string): CallerContext {
  const caller: CallerContext = { principal_type: "agent", principal_id: id };
  if (project) caller.project = project;
  return caller;
}

function grant(
  secretId: string,
  principalType: PrincipalType,
  principalId: string,
  permissions: Permission[],
): void {
  if (principalType === "agent") registerAgents(engine, principalId);
  engine.grantPolicy({ secretId, principalType, principalId, permissions }, "test-admin");
}

function readRows(operation: string): DecryptedAuditEvent[] {
  return engine
    .queryAudit({ eventType: AuditEventType.VAULT_READ })
    .filter((row) => row.detail?.operation === operation);
}

/**
 * A renewal window covering the fixture's remaining validity: whole days to its
 * `validTo` plus a one-day margin, floored at 1 (the checked-in pair is already
 * expired) and clamped at 365 — the engine's `renew_before_days` ceiling, which
 * refuses anything wider. Derived rather than hardcoded so a regenerated
 * fixture stays covered, up to that ceiling.
 */
function windowDaysCovering(certPem: string): number {
  const validToMs = new Date(new X509Certificate(certPem).validTo).getTime();
  return Math.min(365, Math.max(1, Math.ceil((validToMs - Date.now()) / DAY_MS) + 1));
}

/** Move an OAuth row's access-token expiry out of band — a completion runs once per secret. */
function setAccessTokenExpiry(secretId: string, expiresAt: number): void {
  const db = new Database(dbPath);
  try {
    const { changes }: { changes: number } = db
      .prepare("UPDATE oauth_tokens SET access_token_expires_at = ? WHERE secret_id = ?")
      .run(expiresAt, secretId);
    expect(changes).toBe(1);
  } finally {
    db.close();
  }
}

/**
 * Fixture surgery: every checked-in certificate is either long expired or valid
 * for a decade, so none of them lands strictly inside the scheduler's wide net
 * with its own renewal window still ahead. Moving its validity out-of-band is the
 * only way to exercise the per-row window filter. Both ends move: the window is held against the
 * certificate's lifetime, which beside a fixture's fixed `not_before` would grow with the calendar.
 *
 * The row count is asserted: an UPDATE matching nothing is silent, and the
 * caller would go on asserting about the fixture's own imported validity window
 * while believing it had moved it.
 */
function setValidity(secretId: string, notBefore: number, notAfter: number): void {
  const db = new Database(dbPath);
  try {
    const { changes }: { changes: number } = db
      .prepare("UPDATE certificates SET not_before = ?, not_after = ? WHERE secret_id = ?")
      .run(notBefore, notAfter, secretId);
    expect(changes).toBe(1);
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// getExpiringOAuthTokenStatuses
// ---------------------------------------------------------------------------

describe("getExpiringOAuthTokenStatuses", () => {
  it("projects expiring OAuth tokens to metadata only", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gh", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);

    const items = engine.getExpiringOAuthTokenStatuses(HOUR_MS);

    expect(items).toHaveLength(1);
    expect(Object.keys(items[0] as object).sort()).toEqual([
      "access_token_expires_at",
      "handle",
      "has_refresh_token",
      "name",
      "project",
      "provider",
      "refresh_status",
    ]);
    expect(items[0]).toMatchObject({
      handle: "secret://gh",
      name: "gh",
      project: null,
      provider: "github",
      has_refresh_token: true,
      // Inside the caller's 1 h window but outside the 5 min refresh buffer.
      refresh_status: "ok",
    });
  });

  it("carries neither the encrypted columns nor the token values", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gh", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);

    const serialized = JSON.stringify(engine.getExpiringOAuthTokenStatuses(HOUR_MS));
    expectAbsent(serialized, ACCESS_TOKEN_VALUE);
    expectAbsent(serialized, REFRESH_TOKEN_VALUE);
    expectAbsent(serialized, MY_CLIENT_SECRET);
    expect(serialized).not.toContain("encrypted");
    expect(serialized).not.toContain("my-client-id");
    expect(serialized).not.toContain("secret_id");
  });

  it("carries the project on a project-scoped secret", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gh", oauthConfig(), "api");
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);

    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)[0]).toMatchObject({
      handle: "secret://api/gh",
      name: "gh",
      project: "api",
    });
  });

  it("excludes a token expiring beyond the window", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("later", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 4 * HOUR_MS, flowMark);

    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)).toEqual([]);
    expect(engine.getExpiringOAuthTokenStatuses(5 * HOUR_MS)).toHaveLength(1);
  });

  it("excludes a token with no recorded expiry", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("no-expiry", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", undefined, flowMark);

    expect(engine.getExpiringOAuthTokenStatuses(365 * DAY_MS)).toEqual([]);
  });

  it("derives refresh_status the way getOAuthTokenStatus does", async () => {
    const cases: { name: string; refresh?: string; expiresAt: number; expected: string }[] = [
      { name: "no-refresh", expiresAt: Date.now() + 30 * MINUTE_MS, expected: "no_refresh_token" },
      { name: "gone", refresh: "rt", expiresAt: Date.now() - MINUTE_MS, expected: "expired" },
      {
        name: "soon",
        refresh: "rt",
        expiresAt: Date.now() + 2 * MINUTE_MS,
        expected: "expiring_soon",
      },
      { name: "fine", refresh: "rt", expiresAt: Date.now() + 60 * MINUTE_MS, expected: "ok" },
    ];

    for (const c of cases) {
      const { secretId, flowMark } = await engine.createOAuthSecret(c.name, oauthConfig());
      await engine.completeOAuthFlow(secretId, "at", c.refresh, c.expiresAt, flowMark);

      const projected = engine
        .getExpiringOAuthTokenStatuses(2 * HOUR_MS)
        .find((i) => i.name === c.name);
      expect(projected?.refresh_status).toBe(c.expected);
      expect(projected?.refresh_status).toBe(engine.getOAuthTokenStatus(secretId).refresh_status);
    }
  });

  it("keeps the store's soonest-first order", async () => {
    const later = await engine.createOAuthSecret("later", oauthConfig());
    await engine.completeOAuthFlow(
      later.secretId,
      "at",
      "rt",
      Date.now() + 50 * MINUTE_MS,
      later.flowMark,
    );
    const sooner = await engine.createOAuthSecret("sooner", oauthConfig());
    await engine.completeOAuthFlow(
      sooner.secretId,
      "at",
      "rt",
      Date.now() + 10 * MINUTE_MS,
      sooner.flowMark,
    );

    expect(engine.getExpiringOAuthTokenStatuses(2 * HOUR_MS).map((i) => i.name)).toEqual([
      "sooner",
      "later",
    ]);
  });

  it("drops policy-gated secrets for a token-derived caller: one vault.read row a read, the dropped row counted as withheld, and no other row", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gated", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);
    grant(secretId, "agent", "alice", ["use"]);

    const before = nonReadAuditCount(engine);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("mallory"))).toEqual([]);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("alice"))).toEqual([]);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)).toHaveLength(1);
    expect(nonReadAuditCount(engine)).toBe(before);
    expect(readRows("expiring_oauth").map((row) => [row.principal_id, row.detail])).toEqual([
      [null, { operation: "expiring_oauth", count: 1, withheld: 0 }],
      ["alice", { operation: "expiring_oauth", count: 0, withheld: 1 }],
      ["mallory", { operation: "expiring_oauth", count: 0, withheld: 1 }],
    ]);
  });

  it("a `list` grant restores the row for its principal only", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gated", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);
    grant(secretId, "agent", "alice", ["list"]);

    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("alice"))).toHaveLength(1);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("mallory"))).toEqual([]);
  });

  it("derives the project principal like every other enumeration surface", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gated", oauthConfig(), "api");
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);
    grant(secretId, "project", "api", ["list"]);

    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("any", "api"))).toHaveLength(1);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("any"))).toEqual([]);
  });

  it("a secret with no grant is invisible to a token-derived caller", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("open", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);

    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, agent("anyone"))).toHaveLength(0);
  });

  it("refuses while the vault is locked", async () => {
    await engine.lock();
    expect(() => engine.getExpiringOAuthTokenStatuses(HOUR_MS)).toThrow(
      expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }),
    );
  });
});

// ---------------------------------------------------------------------------
// getExpiringCertificateStatuses
// ---------------------------------------------------------------------------

describe("getExpiringCertificateStatuses", () => {
  it("projects certificates inside their own window to metadata only", async () => {
    await engine.importCertificate("expired-leaf", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
      renewBeforeDays: windowDaysCovering(fx("expired-cert.pem")),
    });

    const items = engine.getExpiringCertificateStatuses();

    expect(items).toHaveLength(1);
    expect(Object.keys(items[0] as object).sort()).toEqual([
      "auto_renew",
      "handle",
      "name",
      "not_after",
      "project",
      "renew_before_days",
      "renewal_status",
      "subject",
    ]);
    expect(items[0]).toMatchObject({
      handle: "secret://expired-leaf",
      name: "expired-leaf",
      project: null,
      auto_renew: false,
      renew_before_days: 1,
      renewal_status: "expired",
    });
    expect((items[0] as ExpiringCertificateInfo).subject).toContain("expired.example.com");
  });

  it("carries neither the encrypted columns nor the key material", async () => {
    await engine.importCertificate("expired-leaf", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
      autoRenew: true,
      acmeIssued: true,
      renewBeforeDays: 1,
    });

    const serialized = JSON.stringify(engine.getExpiringCertificateStatuses());
    expectAbsent(serialized, PEM_ARMOR);
    expect(serialized).not.toContain("encrypted");
    expect(serialized).not.toContain("BEGIN CERTIFICATE");
    expect(serialized).not.toContain("secret_id");
    expect(serialized).not.toContain("acme");
  });

  it("applies each row's own renew_before_days, not one shared window", async () => {
    const narrow = await engine.importCertificate("narrow", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
      renewBeforeDays: 1,
    });
    const wide = await engine.importCertificate("wide", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 200,
    });
    // Both rows land 100 days out — inside the scheduler's wide net, so only the
    // per-row window can separate them.
    const now = Date.now();
    setValidity(narrow.secretId, now - 265 * DAY_MS, now + 100 * DAY_MS);
    setValidity(wide.secretId, now - 265 * DAY_MS, now + 100 * DAY_MS);

    const items = engine.getExpiringCertificateStatuses();
    expect(items.map((i) => i.name)).toEqual(["wide"]);
    expect(items[0]).toMatchObject({ renew_before_days: 200, renewal_status: "expiring_soon" });
  });

  it("ignores a certificate beyond the scheduler's wide net", async () => {
    await engine.importCertificate("decade", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 365,
    });

    expect(engine.getExpiringCertificateStatuses()).toEqual([]);
  });

  it("ignores a CSR-only row that has no validity window yet", async () => {
    await engine.importCertificate("pending", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=pending.example.com",
      renewBeforeDays: 365,
    });

    expect(engine.getExpiringCertificateStatuses()).toEqual([]);
  });

  it("carries the project on a project-scoped secret", async () => {
    await engine.importCertificate(
      "expired-leaf",
      fx("expired-key.pem"),
      { certificatePem: fx("expired-cert.pem"), renewBeforeDays: 1 },
      "api",
    );

    expect(engine.getExpiringCertificateStatuses()[0]).toMatchObject({
      handle: "secret://api/expired-leaf",
      name: "expired-leaf",
      project: "api",
    });
  });

  it("derives renewal_status the way getCertificateStatus does", async () => {
    const { secretId } = await engine.importCertificate("expired-leaf", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
      renewBeforeDays: 1,
    });

    const projected = engine.getExpiringCertificateStatuses()[0] as ExpiringCertificateInfo;
    expect(projected.renewal_status).toBe(engine.getCertificateStatus(secretId).renewal_status);
    expect(projected.not_after).toBe(engine.getCertificateStatus(secretId).not_after);
    expect(projected.auto_renew).toBe(engine.getCertificateStatus(secretId).auto_renew);
  });

  it("drops policy-gated secrets for a token-derived caller: one vault.read row a read, the dropped row counted as withheld, and no other row", async () => {
    const { secretId } = await engine.importCertificate("gated", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
      renewBeforeDays: 1,
    });
    grant(secretId, "agent", "alice", ["use"]);

    const before = nonReadAuditCount(engine);
    expect(engine.getExpiringCertificateStatuses(agent("mallory"))).toEqual([]);
    expect(engine.getExpiringCertificateStatuses(agent("alice"))).toEqual([]);
    expect(engine.getExpiringCertificateStatuses()).toHaveLength(1);
    expect(nonReadAuditCount(engine)).toBe(before);
    expect(readRows("expiring_certificates").map((row) => [row.principal_id, row.detail])).toEqual([
      [null, { operation: "expiring_certificates", count: 1, withheld: 0 }],
      ["alice", { operation: "expiring_certificates", count: 0, withheld: 1 }],
      ["mallory", { operation: "expiring_certificates", count: 0, withheld: 1 }],
    ]);
  });

  it("a `list` grant restores the row for its principal only", async () => {
    const { secretId } = await engine.importCertificate("gated", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
      renewBeforeDays: 1,
    });
    grant(secretId, "agent", "alice", ["list"]);

    expect(engine.getExpiringCertificateStatuses(agent("alice"))).toHaveLength(1);
    expect(engine.getExpiringCertificateStatuses(agent("mallory"))).toEqual([]);
  });

  it("refuses while the vault is locked", async () => {
    await engine.lock();
    expect(() => engine.getExpiringCertificateStatuses()).toThrow(
      expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }),
    );
  });
});

// ---------------------------------------------------------------------------
// Inclusive edges — pinned from both sides against a frozen clock
// ---------------------------------------------------------------------------

/**
 * Every threshold on these paths is `<=`. Each case writes its fixture exactly
 * on the edge and asserts the inclusive outcome, then moves it 1 ms past and
 * asserts the opposite — a one-sided assertion holds just as well for a `<`.
 *
 * The clock is frozen before the fixture is written: with a real one the
 * milliseconds between the write and the read shift the edge under the test.
 */
describe("inclusive window and status edges", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("includes an OAuth token expiring exactly at the caller's window edge", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("edge", oauthConfig());

    await engine.completeOAuthFlow(secretId, "at", "rt", Date.now() + HOUR_MS, flowMark);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)).toHaveLength(1);

    setAccessTokenExpiry(secretId, Date.now() + HOUR_MS + 1);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)).toEqual([]);
  });

  it("reports expiring_soon exactly at the 5 min refresh buffer", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("buffer", oauthConfig());

    await engine.completeOAuthFlow(secretId, "at", "rt", Date.now() + 5 * MINUTE_MS, flowMark);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)[0]?.refresh_status).toBe("expiring_soon");

    setAccessTokenExpiry(secretId, Date.now() + 5 * MINUTE_MS + 1);
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS)[0]?.refresh_status).toBe("ok");
  });

  it("includes a certificate landing exactly on its own renew_before_days edge", async () => {
    const { secretId } = await engine.importCertificate("edge", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 30,
    });

    const issued = Date.now() - 60 * DAY_MS;
    setValidity(secretId, issued, Date.now() + 30 * DAY_MS);
    expect(engine.getExpiringCertificateStatuses().map((i) => i.name)).toEqual(["edge"]);

    setValidity(secretId, issued, Date.now() + 30 * DAY_MS + 1);
    expect(engine.getExpiringCertificateStatuses()).toEqual([]);
  });

  it("reports expired exactly at not_after", async () => {
    const { secretId } = await engine.importCertificate("edge", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 30,
    });

    const issued = Date.now() - 90 * DAY_MS;
    setValidity(secretId, issued, Date.now());
    expect(engine.getExpiringCertificateStatuses()[0]?.renewal_status).toBe("expired");

    setValidity(secretId, issued, Date.now() + 1);
    expect(engine.getExpiringCertificateStatuses()[0]?.renewal_status).toBe("expiring_soon");
  });

  const issued = async (renewBeforeDays?: number): Promise<string> => {
    const { secretId } = await engine.importCertificate("short", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      autoRenew: true,
      acmeIssued: true,
      renewBeforeDays,
    });
    return secretId;
  };
  const unconstrainedCa = async (): Promise<string> => {
    await engine.createProxyCa({
      certPem: fx("proxy-ca-pq-intermediate.pem"),
      keyPem: fx("proxy-ca-pq-intermediate-key.pem"),
      rootPem: fx("proxy-ca-pq-root.pem"),
      hosts: ["api.github.com"],
      unconstrained: true,
    });
    return engine.resolveSecretId(PROXY_CA_HANDLE);
  };

  // `ageMs` is the age at the creation: cert-manager's `createCa` dates a CA back five minutes.
  it.each<{
    kind: string;
    store: () => Promise<string>;
    lifetimeMs: number;
    ageMs: number;
    countsMs: number;
    shownDays: number;
  }>([
    {
      kind: "160 hours",
      store: issued,
      lifetimeMs: 160 * HOUR_MS,
      ageMs: 0,
      countsMs: 80 * HOUR_MS,
      shownDays: 30,
    },
    {
      kind: "90 days, 45 chosen",
      store: () => issued(45),
      lifetimeMs: 90 * DAY_MS,
      ageMs: 0,
      countsMs: 30 * DAY_MS,
      shownDays: 45,
    },
    {
      kind: "a Harpoc CA of 7 days",
      store: unconstrainedCa,
      lifetimeMs: 7 * DAY_MS + 5 * MINUTE_MS,
      ageMs: 5 * MINUTE_MS,
      countsMs: (7 * DAY_MS + 5 * MINUTE_MS) / 2,
      shownDays: 30,
    },
    {
      kind: "a Harpoc CA of 30 days",
      store: unconstrainedCa,
      lifetimeMs: 30 * DAY_MS + 5 * MINUTE_MS,
      ageMs: 5 * MINUTE_MS,
      countsMs: (30 * DAY_MS + 5 * MINUTE_MS) / 3,
      shownDays: 30,
    },
  ])(
    "status and listing agree on a certificate whose window is wider than its share, and show the stored days: $kind",
    async ({ store, lifetimeMs, ageMs, countsMs, shownDays }) => {
      const secretId = await store();
      const readAt = (age: number): unknown => {
        const start = Date.now() - age;
        setValidity(secretId, start, start + lifetimeMs);
        return {
          status: engine.getCertificateStatus(secretId).renewal_status,
          listed: engine
            .getExpiringCertificateStatuses()
            .map((i) => [i.renewal_status, i.renew_before_days]),
        };
      };

      const fresh = { status: "ok", listed: [] };
      const due = { status: "expiring_soon", listed: [["expiring_soon", shownDays]] };
      expect(readAt(ageMs)).toEqual(fresh);
      expect(readAt(lifetimeMs - countsMs - 1)).toEqual(fresh);
      expect(readAt(lifetimeMs - countsMs)).toEqual(due);
      expect(readAt(lifetimeMs - 1)).toEqual(due);
      expect(readAt(lifetimeMs)).toEqual({ status: "expired", listed: [["expired", shownDays]] });
    },
  );
});

// ---------------------------------------------------------------------------
// The projections agree with the existing row accessors
// ---------------------------------------------------------------------------

describe("projection/accessor agreement", () => {
  it("the OAuth projection covers exactly the rows the scheduler accessor returns", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret("gh", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * MINUTE_MS, flowMark);

    const rows = engine.getExpiringOAuthTokens(HOUR_MS);
    const projected: ExpiringOAuthTokenInfo[] = engine.getExpiringOAuthTokenStatuses(HOUR_MS);
    expect(projected).toHaveLength(rows.length);
    expect(projected[0]?.access_token_expires_at).toBe(rows[0]?.access_token_expires_at);
  });
});

describe("the expiring reads' vault.read rows", () => {
  const READER: CallerContext = {
    principal_type: "agent",
    principal_id: "alice",
    interface: "rest",
    remote_address: "127.0.0.1",
  };
  const NAMES = ["ledger-oauth", "payroll-oauth", "ledger-cert", "payroll-cert"];

  function liveStore(): SqliteStore {
    return storeOf(engine);
  }

  async function expiringPair(): Promise<void> {
    for (const name of ["ledger-oauth", "payroll-oauth"]) {
      const { secretId, flowMark } = await engine.createOAuthSecret(name, oauthConfig());
      await engine.completeOAuthFlow(
        secretId,
        "at-1",
        "rt-1",
        Date.now() + 30 * MINUTE_MS,
        flowMark,
      );
      if (name === "ledger-oauth") grant(secretId, "agent", "alice", ["list"]);
    }
    for (const name of ["ledger-cert", "payroll-cert"]) {
      const { secretId } = await engine.importCertificate(name, fx("expired-key.pem"), {
        certificatePem: fx("expired-cert.pem"),
        renewBeforeDays: 1,
      });
      if (name === "ledger-cert") grant(secretId, "agent", "alice", ["list"]);
    }
  }

  it.each([
    {
      operation: "expiring_oauth",
      read: () => engine.getExpiringOAuthTokenStatuses(HOUR_MS, READER),
    },
    {
      operation: "expiring_certificates",
      read: () => engine.getExpiringCertificateStatuses(READER),
    },
  ])(
    "$operation: one row after the read — count, withheld, the caller's principal — naming no secret",
    async ({ operation, read }) => {
      await expiringPair();

      expect(read()).toHaveLength(1);

      const rows = readRows(operation);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        secret_id: null,
        principal_type: "agent",
        principal_id: "alice",
        ip_address: "127.0.0.1",
        success: true,
      });
      expect(rows[0]?.detail).toEqual({ operation, count: 1, withheld: 1, interface: "rest" });
      for (const name of NAMES) {
        expect(JSON.stringify(rows[0]?.detail).includes(name)).toBe(false);
      }
    },
  );

  it("with nothing expiring each read still writes its one row: count 0, withheld 0", () => {
    expect(engine.getExpiringOAuthTokenStatuses(HOUR_MS, READER)).toEqual([]);
    expect(engine.getExpiringCertificateStatuses()).toEqual([]);

    expect(readRows("expiring_oauth").map((row) => [row.principal_id, row.detail])).toEqual([
      ["alice", { operation: "expiring_oauth", count: 0, withheld: 0, interface: "rest" }],
    ]);
    expect(readRows("expiring_certificates").map((row) => [row.principal_id, row.detail])).toEqual([
      [null, { operation: "expiring_certificates", count: 0, withheld: 0 }],
    ]);
  });

  it.each([
    {
      operation: "expiring_oauth",
      read: () => engine.getExpiringOAuthTokenStatuses(HOUR_MS, READER),
    },
    {
      operation: "expiring_certificates",
      read: () => engine.getExpiringCertificateStatuses(READER),
    },
  ])(
    "$operation throws the logger's error and returns nothing when its row cannot be written",
    async ({ operation, read }) => {
      await expiringPair();
      vi.spyOn(liveStore(), "insertAuditEvent").mockImplementationOnce(() => {
        throw new Error("audit unavailable");
      });

      let answer: unknown;
      await expectUnwritten(() => {
        answer = read();
      });
      expect(answer).toBeUndefined();
      expect(readRows(operation)).toEqual([]);
    },
  );
});
