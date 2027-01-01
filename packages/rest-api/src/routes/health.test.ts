import { describe, it, expect, vi } from "vitest";
import { Hono } from "hono";
import { ErrorCode, VaultError, VaultState, HARPOC_VERSION } from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import { createHealthRoutes, createExpiringSecretsRoute } from "./health.js";
import { authMiddleware } from "../middleware/auth.js";
import { errorHandler } from "../middleware/error-handler.js";
import type { HarpocEnv } from "../types.js";

type HealthBody = { data: { state: string; version: string } };
type ExpiringBody = {
  data: {
    expiring: [{ name: string }];
    oauth_refresh_needed: [{ name: string }];
    certificates_nearing_renewal: [{ name: string }];
  };
};

const MOCK_TOKEN: VaultApiToken = {
  sub: "test-agent",
  vault_id: "vault-1",
  scope: ["admin"],
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 3600,
  jti: "jti-1",
  principal_type: "agent",
};

function createTestApp(
  state: string,
  secrets: Array<{
    expiresAt: number | null;
    status: string;
    name?: string;
    project?: string | null;
  }> = [],
  token: VaultApiToken = MOCK_TOKEN,
) {
  const engine = {
    getState: vi.fn().mockReturnValue(state),
    verifyToken: vi.fn().mockReturnValue(token),
    auditScopeRefusal: vi.fn(),
    listSecrets: vi.fn().mockReturnValue(
      secrets.map((s, i) => ({
        handle: `secret://${s.name ?? `key${i}`}`,
        name: s.name ?? `key${i}`,
        type: "api_key",
        project: s.project ?? null,
        status: s.status,
        version: 1,
        createdAt: Date.now(),
        updatedAt: Date.now(),
        expiresAt: s.expiresAt,
        rotatedAt: null,
      })),
    ),
    getExpiringOAuthTokenStatuses: vi.fn().mockReturnValue([]),
    getExpiringCertificateStatuses: vi.fn().mockReturnValue([]),
  };

  const app = new Hono<HarpocEnv>();
  app.onError(errorHandler);
  app.use("*", async (c, next) => {
    c.set("engine", engine as never);
    await next();
  });
  app.route("/api/v1/health", createHealthRoutes());
  app.use("/api/v1/health/expiring", authMiddleware);
  app.route("/api/v1/health/expiring", createExpiringSecretsRoute());

  return { app, engine };
}

const AUTH = { authorization: "Bearer valid-jwt" };

describe("health routes", () => {
  it("GET /api/v1/health returns state and version", async () => {
    const { app } = createTestApp(VaultState.UNLOCKED);

    const res = await app.request("/api/v1/health");
    expect(res.status).toBe(200);
    const body = (await res.json()) as HealthBody;
    expect(body.data.state).toBe("unlocked");
    expect(body.data.version).toBe(HARPOC_VERSION);
  });

  it("GET /api/v1/health returns sealed state", async () => {
    const { app } = createTestApp(VaultState.SEALED);

    const res = await app.request("/api/v1/health");
    const body = (await res.json()) as HealthBody;
    expect(body.data.state).toBe("sealed");
  });

  it("GET /api/v1/health/expiring requires auth", async () => {
    const { app } = createTestApp(VaultState.SEALED);

    const res = await app.request("/api/v1/health/expiring");
    expect(res.status).toBe(401);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.INVALID_TOKEN);
  });

  it("GET /api/v1/health/expiring on a sealed vault is 503 VAULT_LOCKED — the auth middleware refuses before the route", async () => {
    const { app, engine } = createTestApp(VaultState.SEALED);
    engine.verifyToken.mockImplementation(() => {
      throw VaultError.vaultLocked();
    });

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(503);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.VAULT_LOCKED);
    expect(engine.listSecrets).toHaveBeenCalledTimes(0);
  });

  it("GET /api/v1/health/expiring returns secrets expiring within default 7 days", async () => {
    const now = Date.now();
    const threeDays = now + 3 * 24 * 60 * 60 * 1000;
    const tenDays = now + 10 * 24 * 60 * 60 * 1000;

    const { app } = createTestApp(VaultState.UNLOCKED, [
      { expiresAt: threeDays, status: "active" },
      { expiresAt: tenDays, status: "active" },
      { expiresAt: null, status: "active" },
    ]);

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    const body = (await res.json()) as ExpiringBody;
    expect(body.data.expiring).toHaveLength(1);
    expect(body.data.expiring[0].name).toBe("key0");
  });

  it("GET /api/v1/health/expiring respects custom days param", async () => {
    const now = Date.now();
    const threeDays = now + 3 * 24 * 60 * 60 * 1000;

    const { app } = createTestApp(VaultState.UNLOCKED, [
      { expiresAt: threeDays, status: "active" },
    ]);

    const res = await app.request("/api/v1/health/expiring?days=1", { headers: AUTH });
    const body = (await res.json()) as ExpiringBody;
    expect(body.data.expiring).toHaveLength(0);

    const res2 = await app.request("/api/v1/health/expiring?days=30", { headers: AUTH });
    const body2 = (await res2.json()) as ExpiringBody;
    expect(body2.data.expiring).toHaveLength(1);
  });

  it("GET /api/v1/health/expiring excludes non-active secrets", async () => {
    const now = Date.now();
    const threeDays = now + 3 * 24 * 60 * 60 * 1000;

    const { app } = createTestApp(VaultState.UNLOCKED, [
      { expiresAt: threeDays, status: "revoked" },
    ]);

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    const body = (await res.json()) as ExpiringBody;
    expect(body.data.expiring).toHaveLength(0);
  });

  it("GET /api/v1/health/expiring denies tokens without list permission", async () => {
    const now = Date.now();
    const { app } = createTestApp(
      VaultState.UNLOCKED,
      [{ expiresAt: now + 1000, status: "active" }],
      { ...MOCK_TOKEN, scope: ["use"] },
    );

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
  });

  it("GET /api/v1/health/expiring filters by token secret-name scope", async () => {
    const now = Date.now();
    const threeDays = now + 3 * 24 * 60 * 60 * 1000;

    const { app } = createTestApp(
      VaultState.UNLOCKED,
      [
        { expiresAt: threeDays, status: "active", name: "db-prod" },
        { expiresAt: threeDays, status: "active", name: "api-key" },
      ],
      { ...MOCK_TOKEN, scope: ["list"], secrets: ["db-*"] },
    );

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as ExpiringBody;
    expect(body.data.expiring).toHaveLength(1);
    expect(body.data.expiring[0].name).toBe("db-prod");
  });

  it("GET /api/v1/health/expiring scopes the listing to the token's project", async () => {
    const { app, engine } = createTestApp(VaultState.UNLOCKED, [], {
      ...MOCK_TOKEN,
      scope: ["list"],
      project: "proj-a",
    });

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(200);
    // The caller rides along so the engine can drop policy-gated secrets
    // the token may not enumerate; the project stays the token-scope floor.
    expect(engine.listSecrets).toHaveBeenCalledWith("proj-a", {
      principal_type: "agent",
      principal_id: "test-agent",
      token_id: MOCK_TOKEN.jti,
      token_expires_at: MOCK_TOKEN.exp * 1000,
      project: "proj-a",
      interface: "rest",
    });
  });

  it("GET /api/v1/health/expiring carries the OAuth/cert aggregate keys", async () => {
    const { app, engine } = createTestApp(VaultState.UNLOCKED, []);

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as ExpiringBody;
    expect(Array.isArray(body.data.expiring)).toBe(true);
    expect(body.data.oauth_refresh_needed).toEqual([]);
    expect(body.data.certificates_nearing_renewal).toEqual([]);
    expect(engine.getExpiringOAuthTokenStatuses).toHaveBeenCalledWith(
      60 * 60 * 1000,
      expect.anything(),
    );
    expect(engine.getExpiringCertificateStatuses).toHaveBeenCalledWith(expect.anything());
  });

  it("GET /api/v1/health/expiring scopes oauth_refresh_needed to the token's project/name pattern", async () => {
    const { app, engine } = createTestApp(VaultState.UNLOCKED, [], {
      ...MOCK_TOKEN,
      scope: ["list"],
      project: "proj-a",
      secrets: ["db-*"],
    });

    engine.getExpiringOAuthTokenStatuses.mockReturnValue([
      {
        handle: "secret://db-prod",
        name: "db-prod",
        project: "proj-a",
        provider: "github",
        access_token_expires_at: Date.now(),
        has_refresh_token: true,
        refresh_status: "expiring_soon",
      },
      {
        handle: "secret://db-other-project",
        name: "db-other-project",
        project: "proj-b",
        provider: "github",
        access_token_expires_at: Date.now(),
        has_refresh_token: true,
        refresh_status: "expiring_soon",
      },
      {
        handle: "secret://api-key",
        name: "api-key",
        project: "proj-a",
        provider: "github",
        access_token_expires_at: Date.now(),
        has_refresh_token: true,
        refresh_status: "expiring_soon",
      },
    ]);

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as ExpiringBody;
    expect(body.data.oauth_refresh_needed).toHaveLength(1);
    expect(body.data.oauth_refresh_needed[0].name).toBe("db-prod");
  });

  it("GET /api/v1/health/expiring scopes certificates_nearing_renewal to the token's project/name pattern", async () => {
    const { app, engine } = createTestApp(VaultState.UNLOCKED, [], {
      ...MOCK_TOKEN,
      scope: ["list"],
      project: "proj-a",
      secrets: ["db-*"],
    });

    engine.getExpiringCertificateStatuses.mockReturnValue([
      {
        handle: "secret://db-prod",
        name: "db-prod",
        project: "proj-a",
        subject: "CN=db-prod",
        not_after: Date.now(),
        auto_renew: true,
        renew_before_days: 30,
        renewal_status: "expiring_soon",
      },
      {
        handle: "secret://db-other-project",
        name: "db-other-project",
        project: "proj-b",
        subject: "CN=db-other-project",
        not_after: Date.now(),
        auto_renew: true,
        renew_before_days: 30,
        renewal_status: "expiring_soon",
      },
      {
        handle: "secret://api-key",
        name: "api-key",
        project: "proj-a",
        subject: "CN=api-key",
        not_after: Date.now(),
        auto_renew: true,
        renew_before_days: 30,
        renewal_status: "expiring_soon",
      },
    ]);

    const res = await app.request("/api/v1/health/expiring", { headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as ExpiringBody;
    expect(body.data.certificates_nearing_renewal).toHaveLength(1);
    expect(body.data.certificates_nearing_renewal[0].name).toBe("db-prod");
  });

  it("GET /api/v1/health/expiring rejects out-of-range and malformed days", async () => {
    const { app } = createTestApp(VaultState.UNLOCKED, []);

    for (const days of ["99999999", "366", "0", "-1", "abc", "7.5"]) {
      const res = await app.request(`/api/v1/health/expiring?days=${days}`, { headers: AUTH });
      expect(res.status).toBe(400);
    }

    const ok = await app.request("/api/v1/health/expiring?days=365", { headers: AUTH });
    expect(ok.status).toBe(200);
  });

  it("GET /api/v1/health/expiring reads days in decimal digits only", async () => {
    const { app } = createTestApp(VaultState.UNLOCKED, []);
    const seen: Record<string, number> = {};
    for (const days of ["0x10", "1e1", "%2B5", "5.0", "%205", "5%20", "", "007"]) {
      const res = await app.request(`/api/v1/health/expiring?days=${days}`, { headers: AUTH });
      seen[days] = res.status;
    }
    expect(seen).toEqual({
      "0x10": 400,
      "1e1": 400,
      "%2B5": 400,
      "5.0": 400,
      "%205": 400,
      "5%20": 400,
      "": 400,
      "007": 200,
    });
  });
});
