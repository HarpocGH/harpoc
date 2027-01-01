import { describe, it, expect, vi, beforeEach } from "vitest";
import { Hono } from "hono";
import type { VaultApiToken } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { authMiddleware } from "../middleware/auth.js";
import { errorHandler } from "../middleware/error-handler.js";
import { createApp } from "../app.js";
import { createAuditRoutes } from "./audit.js";
import type { HarpocEnv } from "../types.js";
import { silenceAuditLines } from "@harpoc/test-utils";

type ErrorBody = { error: string };

const ADMIN_TOKEN: VaultApiToken = {
  sub: "admin-agent",
  vault_id: "vault-1",
  scope: ["admin"],
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 3600,
  jti: "jti-admin",
  principal_type: "agent",
};

const NON_ADMIN_TOKEN: VaultApiToken = {
  ...ADMIN_TOKEN,
  scope: ["read", "list"],
};

const ADMIN_CALLER = {
  principal_type: "agent",
  principal_id: "admin-agent",
  token_id: ADMIN_TOKEN.jti,
  token_expires_at: ADMIN_TOKEN.exp * 1000,
  interface: "rest",
  admin_scope: true,
};

function createMockEngine(token: VaultApiToken = ADMIN_TOKEN) {
  return {
    verifyToken: vi.fn().mockReturnValue(token),
    auditScopeRefusal: vi.fn(),
    auditGovernanceRefusal: vi.fn(),
    queryAudit: vi.fn().mockReturnValue([
      {
        id: 1,
        timestamp: 1000,
        event_type: "vault.unlock",
        secret_id: null,
        principal_type: null,
        principal_id: null,
        detail: { action: "unlock" },
        ip_address: null,
        session_id: "sess-1",
        success: true,
      },
    ]),
    verifyAuditChain: vi.fn().mockReturnValue({
      valid: true,
      checked: 12,
      firstBrokenId: null,
      tail: { lastId: 14, timestamp: 999, rowHmac: new Uint8Array([1]) },
    }),
  };
}

let app: Hono<HarpocEnv>;
let engine: ReturnType<typeof createMockEngine>;

beforeEach(() => {
  engine = createMockEngine();
  app = new Hono<HarpocEnv>();
  app.onError(errorHandler);
  app.use("*", async (c, next) => {
    c.set("engine", engine as never);
    await next();
  });
  app.use("/api/v1/audit/*", authMiddleware);
  app.route("/api/v1/audit", createAuditRoutes());
});

const AUTH = { authorization: "Bearer valid-jwt" };

describe("audit routes", () => {
  it("GET /api/v1/audit returns audit events", async () => {
    const res = await app.request("/api/v1/audit", { headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: [{ event_type: string }] };
    expect(body.data).toHaveLength(1);
    expect(body.data[0].event_type).toBe("vault.unlock");
  });

  it("passes query params to engine.queryAudit", async () => {
    const uuid = "01234567-89ab-4def-8123-456789abcdef";
    await app.request(
      `/api/v1/audit?secret_id=${uuid}&event_type=secret.read&since=1000&until=2000&limit=10`,
      { headers: AUTH },
    );

    expect(engine.queryAudit).toHaveBeenCalledWith(
      {
        secretId: uuid,
        eventType: "secret.read",
        since: 1000,
        until: 2000,
        limit: 10,
      },
      // Unrestricted admin token: no scope filter is applied.
      undefined,
      ADMIN_CALLER,
    );
  });

  it("reads ?since=0&until=0 as two zeros and hands the engine both", async () => {
    const res = await app.request("/api/v1/audit?since=0&until=0", { headers: AUTH });

    expect(res.status).toBe(200);
    expect(engine.queryAudit).toHaveBeenCalledWith({ since: 0, until: 0 }, undefined, ADMIN_CALLER);
  });

  it("requires admin scope", async () => {
    engine = createMockEngine(NON_ADMIN_TOKEN);
    app = new Hono<HarpocEnv>();
    app.onError(errorHandler);
    app.use("*", async (c, next) => {
      c.set("engine", engine as never);
      await next();
    });
    app.use("/api/v1/audit", authMiddleware);
    app.route("/api/v1/audit", createAuditRoutes());

    const res = await app.request("/api/v1/audit", { headers: AUTH });
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
  });

  it("handles omitted query params", async () => {
    await app.request("/api/v1/audit", { headers: AUTH });

    expect(engine.queryAudit).toHaveBeenCalledWith(
      {
        secretId: undefined,
        eventType: undefined,
        since: undefined,
        until: undefined,
        limit: undefined,
      },
      undefined,
      ADMIN_CALLER,
    );
  });

  // The route enforced the permission dimension only, so a project- or
  // name-pattern-scoped admin token read audit detail for every secret in the
  // vault — with `?secret_id=` as a targeted oracle.
  it("passes a name-pattern-scoped token's scope to the engine", async () => {
    const scoped: VaultApiToken = { ...ADMIN_TOKEN, secrets: ["db-*"] };
    engine = createMockEngine(scoped);
    app = new Hono<HarpocEnv>();
    app.onError(errorHandler);
    app.use("*", async (c, next) => {
      c.set("engine", engine as never);
      await next();
    });
    app.use("/api/v1/audit", authMiddleware);
    app.route("/api/v1/audit", createAuditRoutes());

    await app.request("/api/v1/audit", { headers: AUTH });

    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.anything(),
      { secrets: ["db-*"] },
      { ...ADMIN_CALLER, secrets: ["db-*"] },
    );
  });

  it("passes a project-scoped token's scope to the engine", async () => {
    const scoped: VaultApiToken = { ...ADMIN_TOKEN, project: "finance" };
    engine = createMockEngine(scoped);
    app = new Hono<HarpocEnv>();
    app.onError(errorHandler);
    app.use("*", async (c, next) => {
      c.set("engine", engine as never);
      await next();
    });
    app.use("/api/v1/audit", authMiddleware);
    app.route("/api/v1/audit", createAuditRoutes());

    await app.request("/api/v1/audit?secret_id=01234567-89ab-4def-8123-456789abcdef", {
      headers: AUTH,
    });

    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.anything(),
      { project: "finance" },
      { ...ADMIN_CALLER, project: "finance" },
    );
  });

  it("passes success=false to engine.queryAudit", async () => {
    await app.request("/api/v1/audit?success=false", { headers: AUTH });
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ success: false }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("passes success=true to engine.queryAudit", async () => {
    await app.request("/api/v1/audit?success=true", { headers: AUTH });
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ success: true }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("rejects a non-boolean success value", async () => {
    const res = await app.request("/api/v1/audit?success=maybe", { headers: AUTH });
    expect(res.status).toBe(400);
    const body = (await res.json()) as ErrorBody;
    expect(body.error).toBe("SCHEMA_VALIDATION_ERROR");
  });

  it("forwards the principal filter to engine.queryAudit", async () => {
    await app.request("/api/v1/audit?principal_type=agent&principal_id=deploy-bot", {
      headers: AUTH,
    });
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ principalType: "agent", principalId: "deploy-bot" }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("forwards principal_id alone", async () => {
    await app.request("/api/v1/audit?principal_id=deploy-bot", { headers: AUTH });
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ principalType: undefined, principalId: "deploy-bot" }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("rejects an unknown principal_type", async () => {
    const res = await app.request("/api/v1/audit?principal_type=robot", { headers: AUTH });
    expect(res.status).toBe(400);
    const body = (await res.json()) as ErrorBody;
    expect(body.error).toBe("SCHEMA_VALIDATION_ERROR");
    expect(engine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it("rejects an empty principal_id", async () => {
    const res = await app.request("/api/v1/audit?principal_id=", { headers: AUTH });
    expect(res.status).toBe(400);
    const body = (await res.json()) as ErrorBody;
    expect(body.error).toBe("SCHEMA_VALIDATION_ERROR");
    expect(engine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it.each(["limit", "since", "until"])(
    "refuses a %s that is not a whole decimal number 400 SCHEMA_VALIDATION_ERROR before the query",
    async (param) => {
      const res = await app.request(`/api/v1/audit?${param}=5abc`, { headers: AUTH });
      expect(res.status).toBe(400);
      const body = (await res.json()) as ErrorBody;
      expect(body.error).toBe("SCHEMA_VALIDATION_ERROR");
      expect(engine.queryAudit).toHaveBeenCalledTimes(0);
    },
  );

  it.each(["since", "until"])(
    "refuses an empty %s= 400 SCHEMA_VALIDATION_ERROR before the query",
    async (param) => {
      const res = await app.request(`/api/v1/audit?${param}=`, { headers: AUTH });

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "SCHEMA_VALIDATION_ERROR",
        message: `${param}: Invalid input: expected number, received string`,
      });
      expect(engine.queryAudit).toHaveBeenCalledTimes(0);
    },
  );

  it("reads an empty limit= as no limit", async () => {
    const res = await app.request("/api/v1/audit?limit=", { headers: AUTH });

    expect(res.status).toBe(200);
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ limit: undefined }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("reads ?limit=5 as the number 5", async () => {
    const res = await app.request("/api/v1/audit?limit=5", { headers: AUTH });
    expect(res.status).toBe(200);
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 5 }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("passes exclude_event_type to engine.queryAudit as excludeEventType", async () => {
    const res = await app.request("/api/v1/audit?exclude_event_type=vault.read", {
      headers: AUTH,
    });
    expect(res.status).toBe(200);
    expect(engine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ excludeEventType: "vault.read" }),
      undefined,
      ADMIN_CALLER,
    );
  });

  it("refuses an exclude_event_type outside the enum 400 SCHEMA_VALIDATION_ERROR before the query", async () => {
    const res = await app.request("/api/v1/audit?exclude_event_type=secret.list", {
      headers: AUTH,
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as ErrorBody;
    expect(body.error).toBe("SCHEMA_VALIDATION_ERROR");
    expect(engine.queryAudit).toHaveBeenCalledTimes(0);
  });
});

describe("POST /api/v1/audit/verify", () => {
  it("returns the verification report in snake_case without the tail", async () => {
    const res = await app.request("/api/v1/audit/verify", { method: "POST", headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: { tail?: unknown } };
    expect(body.data).toEqual({ valid: true, checked: 12, first_broken_id: null });
    expect(body.data.tail).toBeUndefined();
  });

  it("requires admin scope", async () => {
    engine = createMockEngine(NON_ADMIN_TOKEN);
    // rebuild app exactly as beforeEach does, with the non-admin engine
    app = new Hono<HarpocEnv>();
    app.onError(errorHandler);
    app.use("*", async (c, next) => {
      c.set("engine", engine as never);
      await next();
    });
    app.use("/api/v1/audit/*", authMiddleware);
    app.route("/api/v1/audit", createAuditRoutes());

    const res = await app.request("/api/v1/audit/verify", { method: "POST", headers: AUTH });
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
  });

  it("requires auth", async () => {
    const res = await app.request("/api/v1/audit/verify", { method: "POST" });
    expect(res.status).toBe(401);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.INVALID_TOKEN);
  });
});

describe("the chain's verification and the trail's listing through createApp", () => {
  silenceAuditLines();

  const SCOPED_CLAIMS: Array<[string, Partial<VaultApiToken>]> = [
    ["project", { project: "acme" }],
    ["secrets", { secrets: ["*"] }],
  ];

  const HOST_AUTH = { host: "localhost", ...AUTH };

  function serveThroughApp(token: VaultApiToken): void {
    engine = createMockEngine(token);
    app = createApp(engine as never);
  }

  it.each(SCOPED_CLAIMS)(
    "refuses a %s-claimed admin token 403 with one governance row before the verification: the chain is vault-wide",
    async (_claim, claims) => {
      serveThroughApp({ ...ADMIN_TOKEN, ...claims });

      const res = await app.request("/api/v1/audit/verify", {
        method: "POST",
        headers: HOST_AUTH,
      });

      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({
        error: ErrorCode.ACCESS_DENIED,
        message: "Access denied: governance requires an unscoped admin token",
      });
      expect(engine.auditGovernanceRefusal).toHaveBeenCalledTimes(1);
      expect(engine.auditGovernanceRefusal).toHaveBeenCalledWith(
        { ...ADMIN_CALLER, ...claims },
        "POST /api/v1/audit/verify",
      );
      expect(engine.auditScopeRefusal).toHaveBeenCalledTimes(0);
      expect(engine.verifyAuditChain).toHaveBeenCalledTimes(0);
    },
  );

  it.each(SCOPED_CLAIMS)(
    "still answers GET /api/v1/audit for a %s-claimed admin token, filtered to its claim",
    async (_claim, claims) => {
      serveThroughApp({ ...ADMIN_TOKEN, ...claims });

      const res = await app.request("/api/v1/audit", { headers: HOST_AUTH });

      expect(res.status).toBe(200);
      expect(engine.queryAudit).toHaveBeenCalledTimes(1);
      expect(engine.queryAudit).toHaveBeenCalledWith(expect.anything(), claims, {
        ...ADMIN_CALLER,
        ...claims,
      });
      expect(engine.auditGovernanceRefusal).toHaveBeenCalledTimes(0);
      expect(engine.auditScopeRefusal).toHaveBeenCalledTimes(0);
    },
  );

  it("an unscoped admin token still verifies: the three keys, no refusal row", async () => {
    serveThroughApp(ADMIN_TOKEN);

    const res = await app.request("/api/v1/audit/verify", { method: "POST", headers: HOST_AUTH });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ data: { valid: true, checked: 12, first_broken_id: null } });
    expect(engine.verifyAuditChain).toHaveBeenCalledTimes(1);
    expect(engine.verifyAuditChain).toHaveBeenCalledWith(undefined, ADMIN_CALLER);
    expect(engine.auditGovernanceRefusal).toHaveBeenCalledTimes(0);
    expect(engine.auditScopeRefusal).toHaveBeenCalledTimes(0);
  });
});
