import { describe, it, expect, vi, type Mock } from "vitest";
import type { ScopeRefusalReason, VaultApiToken } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { ScopeGuard } from "./scope-guard.js";

function makeToken(overrides: Partial<VaultApiToken> = {}): VaultApiToken {
  return {
    sub: "test-agent",
    vault_id: "vault-123",
    scope: ["use", "list"],
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    jti: "jti-123",
    principal_type: "agent",
    ...overrides,
  };
}

describe("ScopeGuard", () => {
  describe("null token (full access)", () => {
    it("allows any permission", () => {
      const guard = new ScopeGuard(null);
      expect(() => guard.checkAccess("use")).not.toThrow();
      expect(() => guard.checkAccess("create")).not.toThrow();
      expect(() => guard.checkAccess("admin")).not.toThrow();
    });
  });

  describe("permission enforcement", () => {
    it("allows permitted actions", () => {
      const guard = new ScopeGuard(makeToken({ scope: ["use", "list"] }));
      expect(() => guard.checkAccess("use")).not.toThrow();
      expect(() => guard.checkAccess("list")).not.toThrow();
    });

    it("denies unpermitted actions", async () => {
      const guard = new ScopeGuard(makeToken({ scope: ["use", "list"] }));
      await expectVaultError(() => guard.checkAccess("create"), ErrorCode.ACCESS_DENIED);
    });

    it("admin implies all permissions", () => {
      const guard = new ScopeGuard(makeToken({ scope: ["admin"] }));
      expect(() => guard.checkAccess("use")).not.toThrow();
      expect(() => guard.checkAccess("create")).not.toThrow();
      expect(() => guard.checkAccess("revoke")).not.toThrow();
    });
  });

  describe("project scoping", () => {
    it("allows access to matching project", () => {
      const guard = new ScopeGuard(makeToken({ project: "my-project" }));
      expect(() => guard.checkAccess("use", "my-project")).not.toThrow();
    });

    it("denies access to different project", async () => {
      const guard = new ScopeGuard(makeToken({ project: "my-project" }));
      await expectVaultError(
        () => guard.checkAccess("use", "other-project"),
        ErrorCode.ACCESS_DENIED,
      );
    });

    it("allows listing without project context", () => {
      const guard = new ScopeGuard(makeToken({ project: "my-project" }));
      // No project in the access check — allowed for listing (no secretName)
      expect(() => guard.checkAccess("use")).not.toThrow();
    });

    it("denies individual access to global (project-less) secrets", async () => {
      const guard = new ScopeGuard(makeToken({ project: "my-project" }));
      // Secret with no project accessed individually (secretName provided)
      await expectVaultError(
        () => guard.checkAccess("use", undefined, "global-key"),
        ErrorCode.ACCESS_DENIED,
      );
    });

    it("allows when token has no project scope", () => {
      const guard = new ScopeGuard(makeToken());
      expect(() => guard.checkAccess("use", "any-project")).not.toThrow();
    });
  });

  describe("secret name scoping", () => {
    it("allows access to named secrets", () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["api-key", "db-pass"] }));
      expect(() => guard.checkAccess("use", undefined, "api-key")).not.toThrow();
    });

    it("denies access to unnamed secrets", async () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["api-key"] }));
      await expectVaultError(
        () => guard.checkAccess("use", undefined, "other-secret"),
        ErrorCode.ACCESS_DENIED,
      );
    });

    it("allows when no secret name in context", () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["api-key"] }));
      expect(() => guard.checkAccess("list")).not.toThrow();
    });

    it("allows when token has no secrets scope", () => {
      const guard = new ScopeGuard(makeToken());
      expect(() => guard.checkAccess("use", undefined, "any-secret")).not.toThrow();
    });

    it("matches secret-name patterns with * wildcards (thesis §4.7)", async () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["db-*"] }));
      expect(() => guard.checkAccess("use", undefined, "db-prod")).not.toThrow();
      expect(() => guard.checkAccess("use", undefined, "db-staging")).not.toThrow();
      await expectVaultError(
        () => guard.checkAccess("use", undefined, "api-key"),
        ErrorCode.ACCESS_DENIED,
      );
    });

    it("mixes literal names and patterns", async () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["api-key", "db-*"] }));
      expect(() => guard.checkAccess("use", undefined, "api-key")).not.toThrow();
      expect(() => guard.checkAccess("use", undefined, "db-prod")).not.toThrow();
      await expectVaultError(
        () => guard.checkAccess("use", undefined, "github-token"),
        ErrorCode.ACCESS_DENIED,
      );
    });

    it("anchors patterns to the whole name", async () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["db-*"] }));
      await expectVaultError(
        () => guard.checkAccess("use", undefined, "mydb-prod"),
        ErrorCode.ACCESS_DENIED,
      );
    });
  });

  describe("filterByScope", () => {
    const secrets = [
      { name: "db-prod", project: "api" },
      { name: "db-staging", project: "api" },
      { name: "api-key", project: "api" },
      { name: "github-token", project: null },
    ];

    it("passes everything through without a token", () => {
      const guard = new ScopeGuard(null);
      expect(guard.filterByScope(secrets)).toEqual(secrets);
    });

    it("filters by secret-name patterns", () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["db-*"] }));
      expect(guard.filterByScope(secrets).map((s) => s.name)).toEqual(["db-prod", "db-staging"]);
    });

    it("filters by exact names and patterns together", () => {
      const guard = new ScopeGuard(makeToken({ secrets: ["api-key", "db-*"] }));
      expect(guard.filterByScope(secrets).map((s) => s.name)).toEqual([
        "db-prod",
        "db-staging",
        "api-key",
      ]);
    });

    it("combines project and name-pattern filtering", () => {
      const guard = new ScopeGuard(makeToken({ project: "api", secrets: ["db-*"] }));
      expect(guard.filterByScope(secrets).map((s) => s.name)).toEqual(["db-prod", "db-staging"]);
    });
  });

  describe("combined enforcement", () => {
    it("enforces permission + project + secret name", async () => {
      const guard = new ScopeGuard(
        makeToken({
          scope: ["use"],
          project: "prod",
          secrets: ["api-key"],
        }),
      );

      // All match
      expect(() => guard.checkAccess("use", "prod", "api-key")).not.toThrow();

      // Wrong permission
      await expectVaultError(
        () => guard.checkAccess("create", "prod", "api-key"),
        ErrorCode.ACCESS_DENIED,
      );

      // Wrong project
      await expectVaultError(
        () => guard.checkAccess("use", "dev", "api-key"),
        ErrorCode.ACCESS_DENIED,
      );

      // Wrong secret
      await expectVaultError(
        () => guard.checkAccess("use", "prod", "other"),
        ErrorCode.ACCESS_DENIED,
      );
    });
  });

  describe("onRefusal", () => {
    const build = (
      overrides: Partial<VaultApiToken>,
      seen: Mock<(operation: string, reason: ScopeRefusalReason) => void>,
    ) => new ScopeGuard(makeToken(overrides), "mcp", undefined, undefined, seen);

    it("reports the permission branch with the operation, once, then throws", async () => {
      const seen = vi.fn();
      await expectVaultError(
        () =>
          build({ scope: ["list"] }, seen).checkAccess(
            "create",
            undefined,
            undefined,
            "create_secret",
          ),
        ErrorCode.ACCESS_DENIED,
      );
      expect(seen).toHaveBeenCalledTimes(1);
      expect(seen).toHaveBeenCalledWith("create_secret", "permission");
    });

    it("reports a cross-project and a global-secret refusal as project", async () => {
      const seen = vi.fn();
      const guard = build({ project: "acme" }, seen);
      await expectVaultError(
        () => guard.checkAccess("use", "other", "db", "use_secret"),
        ErrorCode.ACCESS_DENIED,
      );
      await expectVaultError(
        () => guard.checkAccess("use", undefined, "db", "use_secret"),
        ErrorCode.ACCESS_DENIED,
      );
      expect(seen.mock.calls).toEqual([
        ["use_secret", "project"],
        ["use_secret", "project"],
      ]);
    });

    it("reports the secret-name branch as secret", async () => {
      const seen = vi.fn();
      await expectVaultError(
        () =>
          build({ secrets: ["db-*"] }, seen).checkAccess("use", undefined, "mail", "use_secret"),
        ErrorCode.ACCESS_DENIED,
      );
      expect(seen).toHaveBeenCalledWith("use_secret", "secret");
    });

    it("an admitted call, an expired token, a revoked token and a null token report nothing", async () => {
      const seen = vi.fn();
      build({}, seen).checkAccess("use", undefined, undefined, "use_secret");
      await expectVaultError(
        () => build({ exp: 1 }, seen).checkAccess("use", undefined, undefined, "use_secret"),
        ErrorCode.TOKEN_EXPIRED,
      );
      await expectVaultError(
        () =>
          new ScopeGuard(makeToken(), "mcp", () => true, undefined, seen).checkAccess(
            "use",
            undefined,
            undefined,
            "use_secret",
          ),
        ErrorCode.TOKEN_REVOKED,
      );
      new ScopeGuard(null, "mcp", undefined, undefined, seen).checkAccess(
        "admin",
        undefined,
        undefined,
        "audit",
      );
      expect(seen).toHaveBeenCalledTimes(0);
    });

    it("a caller naming no operation reports 'unnamed'", async () => {
      const seen = vi.fn();
      await expectVaultError(
        () => build({ scope: ["list"] }, seen).checkAccess("create"),
        ErrorCode.ACCESS_DENIED,
      );
      expect(seen).toHaveBeenCalledWith("unnamed", "permission");
    });

    it("checkAccess keeps its three texts", async () => {
      const seen = vi.fn();
      const deniedWith = async (fn: () => unknown, message: string) => {
        const error = await expectVaultError(fn, ErrorCode.ACCESS_DENIED);
        expect(error.message).toBe(message);
      };
      await deniedWith(
        () =>
          build({ scope: ["list"] }, seen).checkAccess(
            "rotate",
            undefined,
            undefined,
            "use_secret",
          ),
        "Access denied: Token lacks permission: rotate",
      );
      const scoped = build({ project: "acme" }, seen);
      await deniedWith(
        () => scoped.checkAccess("use", "other", "db", "use_secret"),
        "Access denied: Token is scoped to project: acme",
      );
      await deniedWith(
        () => scoped.checkAccess("use", undefined, "db", "use_secret"),
        "Access denied: Token is scoped to project: acme",
      );
      await deniedWith(
        () =>
          build({ secrets: ["db-*"] }, seen).checkAccess("use", undefined, "mail", "use_secret"),
        "Access denied: Token does not grant access to this secret",
      );
      expect(seen.mock.calls).toEqual([
        ["use_secret", "permission"],
        ["use_secret", "project"],
        ["use_secret", "project"],
        ["use_secret", "secret"],
      ]);
    });
  });
});

describe("caller (engine-level policy enforcement)", () => {
  it("derives the caller from the token, carrying principal_type through and defaulting the interface to mcp (stdio)", () => {
    const token = makeToken({ sub: "alice" });
    const guard = new ScopeGuard(token);
    expect(guard.caller).toEqual({
      principal_type: "agent",
      principal_id: "alice",
      token_id: "jti-123",
      token_expires_at: token.exp * 1000,
      interface: "mcp",
    });
  });

  it("carries the principal_type claim and project claim through", () => {
    const token = makeToken({ sub: "ci", principal_type: "tool", project: "api" });
    const guard = new ScopeGuard(token);
    expect(guard.caller).toEqual({
      principal_type: "tool",
      principal_id: "ci",
      token_id: "jti-123",
      token_expires_at: token.exp * 1000,
      project: "api",
      interface: "mcp",
    });
  });

  it("stamps mcp-http when constructed for a Streamable HTTP session", () => {
    const guard = new ScopeGuard(makeToken({ sub: "alice" }), "mcp-http");
    expect(guard.caller?.interface).toBe("mcp-http");
  });

  it("without a token is the synthetic tokenless-stdio caller — attribution-only, admin-scoped", () => {
    const guard = new ScopeGuard(null);
    expect(guard.caller).toEqual({
      principal_type: "user",
      principal_id: "tokenless-stdio",
      interface: "mcp",
      admin_scope: true,
    });
  });

  it("carries the socket peer into the caller, only when given", () => {
    const token = makeToken({ sub: "alice" });
    const withPeer = new ScopeGuard(token, "mcp-http", undefined, "127.0.0.1");
    expect(withPeer.caller.remote_address).toBe("127.0.0.1");
    expect("remote_address" in new ScopeGuard(token).caller).toBe(false);
  });

  it("the interface tag never affects scope enforcement", async () => {
    const stdio = new ScopeGuard(makeToken({ scope: ["use"] }), "mcp");
    const http = new ScopeGuard(makeToken({ scope: ["use"] }), "mcp-http");
    expect(() => stdio.checkAccess("use")).not.toThrow();
    expect(() => http.checkAccess("use")).not.toThrow();
    await expectVaultError(() => stdio.checkAccess("create"), ErrorCode.ACCESS_DENIED);
    await expectVaultError(() => http.checkAccess("create"), ErrorCode.ACCESS_DENIED);
  });
});

// The stdio transport verifies its launch token once, at construction.
// Both mid-session rechecks — expiry and revocation — therefore live here, and
// each must be able to stop a call on a running server.
describe("ScopeGuard mid-session token rechecks", () => {
  it("refuses an expired token even when the permission is granted", async () => {
    const guard = new ScopeGuard(makeToken({ exp: Math.floor(Date.now() / 1000) - 1 }));
    await expectVaultError(() => guard.checkAccess("use"), ErrorCode.TOKEN_EXPIRED);
  });

  it("checks expiry before the permission — an expired admin token does not pass", async () => {
    const guard = new ScopeGuard(
      makeToken({ scope: ["admin"], exp: Math.floor(Date.now() / 1000) - 1 }),
    );
    await expectVaultError(() => guard.checkAccess("create"), ErrorCode.TOKEN_EXPIRED);
  });

  it("refuses a revoked token", async () => {
    const guard = new ScopeGuard(makeToken(), "mcp", (jti) => jti === "jti-123");
    await expectVaultError(() => guard.checkAccess("use"), ErrorCode.TOKEN_REVOKED);
  });

  it("checks revocation before the permission — a revoked admin token does not pass", async () => {
    const guard = new ScopeGuard(makeToken({ scope: ["admin"] }), "mcp", () => true);
    await expectVaultError(() => guard.checkAccess("create"), ErrorCode.TOKEN_REVOKED);
  });

  it("consults the store on every call, not once", async () => {
    let revoked = false;
    const guard = new ScopeGuard(makeToken(), "mcp", () => revoked);
    expect(() => guard.checkAccess("use")).not.toThrow();
    revoked = true;
    await expectVaultError(() => guard.checkAccess("use"), ErrorCode.TOKEN_REVOKED);
  });

  it("negative control: an unrevoked token passes", () => {
    const guard = new ScopeGuard(makeToken(), "mcp", (jti) => jti === "some-other-jti");
    expect(() => guard.checkAccess("use")).not.toThrow();
  });

  it("negative control: the tokenless local path is unaffected", () => {
    const guard = new ScopeGuard(null, "mcp", () => true);
    expect(() => guard.checkAccess("admin")).not.toThrow();
  });
});
