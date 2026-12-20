import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Secret } from "@harpoc/shared";
import { ErrorCode, SecretStatus, SecretType } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { SqliteStore } from "../storage/sqlite-store.js";
import { TIMES_NO_DATE_HOLDS, dateMillisRefusal } from "../__fixtures__/engine-seams.js";
import { PolicyEngine } from "./policy-engine.js";

let store: SqliteStore;
let engine: PolicyEngine;

function makeSecret(id: string): Secret {
  const now = Date.now();
  return {
    id,
    name_encrypted: new Uint8Array([1]),
    name_iv: new Uint8Array(12),
    name_tag: new Uint8Array(16),
    type: SecretType.API_KEY,
    project: null,
    wrapped_dek: new Uint8Array([2]),
    dek_iv: new Uint8Array(12),
    dek_tag: new Uint8Array(16),
    ciphertext: new Uint8Array([3]),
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
  };
}

beforeEach(() => {
  store = new SqliteStore(":memory:");
  engine = new PolicyEngine(store);

  // Insert test secrets
  store.insertSecret(makeSecret("s1"));
  store.insertSecret(makeSecret("s2"));
});

afterEach(() => {
  store.close();
});

describe("grantPolicy", () => {
  it("creates a policy with generated ID", () => {
    const policy = engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      permissions: ["read", "use"],
      createdBy: "user",
    });

    expect(policy.id).toBeTruthy();
    expect(policy.secret_id).toBe("s1");
    expect(policy.permissions).toEqual(["read", "use"]);
    expect(policy.expires_at).toBeNull();
  });

  it("accepts an expiration time", () => {
    const future = Date.now() + 60_000;
    const policy = engine.grantPolicy({
      secretId: "s1",
      principalType: "tool",
      principalId: "tool-1",
      permissions: ["use"],
      expiresAt: future,
      createdBy: "admin",
    });

    expect(policy.expires_at).toBe(future);
  });

  it.each(TIMES_NO_DATE_HOLDS)(
    "refuses an expiresAt of %s INVALID_INPUT and inserts nothing",
    async (_kind, expiresAt) => {
      const err = await expectVaultError(
        () =>
          engine.grantPolicy({
            secretId: "s1",
            principalType: "tool",
            principalId: "tool-1",
            permissions: ["use"],
            expiresAt: expiresAt as number,
            createdBy: "admin",
          }),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(dateMillisRefusal("expiresAt"));
      expect(store.listPolicies()).toEqual([]);
    },
  );
});

describe("revokePolicy", () => {
  it("deletes the policy", () => {
    const policy = engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      permissions: ["read"],
      createdBy: "user",
    });

    engine.revokePolicy(policy.id);

    const policies = engine.listPolicies("s1");
    expect(policies.length).toBe(0);
  });

  it("throws POLICY_NOT_FOUND for missing policy", async () => {
    await expectVaultError(() => engine.revokePolicy("nonexistent"), ErrorCode.POLICY_NOT_FOUND);
  });
});

describe("listPolicies", () => {
  it("lists all non-expired policies for a secret", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      permissions: ["read"],
      createdBy: "user",
    });
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-2",
      permissions: ["use"],
      createdBy: "user",
    });

    expect(engine.listPolicies("s1").length).toBe(2);
  });

  it("filters out expired policies", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      permissions: ["read"],
      expiresAt: Date.now() - 1000, // expired
      createdBy: "user",
    });
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-2",
      permissions: ["use"],
      createdBy: "user",
    });

    expect(engine.listPolicies("s1").length).toBe(1);
  });

  it("lists policies across all secrets when no secretId given", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "a",
      permissions: ["read"],
      createdBy: "user",
    });
    engine.grantPolicy({
      secretId: "s2",
      principalType: "agent",
      principalId: "b",
      permissions: ["use"],
      createdBy: "user",
    });

    expect(engine.listPolicies().length).toBe(2);
  });
});

describe("hasActivePolicies", () => {
  it("is false for a secret with no policy rows", () => {
    expect(engine.hasActivePolicies("s1")).toBe(false);
  });

  it("is true once an active row exists, and scoped to that secret", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      permissions: ["use"],
      createdBy: "user",
    });

    expect(engine.hasActivePolicies("s1")).toBe(true);
    expect(engine.hasActivePolicies("s2")).toBe(false);
  });

  it("is false when every row is expired (nothing is granted)", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "agent-1",
      permissions: ["use"],
      expiresAt: Date.now() - 1000,
      createdBy: "user",
    });

    expect(engine.hasActivePolicies("s1")).toBe(false);
  });
});

describe("grantedPermissions", () => {
  it("unions the unexpired permissions of every principal on the secret", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "alice",
      permissions: ["read"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "s1",
      principalType: "project",
      principalId: "api",
      permissions: ["use"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "alice",
      permissions: ["rotate"],
      expiresAt: Date.now() - 1,
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "s2",
      principalType: "agent",
      principalId: "alice",
      permissions: ["admin"],
      createdBy: "t",
    });

    const held = engine.grantedPermissions("s1", [
      { type: "agent", id: "alice" },
      { type: "project", id: "api" },
    ]);
    expect([...held].sort()).toEqual(["read", "use"]);
  });

  it("is empty for a principal with no row on the secret", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "bob",
      permissions: ["admin"],
      createdBy: "t",
    });
    expect(engine.grantedPermissions("s1", [{ type: "agent", id: "alice" }]).size).toBe(0);
  });
});

describe("grantedPermissionsBySecret", () => {
  it("maps every secret a principal holds an unexpired row on to the union of its permissions", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "alice",
      permissions: ["use"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "s1",
      principalType: "project",
      principalId: "api",
      permissions: ["read"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "s2",
      principalType: "agent",
      principalId: "alice",
      permissions: ["admin"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "s2",
      principalType: "agent",
      principalId: "bob",
      permissions: ["use"],
      createdBy: "t",
    });

    const bySecret = engine.grantedPermissionsBySecret([
      { type: "agent", id: "alice" },
      { type: "project", id: "api" },
    ]);
    expect([...bySecret.keys()].sort()).toEqual(["s1", "s2"]);
    expect([...(bySecret.get("s1") ?? [])].sort()).toEqual(["read", "use"]);
    expect([...(bySecret.get("s2") ?? [])]).toEqual(["admin"]);
  });

  it("drops an expired row and is empty for a principal with none", () => {
    engine.grantPolicy({
      secretId: "s1",
      principalType: "agent",
      principalId: "alice",
      permissions: ["use"],
      expiresAt: Date.now() - 1,
      createdBy: "t",
    });
    expect(engine.grantedPermissionsBySecret([{ type: "agent", id: "alice" }]).size).toBe(0);
    expect(engine.grantedPermissionsBySecret([{ type: "agent", id: "carol" }]).size).toBe(0);
  });
});

describe("filterPermitted (explicit grant)", () => {
  beforeEach(() => {
    for (const id of [
      "granted",
      "by-admin",
      "other-perm",
      "someone-else",
      "no-rows",
      "stale",
      "via-project",
    ]) {
      store.insertSecret(makeSecret(id));
    }
  });

  it("returns only the ids the principals hold a matching or admin row on", () => {
    engine.grantPolicy({
      secretId: "granted",
      principalType: "agent",
      principalId: "alice",
      permissions: ["list"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "by-admin",
      principalType: "agent",
      principalId: "alice",
      permissions: ["admin"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "other-perm",
      principalType: "agent",
      principalId: "alice",
      permissions: ["use"],
      createdBy: "t",
    });
    engine.grantPolicy({
      secretId: "someone-else",
      principalType: "agent",
      principalId: "bob",
      permissions: ["list"],
      createdBy: "t",
    });

    const permitted = engine.filterPermitted(
      ["granted", "by-admin", "other-perm", "someone-else", "no-rows"],
      [{ type: "agent", id: "alice" }],
      "list",
    );
    expect([...permitted].sort()).toEqual(["by-admin", "granted"]);
  });

  it("drops an id whose only row for the caller has expired", () => {
    engine.grantPolicy({
      secretId: "stale",
      principalType: "agent",
      principalId: "alice",
      permissions: ["list"],
      expiresAt: Date.now() - 1,
      createdBy: "t",
    });
    expect(engine.filterPermitted(["stale"], [{ type: "agent", id: "alice" }], "list").size).toBe(
      0,
    );
  });

  it("matches through any of the caller's principals", () => {
    engine.grantPolicy({
      secretId: "via-project",
      principalType: "project",
      principalId: "api",
      permissions: ["list"],
      createdBy: "t",
    });
    const permitted = engine.filterPermitted(
      ["via-project"],
      [
        { type: "agent", id: "alice" },
        { type: "project", id: "api" },
      ],
      "list",
    );
    expect(permitted.has("via-project")).toBe(true);
  });
});
