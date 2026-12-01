import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext } from "@harpoc/shared";
import { AuditEventType, ErrorCode, SecretType } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

/** An admin-scoped user caller with no project claim — the unscoped admin every governance route expects. */
const UNSCOPED: CallerContext = {
  principal_type: "user",
  principal_id: "admin-1",
  interface: "rest",
  admin_scope: true,
};

/** The same caller with a project claim: its admin_scope does not waive the vault-wide governance rule. */
const PROJECT_SCOPED: CallerContext = { ...UNSCOPED, project: "acme" };

/** The same caller with a secret-name claim: its admin_scope does not waive it either. */
const NAME_SCOPED: CallerContext = { ...UNSCOPED, secrets: ["db-*"] };

/** `["*"]` is a present claim and counts as scoped (the auditScopeFromToken precedent). */
const STAR_SCOPED: CallerContext = { ...UNSCOPED, secrets: ["*"] };

const MESSAGE = "Access denied: governance requires an unscoped admin token";

let tempDir: string;
let engine: VaultEngine;
let secretId: string;
let jti: string;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-gov-scope-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  engine.registerAgent({ name: "deploy-bot" });
  await engine.createSecret({
    name: "k",
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from("v")),
  });
  secretId = await engine.resolveSecretId("secret://k");
  engine.createToken("deploy-bot", ["read"], 60_000);
  jti = (engine.listIssuedTokens()[0] as { jti: string }).jti;
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** What a refused call must leave untouched. */
function snapshot(): string {
  return JSON.stringify({
    agents: engine.listAgents("all"),
    policies: engine.listAgentPolicies("deploy-bot"),
    tokens: engine.listIssuedTokens(),
  });
}

const CASES: Array<[string, (caller: CallerContext | undefined) => unknown]> = [
  ["registerAgent", (c) => engine.registerAgent({ name: "other-bot" }, c)],
  ["getAgent", (c) => engine.getAgent("deploy-bot", c)],
  ["listAgents", (c) => engine.listAgents("all", c)],
  ["updateAgent", (c) => engine.updateAgent("deploy-bot", { description: "x" }, c)],
  ["deactivateAgent", (c) => engine.deactivateAgent("deploy-bot", c)],
  ["activateAgent", (c) => engine.activateAgent("deploy-bot", c)],
  ["deleteAgent", (c) => engine.deleteAgent("deploy-bot", c)],
  [
    "setAgentPermissions",
    (c) => engine.setAgentPermissions("deploy-bot", secretId, ["read"], undefined, "test", c),
  ],
  ["listAgentPolicies", (c) => engine.listAgentPolicies("deploy-bot", c)],
  ["listIssuedTokens", (c) => engine.listIssuedTokens(undefined, c)],
  ["revokeToken", (c) => engine.revokeToken(jti, c)],
];

describe("governance is vault-wide — a project-claimed caller is refused", () => {
  it.each(CASES)(
    "%s refuses ACCESS_DENIED and mutates no governance state",
    async (_name, call) => {
      const before = snapshot();
      const err = await expectVaultError(
        () => Promise.resolve().then(() => call(PROJECT_SCOPED)),
        ErrorCode.ACCESS_DENIED,
      );
      expect(err.message).toBe(MESSAGE);
      expect(snapshot()).toBe(before);
    },
  );

  it.each(CASES)("%s admits an unscoped admin caller", async (_name, call) => {
    await expect(Promise.resolve().then(() => call(UNSCOPED))).resolves.not.toThrow();
  });

  it.each(CASES)("%s keeps the trusted path (no caller) exempt", async (_name, call) => {
    await expect(Promise.resolve().then(() => call(undefined))).resolves.not.toThrow();
  });

  // The refusal used to throw and write nothing, so a project-scoped token could
  // probe every governance operation and leave no trace. `access.denied` has
  // existed since v1.0 with no product writer; this is the first.
  it.each(CASES)("%s writes one access.denied row naming the operation", async (name, call) => {
    await expectVaultError(
      () => Promise.resolve().then(() => call(PROJECT_SCOPED)),
      ErrorCode.ACCESS_DENIED,
    );

    const rows = engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.secret_id).toBeNull();
    expect(rows[0]?.principal_type).toBe("user");
    expect(rows[0]?.principal_id).toBe("admin-1");
    expect(rows[0]?.detail).toEqual({
      operation: name,
      error: ErrorCode.ACCESS_DENIED,
      reason: "governance",
      interface: "rest",
    });
  });

  it("an admitted call and the trusted path leave no access.denied row", () => {
    engine.listAgents("all", UNSCOPED);
    engine.listAgents("all");
    expect(engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED })).toHaveLength(0);
  });

  it("auditScopeRefusal writes one access.denied row carrying the reason and no secret id", () => {
    const reader: CallerContext = {
      principal_type: "agent",
      principal_id: "reader-1",
      interface: "rest",
      remote_address: "127.0.0.1",
    };
    engine.auditScopeRefusal(reader, "POST /api/v1/secrets/acme%2Fdb/rotate", "permission");
    const rows = engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.secret_id).toBeNull();
    expect(rows[0]?.principal_type).toBe("agent");
    expect(rows[0]?.principal_id).toBe("reader-1");
    expect(rows[0]?.ip_address).toBe("127.0.0.1");
    expect(rows[0]?.detail).toEqual({
      operation: "POST /api/v1/secrets/acme%2Fdb/rotate",
      error: ErrorCode.ACCESS_DENIED,
      reason: "permission",
      interface: "rest",
    });
  });
});

type GovernanceCall = (caller: CallerContext | undefined) => unknown;

const SECRETS_CASES: Array<[string, string, CallerContext, GovernanceCall]> = CASES.flatMap(
  ([name, call]): Array<[string, string, CallerContext, GovernanceCall]> => [
    [name, '["db-*"]', NAME_SCOPED, call],
    [name, '["*"]', STAR_SCOPED, call],
  ],
);

describe("governance is vault-wide — a secrets-claimed caller is refused", () => {
  it.each(SECRETS_CASES)(
    "%s refuses a secrets: %s caller ACCESS_DENIED, mutates no governance state and writes one access.denied row",
    async (name, _claim, caller, call) => {
      const before = snapshot();
      const err = await expectVaultError(
        () => Promise.resolve().then(() => call(caller)),
        ErrorCode.ACCESS_DENIED,
      );
      expect(err.message).toBe(MESSAGE);
      expect(snapshot()).toBe(before);

      const rows = engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.secret_id).toBeNull();
      expect(rows[0]?.principal_type).toBe("user");
      expect(rows[0]?.principal_id).toBe("admin-1");
      expect(rows[0]?.detail).toEqual({
        operation: name,
        error: ErrorCode.ACCESS_DENIED,
        reason: "governance",
        interface: "rest",
      });
    },
  );

  it("an empty secrets list is no claim: the caller is admitted and leaves no access.denied row", () => {
    expect(() => engine.listAgents("all", { ...UNSCOPED, secrets: [] })).not.toThrow();
    expect(engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED })).toHaveLength(0);
  });
});
