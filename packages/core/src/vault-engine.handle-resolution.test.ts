import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, Permission, PrincipalType, UseSecretAction } from "@harpoc/shared";
import {
  AuditEventType,
  ErrorCode,
  SecretType,
  TOKENLESS_STDIO_PRINCIPAL,
  tokenlessStdioCaller,
  VaultError,
} from "@harpoc/shared";
import type { SecretManager } from "./secrets/secret-manager.js";
import type { ProxyTarget } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";
import { makeSecretWith, registerAgents, storeOf } from "./__fixtures__/engine-seams.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { expectVaultError } from "@harpoc/test-utils";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

let tempDir: string;
let engine: VaultEngine;

const NODE = process.execPath;
const VALUE = new Uint8Array(Buffer.from("lifecycle-secret", "utf8"));
const USE: UseSecretAction = {
  type: "process",
  command: NODE,
  args: ["-e", "process.exit(0)"],
  env_var: "SECRET",
};
const OPERATOR: CallerContext = {
  principal_type: "user",
  principal_id: "operator",
  interface: "rest",
  admin_scope: true,
};
const PROXIED: ProxyTarget = { method: "GET", origin: "https://api.example.com", path: "/x" };

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-ve-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function agent(id: string): CallerContext {
  return { principal_type: "agent", principal_id: id, interface: "rest" };
}

function grant(secretId: string, principalId: string, permissions: Permission[]): void {
  registerAgents(engine, principalId);
  engine.grantPolicy(
    {
      secretId,
      principalType: "agent" as PrincipalType,
      principalId,
      permissions,
    },
    "test",
  );
}

// The routes that resolve a handle before an id-addressed
// call did so caller-less and unaudited, so an unknown-handle probe through
// them left no row where the same probe through the secrets routes left one.
describe("an unknown-handle probe is audited on every resolving surface", () => {
  const H = "secret://nope";

  it("resolveSecretId with a caller: a failed secret.read { handle } row, attributed", async () => {
    await expectVaultError(
      () => engine.resolveSecretId(H, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const row = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .find((r) => !r.success);
    expect(row?.principal_id).toBe("bob");
    expect(row?.secret_id).toBeNull();
    expect(row?.detail).toEqual({
      handle: H,
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "rest",
    });
  });

  it("resolveSecretId on the trusted path: the same row with a NULL principal", async () => {
    await expectVaultError(() => engine.resolveSecretId(H), ErrorCode.SECRET_NOT_FOUND);
    const row = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .find((r) => !r.success);
    expect(row?.principal_type).toBeNull();
    expect(row?.detail).toEqual({
      handle: H,
      error: ErrorCode.SECRET_NOT_FOUND,
    });
  });

  // A probe through a route whose semantics are not a read left a
  // `secret.read` row, so `harpoc audit --event secret.read` showed six routes'
  // probes and `--event cert.renew` showed none of them.
  it("resolveSecretId carries the route's own event type into the failed row", async () => {
    await expectVaultError(
      () => engine.resolveSecretId(H, agent("bob"), AuditEventType.CERT_RENEW),
      ErrorCode.SECRET_NOT_FOUND,
    );

    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_READ })).toHaveLength(0);
    const row = engine.queryAudit({ eventType: AuditEventType.CERT_RENEW }).find((r) => !r.success);
    expect(row?.principal_id).toBe("bob");
    expect(row?.secret_id).toBeNull();
    expect(row?.detail).toEqual({
      handle: H,
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "rest",
    });
  });

  interface ConfigSite {
    name: string;
    eventType: AuditEventType;
    detail: Record<string, unknown>;
    call: () => Promise<unknown>;
  }
  const MCP_CONFIG = {
    server_name: "docs",
    transport: "http",
    protocol: "2025-11-25",
    url: "https://mcp.example.com/mcp",
  } as const;
  const SITES: ConfigSite[] = [
    {
      name: "getInjectionPolicy",
      eventType: AuditEventType.SECRET_READ,
      detail: { handle: H, config: "injection" },
      call: () => engine.getInjectionPolicy(H, agent("bob")),
    },
    {
      name: "setInjectionPolicy",
      eventType: AuditEventType.POLICY_GRANT,
      detail: { handle: H, policy: "injection" },
      call: async () => {
        await makeSecretWith(engine, VALUE, "policy-donor");
        const policy = await engine.getInjectionPolicy("secret://policy-donor");
        return engine.setInjectionPolicy(H, policy, undefined, agent("bob"));
      },
    },
    {
      name: "getMcpServerConfig",
      eventType: AuditEventType.SECRET_READ,
      detail: { handle: H, config: "mcp_server" },
      call: () => engine.getMcpServerConfig(H, agent("bob")),
    },
    {
      name: "setMcpServerConfig",
      eventType: AuditEventType.POLICY_GRANT,
      detail: { handle: H, policy: "mcp_server" },
      call: () => engine.setMcpServerConfig(H, MCP_CONFIG, agent("bob")),
    },
    {
      name: "deleteMcpServerConfig",
      eventType: AuditEventType.POLICY_REVOKE,
      detail: { handle: H, policy: "mcp_server" },
      call: () => engine.deleteMcpServerConfig(H, agent("bob")),
    },
    {
      name: "getConnectionConfig",
      eventType: AuditEventType.SECRET_READ,
      detail: { handle: H, config: "connection" },
      call: () => engine.getConnectionConfig(H, agent("bob")),
    },
    {
      name: "setConnectionConfig",
      eventType: AuditEventType.POLICY_GRANT,
      detail: { handle: H, policy: "connection" },
      call: () =>
        engine.setConnectionConfig(H, { database: { tls_mode: "require" } }, agent("bob")),
    },
    {
      name: "deleteConnectionConfig",
      eventType: AuditEventType.POLICY_REVOKE,
      detail: { handle: H, policy: "connection" },
      call: () => engine.deleteConnectionConfig(H, agent("bob")),
    },
    {
      name: "keptResponseHeaders",
      eventType: AuditEventType.SECRET_READ,
      detail: { handle: H, kept: "response_headers" },
      call: () => engine.keptResponseHeaders(H, agent("bob")),
    },
  ];

  it.each(SITES)(
    "$name on an unknown handle writes its failed row before throwing",
    async ({ eventType, detail, call }) => {
      registerAgents(engine, "bob");
      await expectVaultError(call, ErrorCode.SECRET_NOT_FOUND);
      const row = engine
        .queryAudit({ eventType })
        .find((r) => !r.success && r.detail?.handle === H);
      expect(row?.principal_id).toBe("bob");
      expect(row?.detail).toEqual({
        ...detail,
        error: ErrorCode.SECRET_NOT_FOUND,
        interface: "rest",
      });
    },
  );

  it("checkForProxy on an unknown handle answers SECRET_NOT_FOUND after its failed secret.check row", async () => {
    registerAgents(engine, "bob");

    expect(await engine.checkForProxy(H, agent("bob"), PROXIED)).toStrictEqual({
      allowed: false,
      error: ErrorCode.SECRET_NOT_FOUND,
    });

    const rows = engine.queryAudit({ eventType: AuditEventType.SECRET_CHECK });
    expect(rows.map((row) => [row.success, row.principal_id, row.secret_id, row.detail])).toEqual([
      [
        false,
        "bob",
        null,
        {
          handle: H,
          context: "proxy",
          ...PROXIED,
          error: ErrorCode.SECRET_NOT_FOUND,
          interface: "rest",
        },
      ],
    ]);
  });
});

// The existence rule applied to ambiguity: a bare name resolving to more
// than one secret — only possible once every match is revoked, since a second
// live secret of one name is refused at creation — answered 409 to any caller,
// telling a grantless token that two or more revoked secrets of that name
// existed where an unknown name says nothing.
describe("AMBIGUOUS_HANDLE is concealed for a grantless token caller", () => {
  const H = "secret://twice";

  /** Two revoked secrets named `twice`; alice holds `read` on the first. */
  async function makeAmbiguous(): Promise<void> {
    const first = await makeSecretWith(engine, VALUE, "twice");
    grant(first, "alice", ["read"]);
    await engine.revokeSecret(H);
    await makeSecretWith(engine, VALUE, "twice");
    await engine.revokeSecret(H);
  }

  it("a caller holding nothing on any candidate reads the byte-identical not-found; the row keeps the truth", async () => {
    await makeAmbiguous();
    registerAgents(engine, "bob");

    const err = await expectVaultError(
      () => engine.getSecretInfo(H, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(err.message).toBe(VaultError.secretNotFound(H).message);

    const row = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .find((r) => !r.success && r.principal_id === "bob");
    expect(row?.detail?.error).toBe(ErrorCode.AMBIGUOUS_HANDLE);
  });

  it("a candidate's grant holder, an admin-scoped user token and the trusted path keep 409", async () => {
    await makeAmbiguous();
    await expectVaultError(
      () => engine.getSecretInfo(H, agent("alice")),
      ErrorCode.AMBIGUOUS_HANDLE,
    );
    await expectVaultError(() => engine.getSecretInfo(H, OPERATOR), ErrorCode.AMBIGUOUS_HANDLE);
    await expectVaultError(() => engine.getSecretInfo(H), ErrorCode.AMBIGUOUS_HANDLE);
  });

  it("the rule holds on every concealment site a token caller reaches", async () => {
    await makeAmbiguous();
    registerAgents(engine, "bob");
    await expectVaultError(
      () => engine.resolveSecretId(H, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    await expectVaultError(
      () => engine.useSecret(H, USE, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    await expectVaultError(
      () => engine.getInjectionPolicy(H, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    await expectVaultError(
      () => engine.getSecretValue(H, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    await expectVaultError(
      () => engine.rotateSecret(H, VALUE, agent("bob")),
      ErrorCode.SECRET_NOT_FOUND,
    );
    await expectVaultError(() => engine.revokeSecret(H, agent("bob")), ErrorCode.SECRET_NOT_FOUND);
    await expectVaultError(
      () => engine.resolveSecretId(H, agent("alice")),
      ErrorCode.AMBIGUOUS_HANDLE,
    );
  });

  it("checkForProxy conceals as resolveForProxy does: a caller holding nothing reads SECRET_NOT_FOUND, a candidate's grant holder AMBIGUOUS_HANDLE; each row keeps the truth", async () => {
    await makeAmbiguous();
    registerAgents(engine, "bob");

    await expectVaultError(
      () => engine.resolveForProxy(H, agent("bob"), PROXIED),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(await engine.checkForProxy(H, agent("bob"), PROXIED)).toStrictEqual({
      allowed: false,
      error: ErrorCode.SECRET_NOT_FOUND,
    });
    await expectVaultError(
      () => engine.resolveForProxy(H, agent("alice"), PROXIED),
      ErrorCode.AMBIGUOUS_HANDLE,
    );
    expect(await engine.checkForProxy(H, agent("alice"), PROXIED)).toStrictEqual({
      allowed: false,
      error: ErrorCode.AMBIGUOUS_HANDLE,
    });

    const rows = engine.queryAudit({ eventType: AuditEventType.SECRET_CHECK }).reverse();
    expect(rows.map((row) => [row.principal_id, row.detail?.error])).toStrictEqual([
      ["bob", ErrorCode.AMBIGUOUS_HANDLE],
      ["alice", ErrorCode.AMBIGUOUS_HANDLE],
    ]);
  });

  it("findByHandle returns the candidate set the resolver discards", async () => {
    await makeAmbiguous();
    const manager = (
      engine as unknown as {
        secretManager: { findByHandle(h: string): Promise<unknown[]> };
      }
    ).secretManager;
    expect((await manager.findByHandle(H)).length).toBe(2);
    expect((await manager.findByHandle("secret://nope")).length).toBe(0);
  });
});

describe("a raw throw at a concealment site leaves as INTERNAL_ERROR", () => {
  const H = "secret://twice";
  const RESOLUTION_FAILED = "the operation failed unexpectedly";
  const TARGET: ProxyTarget = { method: "GET", origin: "https://api.example.com", path: "/x" };

  interface ConcealSite {
    name: string;
    eventType: AuditEventType;
    message: string;
    call: (caller?: CallerContext) => Promise<unknown>;
  }
  const CONCEAL_SITES: ConcealSite[] = [
    {
      name: "getSecretInfo",
      eventType: AuditEventType.SECRET_READ,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.getSecretInfo(H, caller),
    },
    {
      name: "getSecretValue",
      eventType: AuditEventType.SECRET_READ,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.getSecretValue(H, caller),
    },
    {
      name: "setSecretValue",
      eventType: AuditEventType.SECRET_CREATE,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.setSecretValue(H, VALUE, caller),
    },
    {
      name: "rotateSecret",
      eventType: AuditEventType.SECRET_ROTATE,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.rotateSecret(H, VALUE, caller),
    },
    {
      name: "revokeSecret",
      eventType: AuditEventType.SECRET_REVOKE,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.revokeSecret(H, caller),
    },
    {
      name: "useSecret",
      eventType: AuditEventType.SECRET_USE,
      message: "the use failed unexpectedly",
      call: (caller) => engine.useSecret(H, USE, caller),
    },
    {
      name: "resolveForProxy",
      eventType: AuditEventType.SECRET_USE,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.resolveForProxy(H, caller ?? agent("bob"), TARGET),
    },
    {
      name: "checkForProxy",
      eventType: AuditEventType.SECRET_CHECK,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.checkForProxy(H, caller ?? agent("bob"), TARGET),
    },
    {
      name: "resolveSecretId",
      eventType: AuditEventType.SECRET_READ,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.resolveSecretId(H, caller),
    },
    {
      name: "getInjectionPolicy",
      eventType: AuditEventType.SECRET_READ,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.getInjectionPolicy(H, caller),
    },
    {
      name: "keptResponseHeaders",
      eventType: AuditEventType.SECRET_READ,
      message: RESOLUTION_FAILED,
      call: (caller) => engine.keptResponseHeaders(H, caller ?? agent("bob")),
    },
  ];

  function manager(): SecretManager {
    return (engine as unknown as { secretManager: SecretManager }).secretManager;
  }

  function failedRows(eventType: AuditEventType) {
    return engine.queryAudit({ eventType }).filter((row) => !row.success);
  }

  it.each(CONCEAL_SITES)(
    "$name: a raw throw of the resolution leaves as INTERNAL_ERROR",
    async ({ eventType, message, call }) => {
      vi.spyOn(manager(), "findByHandle").mockRejectedValue(new Error("boom"));

      const err = await expectVaultError(() => call(), ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe(message);
      expect(err.message.includes("boom")).toBe(false);
      expect(failedRows(eventType).map((row) => row.detail?.error)).toStrictEqual([
        ErrorCode.INTERNAL_ERROR,
      ]);
    },
  );

  it.each(CONCEAL_SITES)(
    "$name: a raw throw of the concealment's lookup leaves as INTERNAL_ERROR",
    async ({ eventType, message, call }) => {
      await makeSecretWith(engine, VALUE, "twice");
      await engine.revokeSecret(H);
      await makeSecretWith(engine, VALUE, "twice");
      await engine.revokeSecret(H);
      registerAgents(engine, "bob");
      const lookup = manager().findByHandle.bind(manager());
      vi.spyOn(manager(), "findByHandle")
        .mockImplementationOnce((handle) => lookup(handle))
        .mockRejectedValueOnce(new Error("boom"));

      const err = await expectVaultError(() => call(agent("bob")), ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe(message);
      expect(err.message.includes("boom")).toBe(false);
      expect(failedRows(eventType).map((row) => row.detail?.error)).toStrictEqual([
        ErrorCode.AMBIGUOUS_HANDLE,
      ]);
    },
  );
});

// A caller-ful wrapped method resolved the handle twice — once in
// `enforceCallerPolicy`, once inside the manager — so every `--allow-tokenless`
// stdio call paid a second name-HMAC lookup for a record it already held.
describe("the gate's resolved secret is reused by the wrapped method", () => {
  const REUSE: Array<{
    name: string;
    permission: Permission;
    call: (handle: string, caller: CallerContext) => Promise<unknown>;
  }> = [
    { name: "getSecretInfo", permission: "read", call: (h, c) => engine.getSecretInfo(h, c) },
    {
      name: "rotateSecret",
      permission: "rotate",
      call: (h, c) => engine.rotateSecret(h, VALUE, c),
    },
    { name: "revokeSecret", permission: "revoke", call: (h, c) => engine.revokeSecret(h, c) },
  ];

  it.each(REUSE)(
    "$name resolves the handle once, not twice",
    async ({ name, permission, call }) => {
      const id = await makeSecretWith(engine, VALUE, `reuse-${name}`);
      grant(id, "alice", [permission]);
      const spy = vi.spyOn(storeOf(engine), "getSecretsByNameHmac");

      await call(`secret://reuse-${name}`, agent("alice"));

      expect(spy).toHaveBeenCalledTimes(1);
      spy.mockRestore();
    },
  );
});

// The vault-wide form refused every caller, so the synthetic
// `tokenless-stdio` caller lost a listing the absent caller it replaces had.
// It is an admin-user caller; only a genuinely scoped token is refused.
describe("the vault-wide listPolicies form admits the admin-user classes", () => {
  it("the tokenless-stdio caller lists vault-wide, keeps its secret.read count and writes one vault.read row", async () => {
    const id = await makeSecretWith(engine, VALUE, "vault-wide");
    grant(id, "alice", ["read"]);
    const before = engine.queryAudit({ eventType: AuditEventType.SECRET_READ }).length;

    const policies = engine.listPolicies(undefined, tokenlessStdioCaller("mcp"));

    expect(policies.map((p) => p.secret_id)).toEqual([id]);
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_READ })).toHaveLength(before);
    const reads = engine
      .queryAudit({ eventType: AuditEventType.VAULT_READ })
      .filter((row) => row.detail?.operation === "list_policies");
    expect(reads).toHaveLength(1);
    expect(reads[0]).toMatchObject({
      secret_id: null,
      principal_type: "user",
      principal_id: TOKENLESS_STDIO_PRINCIPAL,
    });
    expect(reads[0]?.detail).toEqual({ operation: "list_policies", count: 1, interface: "mcp" });
    const serialized = JSON.stringify(reads[0]?.detail);
    expect(serialized.includes("vault-wide")).toBe(false);
    expect(serialized.includes(id)).toBe(false);
  });

  it("a scoped token caller must still name the secret", async () => {
    await makeSecretWith(engine, VALUE, "vault-wide-denied");
    const err = await expectVaultError(
      () => engine.listPolicies(undefined, agent("bob")),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe("A secret id is required to list access policies");
  });
});

describe("secretNameTaken writes its vault.read row", () => {
  const CHECKER: CallerContext = {
    principal_type: "agent",
    principal_id: "bob",
    interface: "mcp",
    remote_address: "127.0.0.1",
  };

  function nameTakenRows() {
    return engine
      .queryAudit({ eventType: AuditEventType.VAULT_READ })
      .filter((row) => row.detail?.operation === "name_taken");
  }

  beforeEach(async () => {
    await engine.createSecret({
      name: "ledger",
      type: SecretType.API_KEY,
      project: "finance",
      value: VALUE,
    });
  });

  it("one row after the lookup: found true for a live name, false for an unknown one, the project verbatim when the name was found there and as its presence otherwise, the caller's principal, no name", async () => {
    expect(await engine.secretNameTaken("ledger", "finance", CHECKER)).toBe(true);
    expect(await engine.secretNameTaken("payroll", "finance", CHECKER)).toBe(false);
    expect(await engine.secretNameTaken("ledger", undefined, CHECKER)).toBe(false);

    const rows = nameTakenRows();
    expect(
      rows.map((row) => [row.secret_id, row.principal_type, row.principal_id, row.ip_address]),
    ).toEqual([
      [null, "agent", "bob", "127.0.0.1"],
      [null, "agent", "bob", "127.0.0.1"],
      [null, "agent", "bob", "127.0.0.1"],
    ]);
    expect(rows.map((row) => row.detail)).toEqual([
      { operation: "name_taken", found: false, interface: "mcp" },
      { operation: "name_taken", project: true, found: false, interface: "mcp" },
      { operation: "name_taken", project: "finance", found: true, interface: "mcp" },
    ]);
    for (const name of ["ledger", "payroll"]) {
      expect(JSON.stringify(rows.map((row) => row.detail)).includes(name)).toBe(false);
    }
  });

  it("a project the vault does not hold is recorded as its presence only", async () => {
    const typed = "typed-not-held-7c1";
    expect(await engine.secretNameTaken("ledger", typed, CHECKER)).toBe(false);

    const [row] = nameTakenRows();
    expect(JSON.stringify(row?.detail).includes(typed)).toBe(false);
    expect(row?.detail).toEqual({
      operation: "name_taken",
      project: true,
      found: false,
      interface: "mcp",
    });
  });

  it("the trusted path writes the row with NULL principal columns and no interface key", async () => {
    expect(await engine.secretNameTaken("ledger", "finance")).toBe(true);

    expect(
      nameTakenRows().map((row) => [row.principal_type, row.principal_id, row.detail]),
    ).toEqual([[null, null, { operation: "name_taken", project: "finance", found: true }]]);
  });

  it("throws the logger's error and answers nothing when its row cannot be written", async () => {
    vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("audit unavailable");
    });

    await expectUnwritten(() => engine.secretNameTaken("ledger", "finance", CHECKER));
    expect(nameTakenRows()).toEqual([]);
  });
});
