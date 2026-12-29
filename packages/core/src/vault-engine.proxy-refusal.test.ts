import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, ProxyTrustedBy } from "@harpoc/shared";
import {
  AuditEventType,
  auditScopeFromToken,
  callerFromToken,
  ErrorCode,
  proxySocketCaller,
  SecretType,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import { nonReadAuditCount, registerAgents } from "./__fixtures__/engine-seams.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const CONNECT = "CONNECT evil.example:443";

let tempDir: string;
let engine: VaultEngine;
let caller: CallerContext;

beforeEach(async () => {
  tempDir = join(
    tmpdir(),
    `harpoc-proxy-refusal-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  registerAgents(engine, "agent-a");
  caller = callerFromToken(
    engine.verifyToken(engine.createToken("agent-a", ["use"])),
    "proxy",
    "127.0.0.1",
  );
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function deniedRows() {
  return engine.queryAudit({ eventType: AuditEventType.ACCESS_DENIED });
}

function passRows() {
  return engine.queryAudit({ eventType: AuditEventType.PROXY_PASS });
}

describe("VaultEngine.auditProxyRefusal — the egress proxy's access.denied row", () => {
  it("writes one access.denied row with the code, the operation and the proxy reason", () => {
    engine.auditProxyRefusal(caller, CONNECT, ErrorCode.PROXY_CONNECT_DENIED);

    const rows = deniedRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      secret_id: null,
      principal_type: "agent",
      principal_id: "agent-a",
      ip_address: "127.0.0.1",
      success: false,
    });
    expect(rows[0]?.detail).toEqual({
      operation: CONNECT,
      error: "PROXY_CONNECT_DENIED",
      reason: "proxy",
      interface: "proxy",
    });
  });

  it("a caller served without a token marks the row tokenless, the way it came in right after the mark", () => {
    engine.auditProxyRefusal(
      proxySocketCaller("agent-a", ["*"], "uid"),
      CONNECT,
      ErrorCode.AGENT_INACTIVE,
    );

    const rows = deniedRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      operation: CONNECT,
      error: "AGENT_INACTIVE",
      reason: "proxy",
      interface: "proxy",
      tokenless: true,
      trusted_by: "uid",
    });
    expect(Object.keys(rows[0]?.detail ?? {})).toEqual([
      "operation",
      "error",
      "reason",
      "interface",
      "tokenless",
      "trusted_by",
    ]);
  });

  it("a tokenless caller whose way is a third word marks the row tokenless and carries no way", () => {
    engine.auditProxyRefusal(
      {
        ...proxySocketCaller("agent-a", ["*"], "uid"),
        trusted_by: "tcp" as unknown as ProxyTrustedBy,
      },
      CONNECT,
      ErrorCode.AGENT_INACTIVE,
    );

    const rows = deniedRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      operation: CONNECT,
      error: "AGENT_INACTIVE",
      reason: "proxy",
      interface: "proxy",
      tokenless: true,
    });
    expect("trusted_by" in (rows[0]?.detail as object)).toBe(false);
  });

  it("cuts an operation at 300 characters", () => {
    const operation = `CONNECT ${"a".repeat(5_000)}:443`;
    engine.auditProxyRefusal(caller, operation, ErrorCode.PROXY_CONNECT_DENIED);

    const rows = deniedRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail?.operation).toHaveLength(300);
    expect(rows[0]?.detail?.operation).toBe(operation.slice(0, 300));
  });

  it("a sealed engine refuses VAULT_LOCKED and writes nothing", async () => {
    const before = nonReadAuditCount(engine);
    await engine.lock();

    await expectVaultError(
      () => engine.auditProxyRefusal(caller, CONNECT, ErrorCode.PROXY_CONNECT_DENIED),
      ErrorCode.VAULT_LOCKED,
    );

    await engine.unlock("password");
    expect(deniedRows()).toHaveLength(0);
    expect(nonReadAuditCount(engine)).toBe(before + 2);
  });

  it("a scoped reader does not see the row", async () => {
    await engine.createSecret({
      name: "billing",
      type: SecretType.API_KEY,
      project: "finance",
      value: new Uint8Array(Buffer.from("v")),
    });
    registerAgents(engine, "finance-reader");
    const reader = engine.verifyToken(
      engine.createToken("finance-reader", ["admin"], undefined, { project: "finance" }),
    );
    engine.auditProxyRefusal(caller, CONNECT, ErrorCode.PROXY_CONNECT_DENIED);

    expect(
      engine.queryAudit(
        { eventType: AuditEventType.ACCESS_DENIED },
        auditScopeFromToken(reader),
        callerFromToken(reader, "rest"),
      ),
    ).toEqual([]);
    expect(deniedRows()).toHaveLength(1);
  });

  it("leaves auditScopeRefusal's row as it is", () => {
    engine.auditProxyRefusal(caller, CONNECT, ErrorCode.PROXY_CONNECT_DENIED);
    engine.auditScopeRefusal(caller, "GET https://api.example.com", "permission");

    expect(deniedRows().map((row) => row.detail)).toEqual([
      {
        operation: "GET https://api.example.com",
        error: "ACCESS_DENIED",
        reason: "permission",
        interface: "proxy",
      },
      {
        operation: CONNECT,
        error: "PROXY_CONNECT_DENIED",
        reason: "proxy",
        interface: "proxy",
      },
    ]);
  });

  it("the chain verifies", () => {
    engine.auditProxyRefusal(caller, CONNECT, ErrorCode.PROXY_CONNECT_DENIED);
    engine.auditProxyRefusal(caller, "GET https://10.0.0.1", ErrorCode.SSRF_BLOCKED);
    engine.auditProxyRefusal(caller, "proxy refusal budget", ErrorCode.RATE_LIMIT_EXCEEDED);

    expect(deniedRows()).toHaveLength(3);
    expect(engine.verifyAuditChain().valid).toBe(true);
  });
});

describe("VaultEngine.auditProxyPass — the row of what the proxy carries without a secret", () => {
  const PASS = "GET https://api.example.com";

  it("writes one succeeded proxy.pass row with the caller's columns, the operation and the interface", () => {
    engine.auditProxyPass(caller, PASS);

    const rows = passRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      secret_id: null,
      principal_type: "agent",
      principal_id: "agent-a",
      ip_address: "127.0.0.1",
      success: true,
    });
    expect(rows[0]?.detail).toEqual({ operation: PASS, interface: "proxy" });
  });

  it("a trusted socket's caller marks the row tokenless", () => {
    engine.auditProxyPass(
      proxySocketCaller("agent-a", ["*"], "socket"),
      "CONNECT api.example.com:443",
    );

    const rows = passRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      secret_id: null,
      principal_type: "agent",
      principal_id: "agent-a",
      ip_address: null,
      success: true,
    });
    expect(rows[0]?.detail).toEqual({
      operation: "CONNECT api.example.com:443",
      interface: "proxy",
      tokenless: true,
      trusted_by: "socket",
    });
  });

  it("with an error the row is failed and holds the code, after the caller's interface", () => {
    engine.auditProxyPass(
      proxySocketCaller("agent-a", ["*"], "socket"),
      "GET https://unresolved.example",
      ErrorCode.DNS_RESOLUTION_FAILED,
    );

    const rows = passRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail).toEqual({
      operation: "GET https://unresolved.example",
      interface: "proxy",
      tokenless: true,
      trusted_by: "socket",
      error: "DNS_RESOLUTION_FAILED",
    });
    expect(Object.keys(rows[0]?.detail ?? {})).toEqual([
      "operation",
      "interface",
      "tokenless",
      "trusted_by",
      "error",
    ]);
  });

  it("a row of a request held to a post-quantum key exchange carries the flag, a succeeded one's and a failed one's", () => {
    const pqKeyExchange = { pqKeyExchange: true } as const;
    engine.auditProxyPass(caller, PASS, undefined, pqKeyExchange);
    engine.auditProxyPass(
      proxySocketCaller("agent-a", ["*"], "socket"),
      "GET https://unresolved.example",
      ErrorCode.DNS_RESOLUTION_FAILED,
      pqKeyExchange,
    );

    const [failed, passed] = passRows();
    expect([passed?.success, passed?.detail]).toStrictEqual([
      true,
      { operation: PASS, interface: "proxy", pq_key_exchange: true },
    ]);
    expect([failed?.success, failed?.detail]).toStrictEqual([
      false,
      {
        operation: "GET https://unresolved.example",
        interface: "proxy",
        tokenless: true,
        trusted_by: "socket",
        pq_key_exchange: true,
        error: "DNS_RESOLUTION_FAILED",
      },
    ]);
  });

  it("a row of a pass handed no requirement carries no flag", () => {
    engine.auditProxyPass(caller, PASS, undefined, {});

    expect(passRows().map((row) => row.detail)).toStrictEqual([
      { operation: PASS, interface: "proxy" },
    ]);
  });

  it("cuts an operation of 400 characters at 300", () => {
    const operation = `GET https://${"a".repeat(388)}`;
    expect(operation).toHaveLength(400);
    engine.auditProxyPass(caller, operation);

    const rows = passRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail?.operation).toBe(operation.slice(0, 300));
  });

  it("a sealed engine refuses VAULT_LOCKED and writes nothing", async () => {
    const before = nonReadAuditCount(engine);
    await engine.lock();

    await expectVaultError(() => engine.auditProxyPass(caller, PASS), ErrorCode.VAULT_LOCKED);

    await engine.unlock("password");
    expect(passRows()).toHaveLength(0);
    expect(nonReadAuditCount(engine)).toBe(before + 2);
  });

  it("a scoped reader does not see the row", async () => {
    await engine.createSecret({
      name: "billing",
      type: SecretType.API_KEY,
      project: "finance",
      value: new Uint8Array(Buffer.from("v")),
    });
    registerAgents(engine, "finance-reader");
    const reader = engine.verifyToken(
      engine.createToken("finance-reader", ["admin"], undefined, { project: "finance" }),
    );
    engine.auditProxyPass(caller, PASS);

    expect(
      engine.queryAudit(
        { eventType: AuditEventType.PROXY_PASS },
        auditScopeFromToken(reader),
        callerFromToken(reader, "rest"),
      ),
    ).toEqual([]);
    expect(passRows()).toHaveLength(1);
  });
});
