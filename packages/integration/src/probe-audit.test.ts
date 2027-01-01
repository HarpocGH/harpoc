import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "@harpoc/rest-api";
import { createMcpServer } from "@harpoc/mcp-server";
import { DirectClient } from "@harpoc/sdk";
import { AuditEventType, ErrorCode, SecretType } from "@harpoc/shared";
import { createTestVault, destroyTestVault, registerAgents } from "./helpers/engine-factory.js";
import type { TestVault } from "./helpers/engine-factory.js";
import { CERT_PEM } from "./helpers/cert-fixtures.js";
import { callTool } from "./helpers/mcp-helpers.js";
import { expectVaultError, silenceAuditLines } from "@harpoc/test-utils";

silenceAuditLines();

const PASSWORD = "probe-audit-pw-1";

const USE_ACTION = {
  type: "http",
  method: "GET",
  url: "https://8.8.8.8/",
  injection: { type: "bearer" },
};

/**
 * The rate limiter used to key on a pre-resolved
 * secret id, so resolving the handle before the engine's own audited path ran
 * meant an unknown-handle probe threw before any audit row was written — a
 * blind spot for exactly the traffic the audit trail exists to catch.
 */
describe("unknown-handle probes write an attributed denial row", () => {
  let vault: TestVault;
  let app: ReturnType<typeof createApp>;
  let token: string;

  beforeAll(async () => {
    vault = createTestVault();
    await vault.engine.initVault(PASSWORD);
    registerAgents(vault.engine, "prober");
    await vault.engine.createSecret({
      name: "real-key",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from("v")),
    });
    app = createApp(vault.engine);
    token = vault.engine.createToken("prober", ["read", "use", "rotate", "revoke"]);
  });

  afterAll(async () => {
    await destroyTestVault(vault);
  });

  function deniedRows(eventType: AuditEventType) {
    return vault.engine
      .queryAudit({ eventType })
      .filter((r) => r.success === false && r.principal_id === "prober");
  }

  it("REST GET /secrets/:handle on an unknown name: 404 and one secret.read denial", async () => {
    const before = deniedRows(AuditEventType.SECRET_READ).length;
    const res = await app.request("/api/v1/secrets/nope", {
      headers: { authorization: `Bearer ${token}`, host: "localhost" },
    });
    expect(res.status).toBe(404);
    const rows = deniedRows(AuditEventType.SECRET_READ);
    expect(rows).toHaveLength(before + 1);
    expect(rows[0]?.detail).toMatchObject({
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "rest",
    });
  });

  it("REST POST /secrets/:handle/use on an unknown name: 404 and one secret.use denial", async () => {
    const before = deniedRows(AuditEventType.SECRET_USE).length;
    const res = await app.request("/api/v1/secrets/nope/use", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        host: "localhost",
      },
      body: JSON.stringify({ action: USE_ACTION }),
    });
    expect(res.status).toBe(404);
    const useRows = deniedRows(AuditEventType.SECRET_USE);
    expect(useRows).toHaveLength(before + 1);
    expect(useRows.filter((r) => r.detail?.interface === "rest")).toHaveLength(1);
    expect(useRows.find((r) => r.detail?.interface === "rest")?.detail).toMatchObject({
      error: ErrorCode.SECRET_NOT_FOUND,
      context: "http",
      interface: "rest",
    });
  });

  it("MCP use_secret on an unknown name: tool error and one secret.use denial", async () => {
    const mcp = createMcpServer({ engine: vault.engine, launchToken: token });
    try {
      const before = deniedRows(AuditEventType.SECRET_USE).length;
      const result = await callTool(mcp, "use_secret", {
        handle: "secret://nope",
        action: USE_ACTION,
      });
      expect(result.isError).toBe(true);
      const useRows = deniedRows(AuditEventType.SECRET_USE);
      expect(useRows).toHaveLength(before + 1);
      expect(useRows.filter((r) => r.detail?.interface === "mcp")).toHaveLength(1);
      expect(useRows.find((r) => r.detail?.interface === "mcp")?.detail).toMatchObject({
        error: ErrorCode.SECRET_NOT_FOUND,
        context: "http",
        interface: "mcp",
        handle: "secret://nope",
      });
    } finally {
      await mcp.close();
    }
  });

  const NOPE = "secret://nope";
  const AGENT_GRANT = {
    principal_type: "agent" as const,
    principal_id: "prober",
    permissions: ["read" as const],
  };
  const CALLS: {
    method: string;
    eventType: AuditEventType;
    call: (client: DirectClient) => Promise<unknown>;
  }[] = [
    {
      method: "grantPolicy",
      eventType: AuditEventType.POLICY_GRANT,
      call: (client) => client.grantPolicy(NOPE, AGENT_GRANT),
    },
    {
      method: "revokePolicy",
      eventType: AuditEventType.POLICY_REVOKE,
      call: (client) => client.revokePolicy(NOPE, "no-policy"),
    },
    {
      method: "setAgentPermissions",
      eventType: AuditEventType.POLICY_GRANT,
      call: (client) => client.setAgentPermissions("prober", NOPE, { permissions: ["read"] }),
    },
    {
      method: "refreshOAuthToken",
      eventType: AuditEventType.OAUTH_REFRESH,
      call: (client) => client.refreshOAuthToken(NOPE),
    },
    {
      method: "attachCertificate",
      eventType: AuditEventType.CERT_ISSUE,
      call: (client) => client.attachCertificate(NOPE, { certificate_pem: CERT_PEM }),
    },
    {
      method: "renewCertificate",
      eventType: AuditEventType.CERT_RENEW,
      call: (client) => client.renewCertificate(NOPE),
    },
  ];

  it.each(CALLS)(
    "SDK DirectClient.$method on an unknown name: one $eventType denial of the trusted path, and no read",
    async ({ eventType, call }) => {
      const last = vault.engine.queryAudit({ limit: 1 })[0]?.id as number;

      await expectVaultError(
        () => call(new DirectClient(vault.engine)),
        ErrorCode.SECRET_NOT_FOUND,
      );

      expect(
        vault.engine
          .queryAudit({ excludeEventType: AuditEventType.VAULT_READ })
          .filter(({ id }) => id > last)
          .map((row) => [row.event_type, row.success, row.principal_id, row.detail]),
      ).toStrictEqual([
        [eventType, false, null, { handle: NOPE, error: ErrorCode.SECRET_NOT_FOUND }],
      ]);
    },
  );
});
