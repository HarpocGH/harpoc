import { describe, it, expect, vi } from "vitest";
import type { McpServer } from "@modelcontextprotocol/server";
import { allZero, expectAbsent, inMemoryClientFor } from "@harpoc/test-utils";
import type { InMemoryToolDescriptor } from "@harpoc/test-utils";
import type { CertManager } from "@harpoc/cert-manager";
import type { VaultEngine } from "@harpoc/core";
import type { OAuthManager } from "@harpoc/oauth-proxy";
import { createMcpServer } from "../server.js";
import { collectValueViaUrlElicitation } from "../elicitation/value-collector.js";

// Real by default (the no-channel test relies on the genuine capability probe);
// the collect-succeeds case overrides it per call.
vi.mock("../elicitation/value-collector.js", async () => {
  const actual = await vi.importActual<typeof import("../elicitation/value-collector.js")>(
    "../elicitation/value-collector.js",
  );
  return {
    ...actual,
    collectValueViaUrlElicitation: vi.fn(actual.collectValueViaUrlElicitation),
  };
});

/**
 * Config-then-defer: the tool must expose exactly these inputs — the
 * absence of `client_secret` is the property under test, not an omission.
 */
const EXPECTED_INPUT_PROPERTIES = [
  "auth_endpoint",
  "client_id",
  "device_authorization_endpoint",
  "grant_type",
  "name",
  "pq_key_exchange",
  "project",
  "provider",
  "scopes",
  "token_endpoint",
  "token_endpoint_auth_method",
];

const TOKEN_EXP = Math.floor(Date.now() / 1000) + 3600;

const EXPECTED_CALLER = {
  principal_type: "agent",
  principal_id: "agent",
  token_id: "jti-1",
  token_expires_at: TOKEN_EXP * 1000,
  interface: "mcp",
};

const FLOW_MARK = "mark-of-the-start";

function token(scope: string[]): Record<string, unknown> {
  return {
    sub: "agent",
    vault_id: "v",
    scope,
    iat: Math.floor(Date.now() / 1000),
    exp: TOKEN_EXP,
    jti: "jti-1",
    principal_type: "agent",
  };
}

function mockEngine(overrides: Record<string, unknown> = {}): VaultEngine {
  return {
    listSecrets: vi.fn().mockReturnValue([]),
    getSecretInfo: vi.fn().mockResolvedValue({}),
    useSecret: vi.fn().mockResolvedValue({ status: 200, body: "" }),
    createSecret: vi
      .fn()
      .mockResolvedValue({ handle: "secret://x", status: "pending", message: "" }),
    createOAuthSecret: vi.fn().mockResolvedValue({
      handle: "secret://gh-app",
      secretId: "uuid-1",
      flowMark: FLOW_MARK,
    }),
    rotateSecret: vi.fn().mockResolvedValue(undefined),
    revokeSecret: vi.fn().mockResolvedValue({}),
    resolveSecretId: vi.fn().mockResolvedValue("uuid-123"),
    getState: vi.fn().mockReturnValue("unlocked"),
    queryAudit: vi.fn().mockReturnValue([]),
    auditServerStart: vi.fn(),
    auditScopeRefusal: vi.fn(),
    isTokenRevoked: vi.fn().mockReturnValue(false),
    verifyToken: vi.fn().mockReturnValue(token(["create"])),
    ...overrides,
  } as unknown as VaultEngine;
}

interface Harness {
  server: McpServer;
  engine: VaultEngine;
  oauthManager: OAuthManager;
}

function harness(
  options: {
    scope?: string[];
    oauthOverrides?: Record<string, unknown>;
  } = {},
): Harness {
  const engine = mockEngine({
    verifyToken: vi.fn().mockReturnValue(token(options.scope ?? ["create"])),
  });
  const oauthManager = {
    startDeviceCode: vi.fn(),
    startClientCredentials: vi.fn(),
    ...options.oauthOverrides,
  } as unknown as OAuthManager;
  const server = createMcpServer({
    engine,
    launchToken: "jwt",
    oauthManager,
    certManager: {} as unknown as CertManager,
  });
  return { server, engine, oauthManager };
}

async function listTools(server: McpServer) {
  return (await inMemoryClientFor(server)).listTools();
}

interface ToolResult {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
}

async function callTool(
  server: McpServer,
  name: string,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  return (await inMemoryClientFor(server)).callTool(name, args);
}

function toolData(result: ToolResult): Record<string, unknown> {
  return JSON.parse((result.content[0] as { text: string }).text) as Record<string, unknown>;
}

function oauthConfigOf(engine: VaultEngine): Record<string, unknown> {
  const calls = (engine.createOAuthSecret as ReturnType<typeof vi.fn>).mock.calls;
  return (calls[0] as [string, Record<string, unknown>])[1];
}

describe("start_oauth_flow", () => {
  it("accepts no client_secret input property", async () => {
    const { server } = harness();
    const tool = (await listTools(server)).find((t) => t.name === "start_oauth_flow");
    expect(tool).toBeDefined();
    const properties = Object.keys(
      (tool as InMemoryToolDescriptor).inputSchema.properties ?? {},
    ).sort();
    expect(properties).toEqual(EXPECTED_INPUT_PROPERTIES);
  });

  it("the advertised schema itself rejects a non-loopback plain-HTTP endpoint", async () => {
    // Contract must match enforcement: the shared oauthEndpointUrlSchema
    // (HTTPS-or-loopback) refuses at the tool schema, not later inside
    // providerConfigFromFlowInput with different error text than REST gives.
    const { server, engine } = harness();

    const result = await callTool(server, "start_oauth_flow", {
      name: "gh-app",
      provider: "custom",
      grant_type: "client_credentials",
      client_id: "cid",
      token_endpoint: "http://attacker.example/token",
    });

    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain("Input validation error");
    expect(result.content[0]?.text).toContain("HTTPS");
    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);
  });

  it("the advertised schema itself caps the secret name length", async () => {
    const { server, engine } = harness();

    const result = await callTool(server, "start_oauth_flow", {
      name: "a".repeat(256),
      provider: "github",
      grant_type: "authorization_code",
      client_id: "cid",
    });

    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain("Input validation error");
    expect(result.content[0]?.text).toMatch(/name: Too big/);
    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);
  });

  it("authorization_code creates the secret from the preset endpoints and defers the browser leg", async () => {
    const { server, engine } = harness();

    const result = await callTool(server, "start_oauth_flow", {
      name: "gh-app",
      provider: "github",
      grant_type: "authorization_code",
      client_id: "client-123",
    });

    expect(engine.createOAuthSecret).toHaveBeenCalledWith(
      "gh-app",
      expect.objectContaining({
        provider: "github",
        grant_type: "authorization_code",
        auth_endpoint: "https://github.com/login/oauth/authorize",
        client_id: "client-123",
      }),
      undefined,
      EXPECTED_CALLER,
    );
    expect(oauthConfigOf(engine).client_secret).toBeUndefined();

    expectAbsent((result.content[0] as { text: string }).text, FLOW_MARK);
    const data = toolData(result);
    expect(Object.keys(data).sort()).toEqual(["handle", "message", "status"]);
    expect(data.handle).toBe("secret://gh-app");
    expect(data.status).toBe("pending_authorization");
    expect(data.message).toContain("harpoc oauth connect");
  });

  it("device_code returns the manager's auth_url and user_code without the completion promise", async () => {
    const startDeviceCode = vi.fn().mockResolvedValue({
      handle: "secret://gh-dev",
      status: "pending_authorization",
      auth_url: "https://github.com/login/device",
      user_code: "WDJB-MJHT",
      message: "Please visit https://github.com/login/device and enter code: WDJB-MJHT",
      completion: Promise.resolve(),
    });
    const { server, engine } = harness({ oauthOverrides: { startDeviceCode } });

    const result = await callTool(server, "start_oauth_flow", {
      name: "gh-dev",
      provider: "github",
      grant_type: "device_code",
      client_id: "client-123",
    });

    expect(startDeviceCode).toHaveBeenCalledWith(
      "gh-dev",
      expect.objectContaining({
        device_authorization_endpoint: "https://github.com/login/device/code",
      }),
      undefined,
      EXPECTED_CALLER,
    );
    // The manager creates the secret itself — the tool must not create a second one.
    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);

    const data = toolData(result);
    expect(data.handle).toBe("secret://gh-dev");
    expect(data.status).toBe("pending_authorization");
    expect(data.auth_url).toBe("https://github.com/login/device");
    expect(data.user_code).toBe("WDJB-MJHT");
    expect("completion" in data).toBe(false);
  });

  it("client_credentials without an out-of-band channel creates nothing: no engine call, no manager call, a not_created answer naming the CLI command", async () => {
    const { server, engine, oauthManager } = harness();

    const result = await callTool(server, "start_oauth_flow", {
      name: "m2m",
      provider: "custom",
      grant_type: "client_credentials",
      client_id: "client-123",
      token_endpoint: "https://idp.example.com/oauth/token",
    });

    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);
    expect(oauthManager.startClientCredentials).toHaveBeenCalledTimes(0);

    expect(result.isError).toBeUndefined();
    expect(toolData(result)).toEqual({
      status: "not_created",
      message:
        "No out-of-band channel was available to collect the client secret, so nothing was created. Create it with: " +
        "harpoc oauth connect m2m --client-credentials --provider custom --client-id client-123 --token-endpoint https://idp.example.com/oauth/token",
    });
  });

  it("client_credentials with an unusable configuration refuses before any collection and creates nothing", async () => {
    vi.mocked(collectValueViaUrlElicitation).mockClear();
    const { server, engine, oauthManager } = harness();

    const result = await callTool(server, "start_oauth_flow", {
      name: "m2m",
      provider: "custom",
      grant_type: "client_credentials",
      client_id: "client-123",
    });

    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain("token_endpoint is required for provider");
    expect(collectValueViaUrlElicitation).toHaveBeenCalledTimes(0);
    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);
    expect(oauthManager.startClientCredentials).toHaveBeenCalledTimes(0);
  });

  it("client_credentials collects the secret first, then creates exactly once through the manager, zeroes the bytes and returns metadata only", async () => {
    const secret = "cc-collected-secret";
    const bytes = new TextEncoder().encode(secret);
    vi.mocked(collectValueViaUrlElicitation).mockResolvedValueOnce(bytes);
    const startClientCredentials = vi
      .fn()
      .mockResolvedValue({ handle: "secret://gh", status: "authorized", message: "ok" });
    const { server, engine } = harness({ oauthOverrides: { startClientCredentials } });

    const result = await callTool(server, "start_oauth_flow", {
      name: "gh-m2m",
      provider: "github",
      grant_type: "client_credentials",
      client_id: "client-123",
    });

    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);

    expect(collectValueViaUrlElicitation).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ principal: "jti-1" }),
    );

    expect(startClientCredentials).toHaveBeenCalledTimes(1);
    expect(vi.mocked(collectValueViaUrlElicitation).mock.invocationCallOrder.at(-1)).toBeLessThan(
      startClientCredentials.mock.invocationCallOrder[0] ?? 0,
    );
    expect(startClientCredentials).toHaveBeenCalledWith(
      "gh-m2m",
      expect.objectContaining({
        client_secret: secret,
        token_endpoint: "https://github.com/login/oauth/access_token",
      }),
      undefined,
      EXPECTED_CALLER,
    );
    expect(allZero(bytes)).toBe(true);

    expectAbsent((result.content[0] as { text: string }).text, secret);
    const data = toolData(result);
    expect(Object.keys(data).sort()).toEqual(["handle", "message", "status"]);
  });

  it("authorization_code hands pq_key_exchange to the engine, and the printed command asks it again", async () => {
    const { server, engine } = harness();

    const result = await callTool(server, "start_oauth_flow", {
      name: "gh-app",
      provider: "github",
      grant_type: "authorization_code",
      client_id: "client-123",
      pq_key_exchange: true,
    });

    expect(oauthConfigOf(engine).pq_key_exchange).toBe(true);
    expect(toolData(result).message).toBe(
      "OAuth secret created (PENDING). Complete the browser authorization with: harpoc oauth connect gh-app --provider github --client-id client-123 --pq-key-exchange",
    );
  });

  it("device_code hands pq_key_exchange to the manager", async () => {
    const startDeviceCode = vi.fn().mockResolvedValue({
      handle: "secret://gh-dev",
      status: "pending_authorization",
      auth_url: "https://github.com/login/device",
      user_code: "WDJB-MJHT",
      message: "",
      completion: Promise.resolve(),
    });
    const { server } = harness({ oauthOverrides: { startDeviceCode } });

    await callTool(server, "start_oauth_flow", {
      name: "gh-dev",
      provider: "github",
      grant_type: "device_code",
      client_id: "client-123",
      pq_key_exchange: true,
    });

    expect(startDeviceCode).toHaveBeenCalledTimes(1);
    expect(startDeviceCode.mock.calls[0]?.[1]).toMatchObject({ pq_key_exchange: true });
  });

  it("client_credentials hands pq_key_exchange to the manager", async () => {
    vi.mocked(collectValueViaUrlElicitation).mockResolvedValueOnce(
      new TextEncoder().encode("cc-collected-secret"),
    );
    const startClientCredentials = vi
      .fn()
      .mockResolvedValue({ handle: "secret://gh", status: "authorized", message: "ok" });
    const { server } = harness({ oauthOverrides: { startClientCredentials } });

    await callTool(server, "start_oauth_flow", {
      name: "gh-m2m",
      provider: "github",
      grant_type: "client_credentials",
      client_id: "client-123",
      pq_key_exchange: true,
    });

    expect(startClientCredentials).toHaveBeenCalledTimes(1);
    expect(startClientCredentials.mock.calls[0]?.[1].pq_key_exchange).toBe(true);
  });

  it("denies a token without the create scope", async () => {
    const { server, engine, oauthManager } = harness({ scope: ["use", "read"] });

    const result = await callTool(server, "start_oauth_flow", {
      name: "gh-app",
      provider: "github",
      grant_type: "authorization_code",
      client_id: "client-123",
    });

    expect(result.isError).toBe(true);
    expect((result.content[0] as { text: string }).text).toContain("Access denied");
    expect(engine.createOAuthSecret).toHaveBeenCalledTimes(0);
    expect(oauthManager.startDeviceCode).toHaveBeenCalledTimes(0);
  });
});
