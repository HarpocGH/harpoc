import { describe, it, expect, vi } from "vitest";
import type { McpServer } from "@modelcontextprotocol/server";
import {
  connectInMemoryClient,
  expectAbsent,
  expectVaultError,
  inMemoryClientFor,
  invokeHandler,
  silenceTokenlessWarning,
  TOKENLESS_WARNING,
} from "@harpoc/test-utils";
import type { VaultEngine } from "@harpoc/core";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { HANDLER_FAILED_TEXT } from "./handler-net.js";
import { createDefaultOAuthManager, createMcpServer, createStdioServerFactory } from "./server.js";

silenceTokenlessWarning();

const REFUSED_LAUNCH_TOKEN_PART = "refused-launch-token";
const MARKER = "zq-foreign-text-marker";
const FAILED = `[INTERNAL_ERROR] ${HANDLER_FAILED_TEXT}`;

async function callTool(server: McpServer, name: string, args: Record<string, unknown>) {
  return (await inMemoryClientFor(server)).callTool(name, args);
}

async function listTools(server: McpServer) {
  return (await inMemoryClientFor(server)).listTools();
}

function mockEngine(overrides: Record<string, unknown> = {}): VaultEngine {
  return {
    listSecrets: vi.fn().mockReturnValue([]),
    getSecretInfo: vi.fn().mockResolvedValue({}),
    useSecret: vi.fn().mockResolvedValue({ status: 200, body: "" }),
    createSecret: vi
      .fn()
      .mockResolvedValue({ handle: "secret://x", status: "pending", message: "" }),
    rotateSecret: vi.fn().mockResolvedValue(undefined),
    revokeSecret: vi.fn().mockResolvedValue(undefined),
    resolveSecretId: vi.fn().mockResolvedValue("uuid-123"),
    getState: vi.fn().mockReturnValue("unlocked"),
    queryAudit: vi.fn().mockReturnValue([]),
    auditServerStart: vi.fn(),
    auditScopeRefusal: vi.fn(),
    isTokenRevoked: vi.fn().mockReturnValue(false),
    verifyToken: vi.fn().mockReturnValue({
      sub: "agent",
      vault_id: "v",
      scope: ["use", "list"],
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
      jti: "jti-1",
      principal_type: "agent",
    }),
    secretNameTaken: vi.fn().mockResolvedValue(false),
    assertRotateAllowed: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  } as unknown as VaultEngine;
}

describe("createMcpServer", () => {
  it("throws TOKEN_REQUIRED without token and without allowTokenless", () => {
    const engine = mockEngine();
    expect(() => createMcpServer({ engine })).toThrow(
      expect.objectContaining({ code: ErrorCode.TOKEN_REQUIRED }),
    );
  });

  it("TOKEN_REQUIRED message names both recovery paths", async () => {
    const engine = mockEngine();
    const err = await expectVaultError(() => createMcpServer({ engine }), ErrorCode.TOKEN_REQUIRED);
    expect(err.message).toContain("harpoc auth token");
    expect(err.message).toContain("HARPOC_TOKEN");
    expect(err.message).toContain("--allow-tokenless");
    expect(err.message).toContain("--token-file <path>");
    expect(err.message).not.toContain("(or --token)");
  });

  it("creates server without token when allowTokenless is set, warning on stderr", () => {
    const engine = mockEngine();
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      const server = createMcpServer({ engine, allowTokenless: true });
      expect(server).toBeDefined();
      const written = stderrSpy.mock.calls.map((c) => String(c[0])).join("");
      expect(written).toBe(TOKENLESS_WARNING);
    } finally {
      stderrSpy.mockRestore();
    }
  });

  it("audits the tokenless waiver exactly once", () => {
    const engine = mockEngine();
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      createMcpServer({ engine, allowTokenless: true, enableTtyPrompt: true });
    } finally {
      stderrSpy.mockRestore();
    }

    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
    expect(engine.auditServerStart).toHaveBeenCalledWith({
      transport: "stdio",
      tokenless: true,
      ttyPrompt: true,
    });
  });

  it("a token-bearing stdio start writes tokenless: false with the subject", () => {
    const engine = mockEngine();
    createMcpServer({
      engine,
      launchToken: "valid.jwt.token",
      enableTtyPrompt: true,
    });

    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
    expect(engine.auditServerStart).toHaveBeenCalledWith({
      transport: "stdio",
      tokenless: false,
      ttyPrompt: true,
      subject: "agent",
    });
  });

  it("a per-session server on the Streamable HTTP transport writes no row — the listener does", () => {
    const engine = mockEngine();
    createMcpServer({
      engine,
      launchToken: "valid.jwt.token",
      accessInterface: "mcp-http",
    });
    expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("fails closed when the token-bearing row cannot be written — no server", () => {
    const engine = mockEngine({
      auditServerStart: vi.fn().mockImplementation(() => {
        throw new Error("audit log unwritable");
      }),
    });
    expect(() => createMcpServer({ engine, launchToken: "valid.jwt.token" })).toThrow(
      "audit log unwritable",
    );
  });

  it("writes a failed server.start row when the token gate refuses", () => {
    const engine = mockEngine();
    expect(() => createMcpServer({ engine })).toThrow(
      expect.objectContaining({ code: ErrorCode.TOKEN_REQUIRED }),
    );

    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
    expect(engine.auditServerStart).toHaveBeenCalledWith({
      transport: "stdio",
      tokenless: false,
      ttyPrompt: false,
      success: false,
      error: ErrorCode.TOKEN_REQUIRED,
    });
  });

  it("fails closed when the waiver cannot be recorded — no warning, no server", () => {
    const engine = mockEngine({
      auditServerStart: vi.fn().mockImplementation(() => {
        throw new Error("audit log unwritable");
      }),
    });
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      expect(() => createMcpServer({ engine, allowTokenless: true })).toThrow(
        "audit log unwritable",
      );
      // Ordering is load-bearing: the row precedes the warning, so a failed
      // write leaves no trace of an unrestricted server having been offered.
      const written = stderrSpy.mock.calls.map((c) => String(c[0])).join("");
      expect(written).not.toContain("WARNING");
    } finally {
      stderrSpy.mockRestore();
    }
  });

  it("emits no warning on the token path", () => {
    const engine = mockEngine();
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      createMcpServer({ engine, launchToken: "valid.jwt.token" });
      const written = stderrSpy.mock.calls.map((c) => String(c[0])).join("");
      expect(written).not.toContain("WARNING");
    } finally {
      stderrSpy.mockRestore();
    }
  });

  it("creates server with valid token", () => {
    const engine = mockEngine();
    const server = createMcpServer({ engine, launchToken: "valid.jwt.token" });
    expect(server).toBeDefined();
    expect(engine.verifyToken).toHaveBeenCalledWith("valid.jwt.token");
  });

  it("throws on expired token", () => {
    const engine = mockEngine({
      verifyToken: vi.fn().mockImplementation(() => {
        throw VaultError.tokenExpired();
      }),
    });

    expect(() => createMcpServer({ engine, launchToken: "expired.jwt" })).toThrow(
      expect.objectContaining({ code: ErrorCode.TOKEN_EXPIRED }),
    );
  });

  it("throws on revoked token", () => {
    const engine = mockEngine({
      verifyToken: vi.fn().mockImplementation(() => {
        throw VaultError.tokenRevoked();
      }),
    });

    expect(() => createMcpServer({ engine, launchToken: "revoked.jwt" })).toThrow(
      expect.objectContaining({ code: ErrorCode.TOKEN_REVOKED }),
    );
  });

  it.each([
    ["an expired", VaultError.tokenExpired()],
    ["a revoked", VaultError.tokenRevoked()],
    ["a forged", new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token signature")],
  ])(
    "%s launch token: the stdio start refuses with its code and one failed server.start row carrying the code alone",
    (_label, refusal) => {
      const launchToken = "header.refused-launch-token.signature";
      const engine = mockEngine({
        verifyToken: vi.fn().mockImplementation(() => {
          throw refusal;
        }),
      });

      expect(() => createMcpServer({ engine, launchToken, enableTtyPrompt: true })).toThrow(
        refusal,
      );

      expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
      expect(engine.auditServerStart).toHaveBeenCalledWith({
        transport: "stdio",
        tokenless: false,
        ttyPrompt: true,
        success: false,
        error: refusal.code,
      });
      const recorded = JSON.stringify(vi.mocked(engine.auditServerStart).mock.calls);
      expectAbsent(recorded, REFUSED_LAUNCH_TOKEN_PART);
    },
  );

  it("a refused token on the Streamable HTTP leg and a locked engine's refusal write no start row", () => {
    const refusing = (refusal: VaultError) =>
      mockEngine({
        verifyToken: vi.fn().mockImplementation(() => {
          throw refusal;
        }),
      });
    const http = refusing(VaultError.tokenExpired());
    expect(() =>
      createMcpServer({ engine: http, launchToken: "expired.jwt", accessInterface: "mcp-http" }),
    ).toThrow(expect.objectContaining({ code: ErrorCode.TOKEN_EXPIRED }));
    const locked = refusing(VaultError.vaultLocked());
    expect(() => createMcpServer({ engine: locked, launchToken: "any.jwt" })).toThrow(
      expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }),
    );

    expect(http.auditServerStart).toHaveBeenCalledTimes(0);
    expect(locked.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("registers all 9 tools", async () => {
    const engine = mockEngine();
    const server = createMcpServer({ engine, allowTokenless: true });

    const tools = await listTools(server);
    expect(tools.map((t) => t.name).sort()).toEqual([
      "check_secret_health",
      "create_secret",
      "get_secret_info",
      "list_secrets",
      "renew_certificate",
      "revoke_secret",
      "rotate_secret",
      "start_oauth_flow",
      "use_secret",
    ]);
  });

  describe("scope enforcement e2e", () => {
    it("rejects create_secret with use-only token", async () => {
      const engine = mockEngine({
        verifyToken: vi.fn().mockReturnValue({
          sub: "agent",
          vault_id: "v",
          scope: ["use", "list"],
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 3600,
          jti: "jti-1",
          principal_type: "agent",
        }),
      });

      const server = createMcpServer({ engine, launchToken: "token" });

      const result = await callTool(server, "create_secret", { name: "x", type: "api_key" });
      expect(result.isError).toBe(true);
      expect(engine.auditScopeRefusal).toHaveBeenCalledTimes(1);
      expect(engine.auditScopeRefusal).toHaveBeenCalledWith(
        expect.objectContaining({ principal_id: "agent", interface: "mcp" }),
        "create_secret",
        "permission",
      );
      expect((result.content[0] as { text: string }).text).toContain("Access denied");
    });

    it("allows list_secrets with list token", async () => {
      const engine = mockEngine({
        verifyToken: vi.fn().mockReturnValue({
          sub: "agent",
          vault_id: "v",
          scope: ["list"],
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 3600,
          jti: "jti-1",
          principal_type: "agent",
        }),
      });

      const server = createMcpServer({ engine, launchToken: "token" });

      const result = await callTool(server, "list_secrets", {});
      expect(result.content).toBeDefined();
    });
  });
});

// The launch token is verified once here, so the running server must
// re-consult revocation — otherwise `harpoc auth revoke` cannot restrain it.
describe("createMcpServer — launch-token revocation wiring", () => {
  it("verifies the launch token once at construction; the revocation lookup waits for the first call", () => {
    const isTokenRevoked = vi.fn().mockReturnValue(false);
    const engine = mockEngine({ isTokenRevoked });
    createMcpServer({ engine, launchToken: "jwt" });
    expect(engine.verifyToken).toHaveBeenCalledExactlyOnceWith("jwt");
    expect(isTokenRevoked).toHaveBeenCalledTimes(0);
  });

  it("a revoked launch token cannot call a tool on the running server", async () => {
    const isTokenRevoked = vi.fn().mockReturnValue(false);
    const engine = mockEngine({ isTokenRevoked });
    const server = createMcpServer({ engine, launchToken: "jwt" });

    const call = () => callTool(server, "list_secrets", {});

    // Before revocation the call succeeds.
    const before = await call();
    expect(before.isError).toBeFalsy();
    expect(engine.listSecrets).toHaveBeenCalled();

    // The operator revokes the token; the very next call must fail.
    isTokenRevoked.mockReturnValue(true);
    const after = await call();
    expect(after.isError).toBe(true);
    expect(after.content[0]?.text).toContain("revoked");
    expect(isTokenRevoked).toHaveBeenCalledWith("jti-1");
  });

  it("negative control: the tokenless server needs no revocation lookup", () => {
    const isTokenRevoked = vi.fn();
    const engine = mockEngine({ isTokenRevoked });
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      createMcpServer({ engine, allowTokenless: true });
    } finally {
      stderrSpy.mockRestore();
    }
    expect(isTokenRevoked).toHaveBeenCalledTimes(0);
  });
});

/** Arguments each tool's schema accepts, so every call reaches its handler and the engine. */
const TOOL_ARGS: Readonly<Record<string, Record<string, unknown>>> = {
  list_secrets: {},
  get_secret_info: { handle: "secret://my-key" },
  use_secret: {
    handle: "secret://my-key",
    action: {
      type: "http",
      method: "GET",
      url: "https://api.example.com/v1/me",
      injection: { type: "bearer" },
    },
  },
  create_secret: { name: "new-key", type: "api_key" },
  rotate_secret: { handle: "secret://my-key" },
  revoke_secret: { handle: "secret://my-key" },
  check_secret_health: {},
  start_oauth_flow: { name: "gh", provider: "github", grant_type: "device_code", client_id: "cid" },
  renew_certificate: { handle: "secret://my-key" },
};

/** An engine whose every member throws a plain Error with the marker; the tokenless start row alone is written. */
function throwingEngine(): VaultEngine {
  return new Proxy(
    {},
    {
      get: (_target, member) =>
        member === "auditServerStart"
          ? () => undefined
          : () => {
              throw new Error(MARKER);
            },
    },
  ) as VaultEngine;
}

describe("createMcpServer — the handler net", () => {
  it("every listed tool, resource and template answers the net's fixed text when the engine throws a plain Error, never its words", async () => {
    const warning = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    let listing: McpServer;
    let failing: McpServer;
    try {
      listing = createMcpServer({ engine: mockEngine(), allowTokenless: true });
      failing = createMcpServer({ engine: throwingEngine(), allowTokenless: true });
    } finally {
      warning.mockRestore();
    }
    const lister = await connectInMemoryClient(listing);
    const client = await connectInMemoryClient(failing);
    try {
      const tools = (await lister.listTools()).map((tool) => tool.name);
      const reads = [
        ...(await lister.client.listResources()).resources.map((resource) => resource.uri),
        ...(await lister.client.listResourceTemplates()).resourceTemplates.map((template) =>
          template.uriTemplate.replace(/\{[^}]+\}/g, "my-key"),
        ),
      ];
      expect(tools.length).toBeGreaterThan(0);
      expect(reads.length).toBeGreaterThan(0);

      const toolAnswers: Array<{ tool: string; isError?: boolean; text: string }> = [];
      for (const tool of tools) {
        const result = await client.callTool(tool, TOOL_ARGS[tool] ?? {});
        toolAnswers.push({
          tool,
          isError: result.isError,
          text: (result.content[0] as { text: string }).text,
        });
      }
      const readAnswers: Array<{ uri: string; message: string }> = [];
      for (const uri of reads) {
        let thrown: unknown;
        try {
          await client.readResource(uri);
        } catch (err) {
          thrown = err;
        }
        readAnswers.push({ uri, message: (thrown as Error).message });
      }
      let listRefusal: unknown;
      try {
        await invokeHandler(failing, "resources/list", {});
      } catch (err) {
        listRefusal = err;
      }
      for (const answer of toolAnswers) expectAbsent(answer.text, MARKER, answer.tool);
      for (const answer of readAnswers) expectAbsent(answer.message, MARKER, answer.uri);
      expectAbsent((listRefusal as Error).message, MARKER, "resources/list");
      expect(toolAnswers).toEqual(tools.map((tool) => ({ tool, isError: true, text: FAILED })));
      expect(readAnswers).toEqual(reads.map((uri) => ({ uri, message: FAILED })));
      expect(listRefusal).toMatchObject({ code: -32603, message: FAILED });
    } finally {
      await lister.close();
      await client.close();
    }
  });

  const CODED: Array<{ tool: string; member: keyof VaultEngine; refusal: VaultError }> = [
    { tool: "list_secrets", member: "listSecrets", refusal: VaultError.vaultLocked() },
    {
      tool: "get_secret_info",
      member: "getSecretInfo",
      refusal: VaultError.secretNotFound("secret://my-key"),
    },
    {
      tool: "use_secret",
      member: "useSecret",
      refusal: new VaultError(
        ErrorCode.URL_NOT_ALLOWED,
        "URL not in secret allowlist: https://api.example.com/v1/me",
      ),
    },
    {
      tool: "revoke_secret",
      member: "revokeSecret",
      refusal: VaultError.accessDenied("Token lacks permission: admin"),
    },
    {
      tool: "rotate_secret",
      member: "assertRotateAllowed",
      refusal: new VaultError(ErrorCode.SECRET_REVOKED, "Secret secret://my-key is revoked"),
    },
  ];

  it.each(CODED)(
    "$tool: the engine's $refusal.code reads [<CODE>] <message>, the bracketed word the error's own code",
    async ({ tool, member, refusal }) => {
      const engine = mockEngine({
        [member]: vi.fn(() => {
          throw refusal;
        }),
      });
      const client = await connectInMemoryClient(createMcpServer({ engine, allowTokenless: true }));
      try {
        const result = await client.callTool(tool, TOOL_ARGS[tool] ?? {});
        const text = (result.content[0] as { text: string }).text;
        expect(result.isError).toBe(true);
        expect(/^\[([A-Z_]+)\] /.exec(text)?.[1]).toBe(refusal.code);
        expect(text).toBe(`[${refusal.code}] ${refusal.message}`);
        expect(engine[member]).toHaveBeenCalledTimes(1);
      } finally {
        await client.close();
      }
    },
  );

  it("the default OAuth manager's background-flow line holds fixed words, never the error's own text", () => {
    const manager = createDefaultOAuthManager(mockEngine()) as unknown as {
      onBackgroundFlowError?: (secretId: string, err: unknown) => void;
    };
    const write = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      manager.onBackgroundFlowError?.("uuid-gh", new Error(MARKER));
      const [line] = write.mock.calls.map(([chunk]) => chunk);
      expectAbsent(line, MARKER, "the line");
      expect(write.mock.calls).toEqual([
        ["[harpoc] OAuth background flow failed (uuid-gh): the flow failed unexpectedly\n"],
      ]);
    } finally {
      write.mockRestore();
    }
  });
});

describe("createStdioServerFactory", () => {
  it("createStdioServerFactory gates once and builds a fresh instance per call", () => {
    const engine = mockEngine();
    const factory = createStdioServerFactory({
      engine,
      launchToken: "valid.jwt.token",
      enableTtyPrompt: true,
    });
    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
    const first = factory();
    const second = factory();
    expect(first).not.toBe(second);
    expect(engine.verifyToken).toHaveBeenCalledTimes(1);
    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
  });

  it("createStdioServerFactory refuses at creation, not at the first call, and writes the failed row once", () => {
    const engine = mockEngine();
    expect(() => createStdioServerFactory({ engine })).toThrow(
      expect.objectContaining({ code: ErrorCode.TOKEN_REQUIRED }),
    );
    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
    expect(engine.auditServerStart).toHaveBeenCalledWith(
      expect.objectContaining({ success: false, error: ErrorCode.TOKEN_REQUIRED }),
    );
  });
});
