import { request as httpRequest } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import { readFileSync } from "node:fs";
import { Server, connect, createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import type { MockInstance } from "vitest";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import type { VaultEngine } from "@harpoc/core";
import { OAuthManager } from "@harpoc/oauth-proxy";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import { startMcpHttpServer } from "./http.js";
import type { McpHttpServer } from "./http.js";
import { startValueCollector } from "./elicitation/value-collector.js";
import type { ValueCollector } from "./elicitation/value-collector.js";
import {
  answerLocalhost,
  expectAbsent,
  expectVaultError,
  isConnectionRefused,
  isIpv6BindUnavailable,
} from "@harpoc/test-utils";
import type { LocalhostResolver } from "@harpoc/test-utils";

// The listener builds its rate limiter and its
// injection guard itself, so both modules are wrapped — every instance is
// recorded, and a case may set the limiter's global tier (default: the
// product's own tiers, so every other case here runs unchanged).
const listenerParts = vi.hoisted(() => ({
  globalLimit: undefined as number | undefined,
  limiters: [] as object[],
  guards: [] as Array<{ readonly totalRedactions: number }>,
}));

vi.mock("./guards/rate-limiter.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./guards/rate-limiter.js")>();
  return {
    ...actual,
    RateLimiter: vi.fn(function RateLimiter() {
      const limiter = new actual.RateLimiter(listenerParts.globalLimit);
      listenerParts.limiters.push(limiter);
      return limiter;
    }),
  };
});

vi.mock("./guards/injection-guard.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./guards/injection-guard.js")>();
  return {
    ...actual,
    InjectionGuard: vi.fn(function InjectionGuard() {
      const guard = new actual.InjectionGuard();
      listenerParts.guards.push(guard);
      return guard;
    }),
  };
});

const TOKEN = "valid.jwt.token";
const MARKER = "zq-foreign-text-marker";

function tokenPayload(scope: string[] = ["use", "list"]): Record<string, unknown> {
  return {
    sub: "agent",
    vault_id: "v",
    scope,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    jti: "jti-1",
    principal_type: "agent",
  };
}

function mockEngine(overrides: Record<string, unknown> = {}): VaultEngine {
  return {
    listSecrets: vi.fn().mockReturnValue([]),
    getSecretInfo: vi.fn().mockResolvedValue({}),
    useSecret: vi.fn().mockResolvedValue({ type: "http", status: 200, body: "" }),
    createSecret: vi
      .fn()
      .mockResolvedValue({ handle: "secret://x", status: "pending", message: "" }),
    rotateSecret: vi.fn().mockResolvedValue(undefined),
    revokeSecret: vi.fn().mockResolvedValue({}),
    resolveSecretId: vi.fn().mockResolvedValue("uuid-123"),
    getState: vi.fn().mockReturnValue("unlocked"),
    queryAudit: vi.fn().mockReturnValue([]),
    verifyToken: vi.fn().mockReturnValue(tokenPayload()),
    auditServerStart: vi.fn(),
    auditScopeRefusal: vi.fn(),
    isTokenRevoked: vi.fn().mockReturnValue(false),
    secretNameTaken: vi.fn().mockResolvedValue(false),
    assertRotateAllowed: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  } as unknown as VaultEngine;
}

const INIT_BODY = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "raw-client", version: "1.0.0" },
  },
};

function rpcHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    ...extra,
  };
}

const MODERN_LIST_BODY = JSON.stringify({
  method: "tools/list",
  jsonrpc: "2.0",
  id: 0,
  params: {
    _meta: {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { name: "modern-raw-client", version: "1.0.0" },
      "io.modelcontextprotocol/clientCapabilities": {},
    },
  },
});

const MODERN_HEADERS = {
  "mcp-method": "tools/list",
  "mcp-protocol-version": "2026-07-28",
};
const JWT_PREFIX = "eyJhbG";
const FORM_POSTED_VALUE = "posted-into-the-loopback-form";
const SHARED_GUARD_BEARER = "Bearer eyJhbGciOiJIUzI1NiJ9.shared-guard.signature";

interface RawResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

/** node:http request that allows forbidden-by-fetch headers (e.g. Host). */
function rawRequest(
  port: number,
  headers: Record<string, string>,
  body: string,
  method = "POST",
  host = "127.0.0.1",
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host, port, path: "/mcp", method, headers }, (res) => {
      let data = "";
      res.on("data", (chunk: Buffer) => (data += chunk.toString("utf8")));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body: data }),
      );
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function connectClient(
  port: number,
  token: string,
): Promise<{ client: Client; transport: StreamableHTTPClientTransport }> {
  const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  const client = new Client({ name: "test-client", version: "1.0.0" });
  await client.connect(transport);
  return { client, transport };
}

describe("startMcpHttpServer", () => {
  let server: McpHttpServer | undefined;
  const clients: Client[] = [];

  afterEach(async () => {
    for (const client of clients.splice(0)) {
      try {
        await client.close();
      } catch {
        // already closed by the test
      }
    }
    await server?.close();
    server = undefined;
  });

  async function start(engine: VaultEngine): Promise<McpHttpServer> {
    server = await startMcpHttpServer({ engine, port: 0 });
    return server;
  }

  it("close() cancels the shared manager's pending OAuth flows", async () => {
    // A device-code poll left running after close() would complete against a
    // destroyed engine (the CLI path cancels in connect.ts; embedders of
    // startMcpHttpServer never exit the process, so close() must).
    const cancelSpy = vi.spyOn(OAuthManager.prototype, "cancelPendingFlows");
    try {
      const started = await start(mockEngine());
      await started.close();
      server = undefined;
      expect(cancelSpy).toHaveBeenCalledTimes(1);
    } finally {
      cancelSpy.mockRestore();
    }
  });

  it("reports the actual bound port and endpoint", async () => {
    const { port, endpoint } = await start(mockEngine());
    expect(port).toBeGreaterThan(0);
    expect(endpoint).toBe("/mcp");
  });

  it("a request that fails past the gates is a 500 and one stderr line in fixed words, never the error's", async () => {
    const { port } = await start(mockEngine());
    const serve = vi
      .spyOn(NodeStreamableHTTPServerTransport.prototype, "handleRequest")
      .mockRejectedValueOnce(new Error(MARKER));
    const write = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    let lines: string[];
    let res: RawResponse;
    try {
      res = await rawRequest(
        port,
        rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
        JSON.stringify(INIT_BODY),
      );
      lines = write.mock.calls.map(([chunk]) => String(chunk));
    } finally {
      write.mockRestore();
      serve.mockRestore();
    }
    for (const line of lines) expectAbsent(line, MARKER, "the stderr line");
    expectAbsent(res.body, MARKER, "the answer");
    expect(lines).toEqual(["[harpoc] MCP HTTP request failed: unexpected failure\n"]);
    expect(res.status).toBe(500);
  });

  it("completes an initialize handshake and lists all 9 tools", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);

    const { client } = await connectClient(port, TOKEN);
    clients.push(client);

    const { tools } = await client.listTools();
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
    expect(engine.verifyToken).toHaveBeenCalledWith(TOKEN);
  });

  it("forwards tool calls to the engine over HTTP", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);

    const { client } = await connectClient(port, TOKEN);
    clients.push(client);

    const result = (await client.callTool({ name: "list_secrets", arguments: {} })) as {
      content: Array<{ type: string; text: string }>;
      isError?: boolean;
    };
    expect(result.isError ?? false).toBe(false);
    expect(engine.listSecrets).toHaveBeenCalledTimes(1);
  });

  it("writes exactly one server.start row at the bind — none per session", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);
    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
    expect(engine.auditServerStart).toHaveBeenCalledWith({
      transport: "http",
      tokenless: false,
      port,
      host: "127.0.0.1",
    });

    const first = await connectClient(port, TOKEN);
    clients.push(first.client);
    const second = await connectClient(port, TOKEN);
    clients.push(second.client);
    expect(engine.auditServerStart).toHaveBeenCalledTimes(1);
  });

  it("fails closed when the listener row cannot be written — the bind is undone", async () => {
    let boundPort = 0;
    const engine = mockEngine({
      auditServerStart: vi.fn().mockImplementation(({ port }: { port: number }) => {
        boundPort = port;
        throw new Error("audit log unwritable");
      }),
    });
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      await expect(startMcpHttpServer({ engine, port: 0 })).rejects.toThrow("audit log unwritable");
      expect(boundPort).toBeGreaterThan(0);
      expect(listen).toHaveBeenCalledTimes(1);
      expect((listen.mock.contexts[0] as Server).listening).toBe(false);
    } finally {
      listen.mockRestore();
    }
  });

  it("stamps the socket peer on the session's caller", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);
    const { client } = await connectClient(port, TOKEN);
    clients.push(client);

    await client.callTool({ name: "list_secrets", arguments: {} });

    expect(engine.listSecrets).toHaveBeenCalledWith(
      undefined,
      expect.objectContaining({
        interface: "mcp-http",
        remote_address: "127.0.0.1",
      }),
    );
  });

  /**
   * A dual-stack listener (`::`) reports an IPv4 client as
   * `::ffff:127.0.0.1`, so the same client would occupy two
   * `audit_log.ip_address` values depending on which address the operator
   * bound. The peer is read out of the session's caller — the only place this
   * server exposes it — and skipped only where the host has no IPv6 stack (the
   * bind refuses EAFNOSUPPORT / EADDRNOTAVAIL) or binds `::` v6-only (the IPv4
   * connect is refused), so the shape cannot arise at all; every other failure
   * is this test's to report.
   */
  it("records a dual-stack IPv4 peer in dotted form", async (ctx) => {
    const engine = mockEngine();
    let started: McpHttpServer;
    try {
      started = await startMcpHttpServer({
        engine,
        port: 0,
        host: "::",
        allowedHosts: ["127.0.0.1"],
      });
    } catch (err) {
      if (!isIpv6BindUnavailable(err)) throw err;
      return ctx.skip();
    }
    server = started;

    let connected: Awaited<ReturnType<typeof connectClient>>;
    try {
      connected = await connectClient(started.port, TOKEN);
    } catch (err) {
      if (!isConnectionRefused(err)) throw err;
      return ctx.skip();
    }
    clients.push(connected.client);

    await connected.client.callTool({ name: "list_secrets", arguments: {} });

    expect(engine.listSecrets).toHaveBeenCalledWith(
      undefined,
      expect.objectContaining({
        interface: "mcp-http",
        remote_address: "127.0.0.1",
      }),
    );
  });

  // The two skips in the dual-stack case are the only skips this file may
  // take, each gated on a named errno from @harpoc/test-utils: a blanket catch
  // would turn a refused audit row, an occupied port or a rejected handshake
  // into a green run with one more skip, and nothing in the tree counts skips.
  it("carries no blanket catch that could downgrade a failure to a skip", () => {
    const text = readFileSync(new URL("./http.test.ts", import.meta.url), "utf8");
    expect(text).not.toMatch(/\.catch\(\(\)\s*=>\s*null\)/);
  });

  it("enforces token scope across the HTTP transport", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);

    const { client } = await connectClient(port, TOKEN);
    clients.push(client);

    const result = (await client.callTool({
      name: "create_secret",
      arguments: { name: "x", type: "api_key" },
    })) as { content: Array<{ text: string }>; isError?: boolean };
    expect(result.isError).toBe(true);
    expect(engine.auditScopeRefusal).toHaveBeenCalledTimes(1);
    expect(engine.auditScopeRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "agent", interface: "mcp-http" }),
      "create_secret",
      "permission",
    );
    expect((result.content[0] as { text: string }).text).toContain("Access denied");
  });

  it("rejects requests without a bearer token with 401", async () => {
    const { port } = await start(mockEngine());

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders(),
      body: JSON.stringify(INIT_BODY),
    });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain("Bearer");
    // The rejection happens at bearer extraction — HTTP has no tokenless mode,
    // so the stdio-only allowTokenless gate is never reachable on this path.
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toContain("Authorization");
    expect(body.error.message).not.toContain("--allow-tokenless");
  });

  it("rejects tokens the engine does not verify with 401", async () => {
    const engine = mockEngine({
      verifyToken: vi.fn().mockImplementation(() => {
        throw VaultError.tokenExpired();
      }),
    });
    const { port } = await start(engine);

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
      body: JSON.stringify(INIT_BODY),
    });
    expect(res.status).toBe(401);
  });

  it("rejects a locked vault with 503", async () => {
    const engine = mockEngine({
      verifyToken: vi.fn().mockImplementation(() => {
        throw VaultError.vaultLocked();
      }),
    });
    const { port } = await start(engine);

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
      body: JSON.stringify(INIT_BODY),
    });
    expect(res.status).toBe(503);
  });

  it("a refusal before a session names its code: 401 and 503 at the token check on every leg, 413 at the body cap; a fixed text stays as it was", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);
    const { client, transport } = await connectClient(port, TOKEN);
    clients.push(client);
    const sessionId = transport.sessionId as string;
    const answer = async (headers: Record<string, string>, body: string) => {
      const res = await rawRequest(port, rpcHeaders(headers), body);
      return {
        status: res.status,
        challenge: res.headers["www-authenticate"],
        body: JSON.parse(res.body) as unknown,
      };
    };
    const bearer = { authorization: `Bearer ${TOKEN}` };
    const refusing = (refusal: VaultError): void => {
      vi.mocked(engine.verifyToken).mockImplementation(() => {
        throw refusal;
      });
    };

    refusing(VaultError.tokenExpired());
    const expired = await answer(bearer, JSON.stringify(INIT_BODY));
    refusing(VaultError.tokenRevoked());
    const revoked = await answer(
      { ...bearer, "mcp-session-id": sessionId },
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    );
    refusing(VaultError.vaultLocked());
    const locked = await answer({ ...bearer, ...MODERN_HEADERS }, MODERN_LIST_BODY);
    vi.mocked(engine.verifyToken).mockReturnValue(tokenPayload() as unknown as VaultApiToken);
    const oversized = await answer(
      bearer,
      JSON.stringify({ ...INIT_BODY, padding: "x".repeat(4 * 1024 * 1024) }),
    );
    const missing = await answer({}, JSON.stringify(INIT_BODY));

    const refusal = (message: string) => ({
      jsonrpc: "2.0",
      error: { code: -32000, message },
      id: null,
    });
    const CHALLENGE = 'Bearer realm="harpoc"';
    expect(expired).toEqual({
      status: 401,
      challenge: CHALLENGE,
      body: refusal("[TOKEN_EXPIRED] Token expired"),
    });
    expect(revoked).toEqual({
      status: 401,
      challenge: CHALLENGE,
      body: refusal("[TOKEN_REVOKED] Token revoked"),
    });
    expect(locked).toEqual({
      status: 503,
      challenge: undefined,
      body: refusal("[VAULT_LOCKED] Vault is locked"),
    });
    expect(oversized).toEqual({
      status: 413,
      challenge: undefined,
      body: refusal("[INVALID_INPUT] Request body too large"),
    });
    expect(missing).toEqual({
      status: 401,
      challenge: CHALLENGE,
      body: refusal("Missing or malformed Authorization: Bearer header"),
    });
  });

  // The modern (2026-07-28) leg has no session, so the four session cases
  // below have no modern twin: each request authorizes itself.
  it("pins the session to the token presented at initialize", async () => {
    const { port } = await start(mockEngine());

    const { client, transport } = await connectClient(port, TOKEN);
    clients.push(client);
    const sessionId = transport.sessionId as string;
    expect(sessionId).toBeDefined();

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({
        authorization: "Bearer some.other.token",
        "mcp-session-id": sessionId,
      }),
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(res.status).toBe(401);
  });

  it("re-verifies the token on every request (expiry mid-session)", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);

    const { client, transport } = await connectClient(port, TOKEN);
    clients.push(client);
    const sessionId = transport.sessionId as string;

    vi.mocked(engine.verifyToken).mockImplementation(() => {
      throw VaultError.tokenExpired();
    });

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}`, "mcp-session-id": sessionId }),
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(res.status).toBe(401);
  });

  it("rejects unknown session IDs with 404", async () => {
    const { port } = await start(mockEngine());

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({
        authorization: `Bearer ${TOKEN}`,
        "mcp-session-id": "00000000-0000-0000-0000-000000000000",
      }),
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(res.status).toBe(404);
  });

  it("rejects non-initialize requests without a session with 400", async () => {
    const { port } = await start(mockEngine());

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(res.status).toBe(400);
  });

  it("rejects invalid JSON bodies with a parse error", async () => {
    const { port } = await start(mockEngine());

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
      body: "{not json",
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: number } };
    expect(body.error.code).toBe(-32700);
  });

  it("rejects an oversized initialize body with 413", async () => {
    const { port } = await start(mockEngine());

    const oversized = JSON.stringify({
      ...INIT_BODY,
      params: { ...INIT_BODY.params, padding: "x".repeat(4 * 1024 * 1024) },
    });
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
      body: oversized,
    });
    expect(res.status).toBe(413);
  });

  it("rejects an oversized body on an established session with 413", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);

    const { client, transport } = await connectClient(port, TOKEN);
    clients.push(client);
    const sessionId = transport.sessionId as string;

    const oversized = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "list_secrets", arguments: { padding: "x".repeat(4 * 1024 * 1024) } },
    });
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}`, "mcp-session-id": sessionId }),
      body: oversized,
    });
    expect(res.status).toBe(413);
    expect(engine.listSecrets).toHaveBeenCalledTimes(0);

    const { tools } = await client.listTools();
    expect(tools).toHaveLength(9);
  });

  it("rejects unknown paths with 404", async () => {
    const { port } = await start(mockEngine());

    const res = await fetch(`http://127.0.0.1:${port}/other`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
      body: JSON.stringify(INIT_BODY),
    });
    expect(res.status).toBe(404);
  });

  it("rejects spoofed Host headers on loopback binds (DNS rebinding)", async () => {
    const { port } = await start(mockEngine());

    const res = await rawRequest(
      port,
      rpcHeaders({ authorization: `Bearer ${TOKEN}`, host: "evil.example.com" }),
      JSON.stringify(INIT_BODY),
    );
    expect(res.status).toBe(403);
  });

  it("refuses a non-loopback bind without an allowed host before anything is bound", async () => {
    const engine = mockEngine();
    await expect(startMcpHttpServer({ engine, port: 0, host: "0.0.0.0" })).rejects.toMatchObject({
      code: ErrorCode.INVALID_INPUT,
    });
    expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("an allowed host admits its name with any port and refuses the rest — ahead of the token gate", async () => {
    server = await startMcpHttpServer({
      engine: mockEngine(),
      port: 0,
      allowedHosts: ["Vault.Example"],
    });
    const { port } = server;

    const ok = await rawRequest(
      port,
      rpcHeaders({
        authorization: `Bearer ${TOKEN}`,
        host: `vault.example:${String(port)}`,
      }),
      JSON.stringify(INIT_BODY),
    );
    expect(ok.status).toBe(200);

    // No token at all: the Host check answers first, so a rebinding probe
    // learns nothing about the token gate.
    const evil = await rawRequest(
      port,
      rpcHeaders({ host: "evil.example:8080" }),
      JSON.stringify(INIT_BODY),
    );
    expect(evil.status).toBe(403);
    expect(evil.body).toContain("Invalid Host header: evil.example");
    expect(evil.body).not.toContain("8080");

    const origin = await rawRequest(
      port,
      rpcHeaders({
        authorization: `Bearer ${TOKEN}`,
        host: "vault.example",
        origin: "http://evil.example",
      }),
      JSON.stringify(INIT_BODY),
    );
    expect(origin.status).toBe(403);
    expect(origin.body).toContain("Invalid Origin header: evil.example");

    // The loopback names stay allowed on a loopback bind, flag or no flag.
    const loopback = await rawRequest(
      port,
      rpcHeaders({
        authorization: `Bearer ${TOKEN}`,
        host: `127.0.0.1:${String(port)}`,
      }),
      JSON.stringify(INIT_BODY),
    );
    expect(loopback.status).toBe(200);
  });

  it("the Host check covers GET and DELETE as well as POST", async () => {
    const { port } = await start(mockEngine());
    for (const method of ["POST", "GET", "DELETE"]) {
      const res = await rawRequest(
        port,
        rpcHeaders({ authorization: `Bearer ${TOKEN}`, host: "evil.example" }),
        method === "POST" ? JSON.stringify(INIT_BODY) : "",
        method,
      );
      expect(res.status, method).toBe(403);
    }
  });

  it("terminates a session on DELETE and rejects subsequent use", async () => {
    const { port } = await start(mockEngine());

    const { client, transport } = await connectClient(port, TOKEN);
    clients.push(client);
    const sessionId = transport.sessionId as string;

    const del = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "DELETE",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}`, "mcp-session-id": sessionId }),
    });
    expect(del.status).toBeLessThan(300);

    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: rpcHeaders({ authorization: `Bearer ${TOKEN}`, "mcp-session-id": sessionId }),
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(res.status).toBe(404);
  });

  it("supports multiple concurrent sessions with distinct tokens", async () => {
    const engine = mockEngine();
    const { port } = await start(engine);

    const a = await connectClient(port, "token.for.alpha");
    const b = await connectClient(port, "token.for.beta");
    clients.push(a.client, b.client);

    const [toolsA, toolsB] = await Promise.all([a.client.listTools(), b.client.listTools()]);
    expect(toolsA.tools).toHaveLength(9);
    expect(toolsB.tools).toHaveLength(9);
    expect(a.transport.sessionId).not.toBe(b.transport.sessionId);
  });

  it("no longer listens after close()", async () => {
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      await start(mockEngine());
      expect(listen).toHaveBeenCalledTimes(1);
      const bound = listen.mock.contexts[0] as Server;
      expect(bound.listening).toBe(true);

      await server?.close();
      server = undefined;

      expect(bound.listening).toBe(false);
    } finally {
      listen.mockRestore();
    }
  });

  it("caps concurrent sessions at 128 and frees the slot when a session closes", async () => {
    const { port } = await start(mockEngine());

    const rawWithHeaders = (
      method: string,
      headers: Record<string, string>,
      body?: string,
    ): Promise<{ status: number; sessionId?: string }> =>
      new Promise((resolve, reject) => {
        const req = httpRequest(
          { host: "127.0.0.1", port, path: "/mcp", method, headers },
          (res) => {
            res.resume();
            res.on("end", () =>
              resolve({
                status: res.statusCode ?? 0,
                sessionId: res.headers["mcp-session-id"] as string | undefined,
              }),
            );
          },
        );
        req.on("error", reject);
        req.end(body);
      });

    const initialize = (): Promise<{ status: number; sessionId?: string }> =>
      rawWithHeaders(
        "POST",
        rpcHeaders({ authorization: `Bearer ${TOKEN}` }),
        JSON.stringify(INIT_BODY),
      );

    const ids: string[] = [];
    for (let i = 0; i < 128; i++) {
      const r = await initialize();
      expect(r.status).toBe(200);
      expect(r.sessionId).toBeTruthy();
      ids.push(r.sessionId as string);
    }

    const overflow = await initialize();
    expect(overflow.status).toBe(429);

    // Terminating one session frees its slot.
    const del = await rawWithHeaders("DELETE", {
      authorization: `Bearer ${TOKEN}`,
      "mcp-session-id": ids[0] as string,
    });
    expect(del.status).toBeLessThan(300);

    const refill = await initialize();
    expect(refill.status).toBe(200);
  }, 30_000);
});

describe("startMcpHttpServer — a refused bind and a failed listener", () => {
  let server: McpHttpServer | undefined;
  let listen: MockInstance<Server["listen"]>;

  beforeEach(() => {
    listen = vi.spyOn(Server.prototype, "listen");
  });

  afterEach(async () => {
    vi.useRealTimers();
    listen.mockRestore();
    await server?.close();
    server = undefined;
  });

  function failNextBind(err: Error): void {
    listen.mockImplementationOnce(function (this: Server) {
      process.nextTick(() => this.emit("error", err));
      return this;
    });
  }

  async function withTakenPort(run: (taken: number) => Promise<void>): Promise<void> {
    const holder = createServer();
    await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", resolve));
    try {
      await run((holder.address() as AddressInfo).port);
    } finally {
      await new Promise<void>((resolve) => holder.close(() => resolve()));
    }
  }

  function acceptError(): Error {
    return Object.assign(new Error("accept ENOBUFS"), { code: "ENOBUFS", syscall: "accept" });
  }

  function boundServer(): Server {
    expect(listen).toHaveBeenCalledTimes(1);
    return listen.mock.contexts[0] as Server;
  }

  it("a refused bind leaves no timer behind", async () => {
    await withTakenPort(async (taken) => {
      vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
      await expect(startMcpHttpServer({ engine: mockEngine(), port: taken })).rejects.toThrow();
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  it("control: a bound listener holds one timer and close() clears it", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const started = await startMcpHttpServer({ engine: mockEngine(), port: 0 });
    server = started;
    expect(vi.getTimerCount()).toBe(1);
    await started.close();
    server = undefined;
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a taken port is INVALID_INPUT naming the address and EADDRINUSE, never node's text, details.errno, and writes no start row", async () => {
    await withTakenPort(async (taken) => {
      const engine = mockEngine();
      const err = await expectVaultError(
        () => startMcpHttpServer({ engine, port: taken }),
        ErrorCode.INVALID_INPUT,
      );
      expectAbsent(err.message, "address already in use");
      expect(err.message).toBe(
        `MCP Streamable HTTP: another process is listening on 127.0.0.1:${String(taken)} (EADDRINUSE)`,
      );
      expect(err.details).toEqual({ errno: "EADDRINUSE" });
      expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
    });
  });

  it("a bind refused EACCES is INVALID_INPUT naming the address and the errno, never node's text, details.errno, and writes no start row", async () => {
    failNextBind(
      Object.assign(new Error("listen EACCES: permission denied 127.0.0.1:4100"), {
        code: "EACCES",
        syscall: "listen",
      }),
    );
    const engine = mockEngine();

    const err = await expectVaultError(
      () => startMcpHttpServer({ engine, port: 4100 }),
      ErrorCode.INVALID_INPUT,
    );
    expectAbsent(err.message, "permission denied");
    expect(err.message).toBe("MCP Streamable HTTP: cannot listen on 127.0.0.1:4100 (EACCES)");
    expect(err.details).toEqual({ errno: "EACCES" });
    expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("a server closed before it listens is INVALID_INPUT naming the address (unknown error), no details, and writes no start row", async () => {
    listen.mockImplementationOnce(function (this: Server) {
      return this.close();
    });
    const engine = mockEngine();

    const err = await expectVaultError(
      () => startMcpHttpServer({ engine, port: 4100 }),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(
      "MCP Streamable HTTP: cannot listen on 127.0.0.1:4100 (unknown error)",
    );
    expect(err.details).toBeUndefined();
    expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("a bind refused with no errno is INVALID_INPUT naming the address (unknown error), never node's text, no details, and writes no start row", async () => {
    failNextBind(new Error("listen failed"));
    const engine = mockEngine();

    const err = await expectVaultError(
      () => startMcpHttpServer({ engine, port: 4100 }),
      ErrorCode.INVALID_INPUT,
    );
    expectAbsent(err.message, "listen failed");
    expect(err.message).toBe(
      "MCP Streamable HTTP: cannot listen on 127.0.0.1:4100 (unknown error)",
    );
    expect(err.details).toBeUndefined();
    expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("a bind refused with a code off the list is INVALID_INPUT naming the address (unknown error), the code nowhere, no details", async () => {
    failNextBind(Object.assign(new Error(MARKER), { code: MARKER, syscall: "listen" }));

    const err = await expectVaultError(
      () => startMcpHttpServer({ engine: mockEngine(), port: 4100 }),
      ErrorCode.INVALID_INPUT,
    );
    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(
      "MCP Streamable HTTP: cannot listen on 127.0.0.1:4100 (unknown error)",
    );
    expect(err.details).toBeUndefined();
    expect(err.cause).toBeUndefined();
  });

  it("a taken port on ::1 is INVALID_INPUT naming the address bracketed ([::1]:4100) and EADDRINUSE", async () => {
    failNextBind(
      Object.assign(new Error("listen EADDRINUSE: address already in use ::1:4100"), {
        code: "EADDRINUSE",
        syscall: "listen",
      }),
    );

    const err = await expectVaultError(
      () => startMcpHttpServer({ engine: mockEngine(), port: 4100, host: "::1" }),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(
      "MCP Streamable HTTP: another process is listening on [::1]:4100 (EADDRINUSE)",
    );
  });

  it("an accept error after the bind is handed to onListenerError once, INTERNAL_ERROR naming the bound address and the errno, never node's text, details.errno", async () => {
    const onListenerError = vi.fn<(err: VaultError) => void>();
    server = await startMcpHttpServer({ engine: mockEngine(), port: 0, onListenerError });

    boundServer().emit("error", acceptError());
    expect(onListenerError).toHaveBeenCalledTimes(1);
    const err = onListenerError.mock.calls[0]?.[0] as VaultError;
    expectAbsent(err.message, "accept ");
    expect(err).toBeInstanceOf(VaultError);
    expect(err.code).toBe(ErrorCode.INTERNAL_ERROR);
    expect(err.message).toBe(
      `MCP Streamable HTTP: the listener on 127.0.0.1:${String(server.port)} failed (ENOBUFS)`,
    );
    expect(err.details).toEqual({ errno: "ENOBUFS" });
  });

  it("a listener error without a code is handed to onListenerError once, INTERNAL_ERROR naming the bound address (unknown error), never node's text, no details", async () => {
    const onListenerError = vi.fn<(err: VaultError) => void>();
    server = await startMcpHttpServer({ engine: mockEngine(), port: 0, onListenerError });

    boundServer().emit("error", new Error("accept failed"));
    expect(onListenerError).toHaveBeenCalledTimes(1);
    const err = onListenerError.mock.calls[0]?.[0] as VaultError;
    expectAbsent(err.message, "accept failed");
    expect(err).toBeInstanceOf(VaultError);
    expect(err.code).toBe(ErrorCode.INTERNAL_ERROR);
    expect(err.message).toBe(
      `MCP Streamable HTTP: the listener on 127.0.0.1:${String(server.port)} failed (unknown error)`,
    );
    expect(err.details).toBeUndefined();
  });

  it("a listener error with a code off the list is handed to onListenerError naming the bound address (unknown error), the code nowhere, no details", async () => {
    const onListenerError = vi.fn<(err: VaultError) => void>();
    server = await startMcpHttpServer({ engine: mockEngine(), port: 0, onListenerError });

    boundServer().emit("error", Object.assign(new Error(MARKER), { code: MARKER }));
    expect(onListenerError).toHaveBeenCalledTimes(1);
    const err = onListenerError.mock.calls[0]?.[0] as VaultError;
    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(
      `MCP Streamable HTTP: the listener on 127.0.0.1:${String(server.port)} failed (unknown error)`,
    );
    expect(err.details).toBeUndefined();
    expect(err.cause).toBeUndefined();
  });

  it("with the bound server's address() throwing after the bind, an accept error's emit throws nothing and onListenerError receives once the message naming the port taken at the bind", async () => {
    const onListenerError = vi.fn<(err: VaultError) => void>();
    server = await startMcpHttpServer({ engine: mockEngine(), port: 0, onListenerError });
    const bound = boundServer();
    bound.address = () => {
      throw Object.assign(new Error("getsockname EBADF"), {
        code: "EBADF",
        syscall: "getsockname",
      });
    };

    expect(() => bound.emit("error", acceptError())).not.toThrow();
    expect(onListenerError).toHaveBeenCalledTimes(1);
    expect((onListenerError.mock.calls[0]?.[0] as VaultError).message).toBe(
      `MCP Streamable HTTP: the listener on 127.0.0.1:${String(server.port)} failed (ENOBUFS)`,
    );
  });

  it("without onListenerError exactly one error listener stays on the bound server, an accept error's emit throws nothing and the listener still accepts", async () => {
    server = await startMcpHttpServer({ engine: mockEngine(), port: 0 });
    const bound = boundServer();

    expect(bound.listenerCount("error")).toBe(1);
    expect(() => bound.emit("error", acceptError())).not.toThrow();
    const res = await rawRequest(server.port, rpcHeaders(), JSON.stringify(INIT_BODY));
    expect(res.status).toBe(401);
  });

  it.each([
    [70000, "70000"],
    [-1, "-1"],
    [1.5, "1.5"],
    [Number.NaN, "NaN"],
  ] as const)(
    "port %s is INVALID_INPUT naming the port, nothing bound, no timer and no start row",
    async (port, printed) => {
      vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
      try {
        const engine = mockEngine();
        const err = await expectVaultError(
          () => startMcpHttpServer({ engine, port }),
          ErrorCode.INVALID_INPUT,
        );
        expect(err.message).toBe(`MCP Streamable HTTP: port ${printed} is not 0-65535`);
        expect(listen).toHaveBeenCalledTimes(0);
        expect(vi.getTimerCount()).toBe(0);
        expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it("ports 0 and 65535 pass the port check: 0 binds and writes its start row, 65535 reaches the bind", async () => {
    const engine = mockEngine();
    server = await startMcpHttpServer({ engine, port: 0 });
    expect(server.port).toBeGreaterThan(0);
    expect(engine.auditServerStart).toHaveBeenCalledWith({
      transport: "http",
      tokenless: false,
      port: server.port,
      host: "127.0.0.1",
    });

    failNextBind(new Error("listen failed"));
    const err = await expectVaultError(
      () => startMcpHttpServer({ engine: mockEngine(), port: 65535 }),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(
      "MCP Streamable HTTP: cannot listen on 127.0.0.1:65535 (unknown error)",
    );
    expect(listen).toHaveBeenCalledTimes(2);
  });
});

describe("startMcpHttpServer on the name localhost", () => {
  const NOT_LOOPBACK = "MCP Streamable HTTP: localhost resolves to an address that is not loopback";
  let listen: MockInstance<Server["listen"]>;
  let resolver: LocalhostResolver | undefined;
  let server: McpHttpServer | undefined;

  beforeEach(() => {
    listen = vi.spyOn(Server.prototype, "listen");
  });

  afterEach(async () => {
    resolver?.restore();
    resolver = undefined;
    listen.mockRestore();
    await server?.close();
    server = undefined;
  });

  async function freePort(): Promise<number> {
    const probe = createServer();
    await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const { port } = probe.address() as AddressInfo;
    await new Promise<void>((resolve) => probe.close(() => resolve()));
    return port;
  }

  function accepts(port: number, host: string): Promise<boolean> {
    return new Promise((resolve) => {
      const probe = connect(port, host);
      probe.setTimeout(2_000, () => probe.destroy());
      probe.on("connect", () => {
        probe.destroy();
        resolve(true);
      });
      probe.on("error", () => resolve(false));
      probe.on("close", () => resolve(false));
    });
  }

  /** The start, a listener that came up kept for the teardown. */
  function starting(options: Parameters<typeof startMcpHttpServer>[0]): Promise<McpHttpServer> {
    return startMcpHttpServer(options).then((started) => {
      server = started;
      return started;
    });
  }

  it.each([
    ["the unspecified address", ["0.0.0.0"]],
    ["an address off loopback beside 127.0.0.1", ["127.0.0.1", "203.0.113.7"]],
    ["a private address beside ::1", ["::1", "10.0.0.1"]],
  ])(
    "a lookup that answers %s is INVALID_INPUT naming the reason, before anything listens and before any row: nothing bound, the port free",
    async (_case, answers) => {
      const port = await freePort();
      listen.mockClear();
      resolver = answerLocalhost(answers);
      const engine = mockEngine();

      const start = starting({ engine, port, host: "localhost" });
      await start.catch(() => undefined);

      expect(listen.mock.contexts.map((bound) => (bound as Server).address())).toEqual([]);
      const err = await expectVaultError(() => start, ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(NOT_LOOPBACK);
      expect(err.details).toBeUndefined();
      expect(listen).toHaveBeenCalledTimes(0);
      expect(await Promise.all([accepts(port, "127.0.0.1"), accepts(port, "::1")])).toEqual([
        false,
        false,
      ]);
      expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
      expect(resolver.promisesLookup.mock.calls).toEqual([["localhost", { all: true }]]);
    },
  );

  it("a lookup that fails is the bind's own refusal, naming localhost, the port and the errno, before anything listens and before any row", async () => {
    resolver = answerLocalhost(
      Object.assign(new Error("getaddrinfo ENOTFOUND localhost"), { code: "ENOTFOUND" }),
    );
    const engine = mockEngine();

    const err = await expectVaultError(
      () => starting({ engine, port: 4100, host: "localhost" }),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toBe("MCP Streamable HTTP: cannot listen on localhost:4100 (ENOTFOUND)");
    expect(err.details).toEqual({ errno: "ENOTFOUND" });
    expect(listen).toHaveBeenCalledTimes(0);
    expect(engine.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it.for([
    [["::1", "127.0.0.1"], "::1"],
    [["127.0.0.1", "::1"], "127.0.0.1"],
  ] as [string[], string][])(
    "a lookup that answers %j binds its first answer, %s, as an address: listen asks the system for no name, the row keeps localhost, and the listener answers (skips where the host cannot bind ::1)",
    async ([answers, address], ctx) => {
      resolver = answerLocalhost(answers);
      const engine = mockEngine();

      let started: McpHttpServer;
      try {
        started = await starting({ engine, port: 0, host: "localhost" });
      } catch (err) {
        if (!isIpv6BindUnavailable(err)) throw err;
        return ctx.skip("the host cannot bind ::1");
      }

      expect(listen).toHaveBeenCalledTimes(1);
      expect(((listen.mock.contexts[0] as Server).address() as AddressInfo).address).toBe(address);
      expect(resolver.promisesLookup.mock.calls).toEqual([["localhost", { all: true }]]);
      expect(resolver.lookup.mock.calls.map(([host]) => host)).toEqual([address]);
      expect(engine.auditServerStart).toHaveBeenCalledWith({
        transport: "http",
        tokenless: false,
        port: started.port,
        host: "localhost",
      });
      const res = await rawRequest(
        started.port,
        rpcHeaders({ host: "localhost" }),
        JSON.stringify(INIT_BODY),
        "POST",
        address,
      );
      expect(res.status).toBe(401);
    },
  );

  it.for([
    ["127.0.0.2", "127.0.0.2", "127.0.0.3"],
    ["::ffff:127.0.0.1", "[::ffff:7f00:1]", "[::ffff:7f00:2]"],
  ] as [string, string, string][])(
    "bound to %s, a request whose Host, and Origin where it has one, is that address as a browser writes it, %s, is served; %s and a foreign name are answered 403 in either (skips where the host cannot bind the address)",
    async ([address, host, other], ctx) => {
      resolver = answerLocalhost([address]);
      const engine = mockEngine();

      let started: McpHttpServer;
      try {
        started = await starting({ engine, port: 0, host: "localhost" });
      } catch (err) {
        if (!isIpv6BindUnavailable(err)) throw err;
        return ctx.skip(`the host cannot bind ${address}`);
      }
      expect(((listen.mock.contexts[0] as Server).address() as AddressInfo).address).toBe(address);

      const own = `${host}:${String(started.port)}`;
      const under = async (headers: Record<string, string>): Promise<number> => {
        const res = await rawRequest(
          started.port,
          rpcHeaders({ authorization: `Bearer ${TOKEN}`, ...headers }),
          JSON.stringify(INIT_BODY),
          "POST",
          address,
        );
        return res.status;
      };
      expect(await under({ host: own })).toBe(200);
      expect(await under({ host: own, origin: `http://${own}` })).toBe(200);
      for (const refused of [`${other}:${String(started.port)}`, "evil.example"]) {
        expect(await under({ host: refused }), refused).toBe(403);
        expect(await under({ host: own, origin: `http://${refused}` }), refused).toBe(403);
      }
    },
  );

  it("a host given as the address 127.0.0.2 gets nothing for the address bound: 403 under it, 200 under the allowed name (skips where the host cannot bind 127.0.0.2)", async (ctx) => {
    let started: McpHttpServer;
    try {
      started = await starting({
        engine: mockEngine(),
        port: 0,
        host: "127.0.0.2",
        allowedHosts: ["vault.example"],
      });
    } catch (err) {
      if (!isIpv6BindUnavailable(err)) throw err;
      return ctx.skip("the host cannot bind 127.0.0.2");
    }

    const statuses: number[] = [];
    for (const host of [`127.0.0.2:${String(started.port)}`, "vault.example"]) {
      const res = await rawRequest(
        started.port,
        rpcHeaders({ authorization: `Bearer ${TOKEN}`, host }),
        JSON.stringify(INIT_BODY),
        "POST",
        "127.0.0.2",
      );
      statuses.push(res.status);
    }
    expect(statuses).toEqual([403, 200]);
  });
});

/**
 * A session left the map only on an explicit `DELETE /mcp` or on shutdown:
 * no idle TTL, and sessions whose pinned token had expired or been revoked were
 * refused per request but never evicted. Clients that die without a DELETE
 * (crash, sleep, network drop) leaked a slot each, and the least-privileged
 * token in the deployment could deliberately consume all of them with cheap
 * initializes and lock out every other principal — `admin` included — until the
 * daemon was restarted.
 */
describe("startMcpHttpServer — session reclamation", () => {
  let server: McpHttpServer | undefined;

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

  /** Runs `fn` with `Date.now()` pinned to `ms`, then restores the real clock. */
  async function atClock<T>(ms: number, fn: () => T | Promise<T>): Promise<T> {
    const clock = vi.spyOn(Date, "now").mockReturnValue(ms);
    try {
      return await fn();
    } finally {
      clock.mockRestore();
    }
  }

  function raw(
    port: number,
    method: string,
    headers: Record<string, string>,
    body?: string,
  ): Promise<{ status: number; sessionId?: string }> {
    return new Promise((resolve, reject) => {
      const req = httpRequest({ host: "127.0.0.1", port, path: "/mcp", method, headers }, (res) => {
        res.resume();
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            sessionId: res.headers["mcp-session-id"] as string | undefined,
          }),
        );
      });
      req.on("error", reject);
      req.end(body);
    });
  }

  const initialize = (
    port: number,
    token = TOKEN,
  ): Promise<{ status: number; sessionId?: string }> =>
    raw(port, "POST", rpcHeaders({ authorization: `Bearer ${token}` }), JSON.stringify(INIT_BODY));

  const ping = (port: number, sessionId: string): Promise<{ status: number }> =>
    raw(
      port,
      "POST",
      rpcHeaders({ authorization: `Bearer ${TOKEN}`, "mcp-session-id": sessionId }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
    );

  it("reclaims a session abandoned without a DELETE — one sweepSessions() call, no sleep", async () => {
    const live = await startMcpHttpServer({
      engine: mockEngine(),
      port: 0,
      sessionLimits: { idleTtlMs: 150, sweepIntervalMs: 600_000 },
    });
    server = live;

    const created = await initialize(live.port);
    expect(created.status).toBe(200);

    await atClock(Date.now() + 1_000, () => live.sweepSessions());

    // The client is gone; the slot must be gone with it.
    const after = await ping(live.port, created.sessionId as string);
    expect(after.status).toBe(404);
  }, 20_000);

  it("keeps a session that is still being used", async () => {
    const live = await startMcpHttpServer({
      engine: mockEngine(),
      port: 0,
      sessionLimits: { idleTtlMs: 1_000, sweepIntervalMs: 600_000 },
    });
    server = live;

    const created = await initialize(live.port);
    const sessionId = created.sessionId as string;

    const pingedAt = Date.now() + 5_000;
    expect((await atClock(pingedAt, () => ping(live.port, sessionId))).status).toBeLessThan(400);
    await atClock(pingedAt + 900, () => live.sweepSessions());

    expect((await ping(live.port, sessionId)).status).toBeLessThan(400);
  }, 20_000);

  it("reclaims a session whose pinned token has expired", async () => {
    const engine = mockEngine({
      verifyToken: vi.fn().mockReturnValue({
        ...tokenPayload(),
        exp: Math.floor(Date.now() / 1000) - 1,
      }),
    });
    server = await startMcpHttpServer({
      engine,
      port: 0,
      sessionLimits: { idleTtlMs: 600_000, sweepIntervalMs: 600_000 },
    });

    const created = await initialize(server.port);
    expect(created.status).toBe(200);

    server.sweepSessions();
    expect((await ping(server.port, created.sessionId as string)).status).toBe(404);
  }, 20_000);

  it("reclaims a session whose pinned token has been revoked", async () => {
    const isTokenRevoked = vi.fn().mockReturnValue(false);
    const engine = mockEngine({ isTokenRevoked });
    server = await startMcpHttpServer({
      engine,
      port: 0,
      sessionLimits: { idleTtlMs: 600_000, sweepIntervalMs: 600_000 },
    });

    const created = await initialize(server.port);
    expect(created.status).toBe(200);

    isTokenRevoked.mockReturnValue(true);
    server.sweepSessions();
    expect((await ping(server.port, created.sessionId as string)).status).toBe(404);
  }, 20_000);

  it("admits a new client by reclaiming the quietest session at capacity", async () => {
    server = await startMcpHttpServer({
      engine: mockEngine(),
      port: 0,
      // No sweep and no idle expiry in play: the admission path itself has to
      // give up the least-recently-used slot.
      sessionLimits: {
        max: 2,
        idleTtlMs: 600_000,
        sweepIntervalMs: 600_000,
        evictionGraceMs: 100,
      },
    });

    const first = await initialize(server.port);
    const second = await initialize(server.port);
    expect(second.status).toBe(200);
    await sleep(150);

    const third = await initialize(server.port);
    expect(third.status).toBe(200);
    // The oldest slot was the one given up.
    expect((await ping(server.port, first.sessionId as string)).status).toBe(404);
    expect((await ping(server.port, third.sessionId as string)).status).toBeLessThan(400);
  }, 20_000);

  it("control: a fleet of busy sessions is refused, not churned", async () => {
    server = await startMcpHttpServer({
      engine: mockEngine(),
      port: 0,
      sessionLimits: {
        max: 2,
        idleTtlMs: 600_000,
        sweepIntervalMs: 600_000,
        evictionGraceMs: 30_000,
      },
    });

    const first = await initialize(server.port);
    const second = await initialize(server.port);

    expect((await initialize(server.port)).status).toBe(429);
    expect((await ping(server.port, first.sessionId as string)).status).toBeLessThan(400);
    expect((await ping(server.port, second.sessionId as string)).status).toBeLessThan(400);
  }, 20_000);
});

// `05-implementation.tex` — "the rate limiter
// and injection guard are shared process-wide rather than per session, so that
// opening a fresh session cannot reset a rate-limit budget". One listener, a
// global tier of one: spent by one 2025-11-25 session, then refused to a fresh
// session and to a 2026-07-28 request on their first call.
describe("startMcpHttpServer — one rate limiter and one injection guard per listener", () => {
  let server: McpHttpServer | undefined;
  const clients: Client[] = [];

  beforeEach(() => {
    listenerParts.limiters.length = 0;
    listenerParts.guards.length = 0;
  });

  afterEach(async () => {
    for (const client of clients.splice(0)) await client.close();
    await server?.close();
    server = undefined;
    listenerParts.globalLimit = undefined;
  });

  async function startListener(engine: VaultEngine, globalLimit?: number): Promise<number> {
    listenerParts.globalLimit = globalLimit;
    server = await startMcpHttpServer({ engine, port: 0 });
    return server.port;
  }

  async function legacyClient(port: number): Promise<Client> {
    const { client } = await connectClient(port, TOKEN);
    clients.push(client);
    return client;
  }

  async function modernClient(port: number): Promise<Client> {
    const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${TOKEN}` } },
    });
    const client = new Client(
      { name: "modern-test-client", version: "1.0.0" },
      { versionNegotiation: { mode: { pin: "2026-07-28" } } },
    );
    await client.connect(transport);
    clients.push(client);
    return client;
  }

  type ToolResult = { isError?: boolean; content: Array<{ type: string; text: string }> };

  async function listSecrets(client: Client): Promise<ToolResult> {
    return (await client.callTool({ name: "list_secrets", arguments: {} })) as ToolResult;
  }

  function expectRateLimited(result: ToolResult): void {
    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain("Global rate limit exceeded");
  }

  it("control: a session's own second call is refused once it spent the global tier of one", async () => {
    const engine = mockEngine();
    const port = await startListener(engine, 1);
    const first = await legacyClient(port);

    expect((await listSecrets(first)).isError ?? false).toBe(false);
    expectRateLimited(await listSecrets(first));
    expect(engine.listSecrets).toHaveBeenCalledTimes(1);
  });

  it("a fresh 2025-11-25 session is refused by the spent global tier on its first call", async () => {
    const engine = mockEngine();
    const port = await startListener(engine, 1);
    const first = await legacyClient(port);
    expect((await listSecrets(first)).isError ?? false).toBe(false);

    const fresh = await legacyClient(port);
    expectRateLimited(await listSecrets(fresh));
    expect(engine.listSecrets).toHaveBeenCalledTimes(1);
    expect(listenerParts.limiters).toHaveLength(1);
  });

  it("a 2026-07-28 request is refused by the spent global tier on its first call", async () => {
    const engine = mockEngine();
    const port = await startListener(engine, 1);
    const first = await legacyClient(port);
    expect((await listSecrets(first)).isError ?? false).toBe(false);

    const modern = await modernClient(port);
    expectRateLimited(await listSecrets(modern));
    expect(engine.listSecrets).toHaveBeenCalledTimes(1);
    expect(listenerParts.limiters).toHaveLength(1);
  });

  it("one injection guard serves every session and modern request: its redaction count accumulates across them", async () => {
    const engine = mockEngine({
      // A fresh result per call: the sanitizer redacts in place.
      useSecret: vi.fn(() =>
        Promise.resolve({
          type: "http",
          status: 200,
          body: SHARED_GUARD_BEARER,
        }),
      ),
    });
    const port = await startListener(engine);
    const action = {
      type: "http",
      method: "GET",
      url: "https://127.0.0.1:8443/guard",
      injection: { type: "bearer" },
    };

    for (const client of [
      await legacyClient(port),
      await legacyClient(port),
      await modernClient(port),
    ]) {
      const result = (await client.callTool({
        name: "use_secret",
        arguments: { handle: "secret://guard-key", action },
      })) as ToolResult;
      expect(result.isError ?? false).toBe(false);
      expectAbsent(result.content[0]?.text, JWT_PREFIX);
      expect(result.content[0]?.text).toContain("[REDACTED]");
    }

    expect(engine.useSecret).toHaveBeenCalledTimes(3);
    expect(listenerParts.guards[0]?.totalRedactions).toBe(3);
    expect(listenerParts.guards).toHaveLength(1);
  });
});

describe("the 2026-07-28 leg (dual-era)", () => {
  let server: McpHttpServer;
  let engine: VaultEngine;

  beforeEach(async () => {
    engine = mockEngine();
    server = await startMcpHttpServer({ engine, port: 0 });
  });

  afterEach(async () => {
    await server.close();
  });

  async function connectModern(
    port: number,
    token: string,
    clientOptions: ConstructorParameters<typeof Client>[1] = {},
  ) {
    const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${token}` } },
    });
    const client = new Client(
      { name: "modern-test-client", version: "1.0.0" },
      { ...clientOptions, versionNegotiation: { mode: { pin: "2026-07-28" } } },
    );
    await client.connect(transport);
    return { client, transport };
  }

  it("serves a pinned modern client beside the session path, with no session id", async () => {
    const { client, transport } = await connectModern(server.port, TOKEN);
    try {
      expect(transport.sessionId).toBeUndefined();
      const tools = await client.listTools();
      expect(tools.tools.map((t) => t.name)).toHaveLength(9);
      const result = (await client.callTool({ name: "list_secrets", arguments: {} })) as {
        isError?: boolean;
      };
      expect(result.isError).toBeUndefined();
    } finally {
      await client.close();
    }
  });

  it("carries the SDK's default cache hints on a modern tools/list result", async () => {
    const { client } = await connectModern(server.port, TOKEN);
    try {
      const result = (await client.listTools()) as { ttlMs?: number; cacheScope?: string };
      expect(result.ttlMs).toBe(0);
      expect(result.cacheScope).toBe("private");
    } finally {
      await client.close();
    }
  });

  it("verifies the bearer on every modern request: a revoked token is refused mid-conversation", async () => {
    const { client } = await connectModern(server.port, TOKEN);
    vi.mocked(engine.verifyToken).mockImplementation(() => {
      throw VaultError.tokenRevoked();
    });
    await expect(client.callTool({ name: "list_secrets", arguments: {} })).rejects.toThrow(
      "Token revoked",
    );
    await client.close().catch(() => undefined);
  });

  it("a per-request server that cannot be built is one stderr line in fixed words, never the error's", async () => {
    vi.mocked(engine.verifyToken)
      .mockReturnValueOnce(tokenPayload() as unknown as VaultApiToken)
      .mockImplementationOnce(() => {
        throw new Error(MARKER);
      });
    const write = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    let lines: string[];
    let res: RawResponse;
    try {
      res = await rawRequest(
        server.port,
        rpcHeaders({ authorization: `Bearer ${TOKEN}`, ...MODERN_HEADERS }),
        MODERN_LIST_BODY,
      );
      lines = write.mock.calls.map(([chunk]) => String(chunk));
    } finally {
      write.mockRestore();
    }
    for (const line of lines) expectAbsent(line, MARKER, "the stderr line");
    expectAbsent(res.body, MARKER, "the answer");
    expect(lines).toEqual(["[harpoc] MCP modern-era request failed: unexpected failure\n"]);
  });

  it("refuses a modern request without a bearer before any handler runs", async () => {
    const res = await rawRequest(server.port, rpcHeaders(MODERN_HEADERS), MODERN_LIST_BODY);
    expect(res.status).toBe(401);
    expect(res.headers["www-authenticate"]).toContain('Bearer realm="harpoc"');
  });

  it("checks the host before the era: a rebinding Host on a modern request is 403", async () => {
    const res = await rawRequest(
      server.port,
      rpcHeaders({ authorization: `Bearer ${TOKEN}`, host: "evil.example", ...MODERN_HEADERS }),
      MODERN_LIST_BODY,
    );
    expect(res.status).toBe(403);
  });

  it("builds the vault server per modern request from that request's token", async () => {
    const otherToken = "second.jwt.token";
    vi.mocked(engine.verifyToken).mockImplementation(
      (token) =>
        (token === otherToken ? tokenPayload(["use"]) : tokenPayload()) as unknown as VaultApiToken,
    );
    const { client } = await connectModern(server.port, TOKEN);
    const { client: other } = await connectModern(server.port, otherToken);
    try {
      const before = vi.mocked(engine.verifyToken).mock.calls.length;
      const first = (await client.callTool({ name: "list_secrets", arguments: {} })) as {
        isError?: boolean;
      };
      const second = (await other.callTool({ name: "list_secrets", arguments: {} })) as {
        isError?: boolean;
        content: Array<{ text: string }>;
      };
      expect(first.isError).toBeUndefined();
      expect(second.isError).toBe(true);
      expect(second.content[0]?.text ?? "").toContain("Access denied");
      expect(vi.mocked(engine.verifyToken).mock.calls).toContainEqual([otherToken]);
      expect(vi.mocked(engine.verifyToken).mock.calls.length - before).toBeGreaterThanOrEqual(4);
    } finally {
      await client.close();
      await other.close();
    }
  });

  it("round-trips a modern create_secret across two per-request servers", async () => {
    vi.mocked(engine.verifyToken).mockReturnValue(
      tokenPayload(["create"]) as unknown as VaultApiToken,
    );
    let captured = "";
    vi.mocked(engine.createSecret).mockImplementation((input) => {
      captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
      return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
    });

    const { client } = await connectModern(server.port, TOKEN, {
      capabilities: { elicitation: { url: {} } },
    });
    client.setRequestHandler("elicitation/create", async (request) => {
      const params = request.params as { mode?: string; url?: string };
      expect(params.mode).toBe("url");
      await fetch(params.url as string);
      await fetch(params.url as string, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "value=posted-into-the-loopback-form",
      });
      return { action: "accept" };
    });

    try {
      const before = vi.mocked(engine.verifyToken).mock.calls.length;
      const result = (await client.callTool({
        name: "create_secret",
        arguments: { name: "api-key", type: "api_key" },
      })) as { content: Array<{ text: string }> };
      expectAbsent(result.content[0]?.text, FORM_POSTED_VALUE);
      const payload = JSON.parse(result.content[0]?.text ?? "{}") as { status: string };

      expect(payload.status).toBe("created");
      expect(captured).toBe(FORM_POSTED_VALUE);
      expect(vi.mocked(engine.verifyToken).mock.calls.length - before).toBeGreaterThanOrEqual(4);
    } finally {
      await client.close();
    }
  });

  it("answers a modern client_credentials start_oauth_flow as not_created, creates nothing and leaves no collector live", async () => {
    vi.mocked(engine.verifyToken).mockReturnValue(
      tokenPayload(["create"]) as unknown as VaultApiToken,
    );
    const createOAuthSecret = vi
      .fn()
      .mockResolvedValue({ handle: "secret://m2m", secretId: "uuid-m2m", flowMark: "mark-1" });
    Object.assign(engine, { createOAuthSecret });
    const exchange = vi
      .spyOn(OAuthManager.prototype, "startClientCredentials")
      .mockRejectedValue(new Error("no token exchange on this leg"));
    const elicited = vi.fn(async () => ({ action: "cancel" as const }));

    const { client } = await connectModern(server.port, TOKEN, {
      capabilities: { elicitation: { url: {} } },
    });
    client.setRequestHandler("elicitation/create", elicited);

    try {
      const result = (await client.callTool({
        name: "start_oauth_flow",
        arguments: {
          name: "m2m",
          provider: "custom",
          grant_type: "client_credentials",
          client_id: "client-123",
          token_endpoint: "https://idp.example.com/oauth/token",
        },
      })) as { isError?: boolean; content: Array<{ text: string }> };

      expect(result.isError).toBeUndefined();
      expect(JSON.parse(result.content[0]?.text ?? "{}")).toEqual({
        status: "not_created",
        message:
          "No out-of-band channel was available to collect the client secret, so nothing was created. Create it with: " +
          "harpoc oauth connect m2m --client-credentials --provider custom --client-id client-123 --token-endpoint https://idp.example.com/oauth/token",
      });
      expect(createOAuthSecret).toHaveBeenCalledTimes(0);
      expect(exchange).toHaveBeenCalledTimes(0);
      expect(elicited).toHaveBeenCalledTimes(0);

      const slots: ValueCollector[] = [];
      try {
        slots.push(
          await startValueCollector({ subject: "a", operation: "create", principal: "jti-1" }),
        );
        slots.push(
          await startValueCollector({ subject: "b", operation: "create", principal: "jti-1" }),
        );
      } finally {
        for (const collector of slots) await collector.close();
      }
      expect(slots).toHaveLength(2);
    } finally {
      exchange.mockRestore();
      await client.close();
    }
  });

  it("the legacy session path is untouched: an initialize still mints a session", async () => {
    const { client, transport } = await connectClient(server.port, TOKEN);
    expect(transport.sessionId).toBeDefined();
    await client.close();
  });

  it("the session id decides before the era: an unknown one on a modern body is 404", async () => {
    const res = await rawRequest(
      server.port,
      rpcHeaders({
        authorization: `Bearer ${TOKEN}`,
        "mcp-session-id": "00000000-0000-0000-0000-000000000000",
        ...MODERN_HEADERS,
      }),
      MODERN_LIST_BODY,
    );
    expect(res.status).toBe(404);
  });

  it("refuses a modern request whose Content-Type is not application/json with 415", async () => {
    const res = await rawRequest(
      server.port,
      rpcHeaders({
        authorization: `Bearer ${TOKEN}`,
        ...MODERN_HEADERS,
        "content-type": "text/plain",
      }),
      MODERN_LIST_BODY,
    );
    expect(res.status).toBe(415);
  });
});
