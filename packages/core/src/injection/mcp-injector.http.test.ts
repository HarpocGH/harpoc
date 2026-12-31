import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { NodeStreamableHTTPServerTransport, toNodeHandler } from "@modelcontextprotocol/node";
import type {
  InjectionPolicy,
  McpAction,
  McpProtocolRevision,
  McpServerConfig,
} from "@harpoc/shared";
import { ErrorCode, VaultError, vaultText } from "@harpoc/shared";
import type { AuditLogger, AuditLogOptions } from "../audit/audit-logger.js";

// Partial mock: hostnames under *.pinned.test validate successfully and pin to
// the loopback downstream server; everything else uses the real validator. The
// .test TLD never resolves in real DNS — a request to these hosts can only
// succeed if the pinned dispatcher drives the connection.
vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return {
    ...actual,
    validateUrl: vi.fn(async (urlStr: string) => {
      const url = new URL(urlStr);
      if (url.hostname.endsWith(".pinned.test")) {
        return { url, resolvedAddresses: ["127.0.0.1"] };
      }
      return actual.validateUrl(urlStr);
    }),
  };
});

import { McpInjector } from "./mcp-injector.js";
import { McpConnectionRegistry } from "./mcp-registry.js";
import { expectVaultError } from "@harpoc/test-utils";

const SECRET = "sk-mcp-http-secret-0123456789";

const POLICY: InjectionPolicy = {
  url_allowlist: [],
  command_allowlist: [],
  env_allowlist: [],
  host_allowlist: [],
  response_mode: "filtered",
  response_header_allowlist: [],
  network_isolation: false,
  fs_isolation: false,
  smtp_recipient_allowlist: [],
  imap_read_only: false,
  strict_tree_exit: false,
  proxy: false,
  ssh_agent_socket: false,
  local_dirs: [],
  ssh_bootstrap: null,
  render: { entries: [], approvals: [] },
  kept_response_headers: [],
  proxy_path_prefix: null,
  pq_key_exchange: false,
};

function captureLogger(): { log: ReturnType<typeof vi.fn>; logger: AuditLogger } {
  const log = vi.fn();
  return { log, logger: { log } as unknown as AuditLogger };
}

function mcpAction(tool: string): McpAction {
  return { type: "mcp", server: "http-mcp", tool };
}

function httpConfig(url: string, protocol: McpProtocolRevision = "2025-11-25"): McpServerConfig {
  return { server_name: "http-mcp", transport: "http", protocol, url };
}

function policyFor(url: string): InjectionPolicy {
  const target = new URL(url);
  return {
    ...POLICY,
    url_allowlist: [`${target.protocol}//${target.host}/*`],
  };
}

function run(injector: McpInjector, config: McpServerConfig, tool = "echo") {
  return injector.executeWithSecret(
    mcpAction(tool),
    new Uint8Array(Buffer.from(SECRET, "utf8")),
    policyFor(config.url as string),
    config,
    "secret-http-1",
  );
}

describe("MCP Streamable HTTP DNS-rebinding pinning", () => {
  let httpServer: Server;
  let port: number;
  let registry: McpConnectionRegistry;
  const seenHosts: (string | undefined)[] = [];

  beforeEach(async () => {
    seenHosts.length = 0;
    const downstream = new McpServer({ name: "pinned-downstream", version: "1.0.0" });
    downstream.registerTool("echo", { description: "Echo a fixed marker" }, async () => ({
      content: [{ type: "text" as const, text: "pinned-ok" }],
    }));
    const transport = new NodeStreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });
    await downstream.connect(transport);

    httpServer = createServer((req, res) => {
      seenHosts.push(req.headers.host);
      void transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    port = (httpServer.address() as AddressInfo).port;
    registry = new McpConnectionRegistry(null);
  });

  afterEach(async () => {
    await registry.closeAll();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  });

  it("connects through the pinned address while preserving the logical hostname", async () => {
    const injector = new McpInjector(null, registry);
    const result = await run(injector, httpConfig(`http://mcp.pinned.test:${port}/mcp`));

    expect(JSON.stringify(result.content)).toContain("pinned-ok");
    expect(seenHosts.length).toBeGreaterThan(0);
    expect(seenHosts.every((h) => h === `mcp.pinned.test:${port}`)).toBe(true);
  });

  it("hands on the client's words where the legacy-only downstream does not offer the pinned revision", async () => {
    const injector = new McpInjector(null, registry);
    const err = await expectVaultError(
      () => run(injector, httpConfig(`http://mcp.pinned.test:${port}/mcp`, "2026-07-28")),
      ErrorCode.MCP_CONNECT_FAILED,
    );

    expect(err.message).toContain("did not offer pinned protocol version 2026-07-28");
  });

  it("audits the refused pin as a failed secret.use row", async () => {
    const { log, logger } = captureLogger();
    const injector = new McpInjector(logger, registry);
    await expectVaultError(
      () => run(injector, httpConfig(`http://mcp.pinned.test:${port}/mcp`, "2026-07-28")),
      ErrorCode.MCP_CONNECT_FAILED,
    );

    const logged = log.mock.calls.map((c) => c[0] as AuditLogOptions);
    expect(logged).toHaveLength(1);
    expect(logged[0]?.eventType).toBe("secret.use");
    expect(logged[0]?.success).toBe(false);
    expect(logged[0]?.detail).toMatchObject({
      context: "mcp",
      transport: "http",
      error: ErrorCode.MCP_CONNECT_FAILED,
    });
  });

  /**
   * The allowlist denial cases elsewhere all start cold, so a
   * check moved into `establish()` would keep an already-connected downstream
   * endpoint reachable after it left the allowlist. Here the first call really
   * does leave a live session in the registry.
   */
  it("re-checks the URL allowlist on a live session", async () => {
    const injector = new McpInjector(null, registry);
    const config = httpConfig(`http://mcp.pinned.test:${port}/mcp`);

    await run(injector, config);
    expect(registry.get("secret-http-1")).toBeDefined();

    await expect(
      injector.executeWithSecret(
        mcpAction("echo"),
        new Uint8Array(Buffer.from(SECRET, "utf8")),
        { ...POLICY, url_allowlist: ["https://elsewhere.example.com/*"] },
        config,
        "secret-http-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });

    // Control: with the endpoint allowlisted again the same session serves.
    const after = await run(injector, config);
    expect(JSON.stringify(after.content)).toContain("pinned-ok");
  });
});

describe("MCP Streamable HTTP redirect refusal", () => {
  let redirectServer: Server;
  let victimServer: Server;
  let redirectPort: number;
  let victimHits: number;
  let registry: McpConnectionRegistry;

  beforeEach(async () => {
    victimHits = 0;
    victimServer = createServer((_req, res) => {
      victimHits++;
      res.end("{}");
    });
    await new Promise<void>((resolve) => victimServer.listen(0, "127.0.0.1", resolve));
    const victimPort = (victimServer.address() as AddressInfo).port;

    redirectServer = createServer((_req, res) => {
      res.writeHead(307, { location: `http://127.0.0.1:${victimPort}/mcp` });
      res.end();
    });
    await new Promise<void>((resolve) => redirectServer.listen(0, "127.0.0.1", resolve));
    redirectPort = (redirectServer.address() as AddressInfo).port;
    registry = new McpConnectionRegistry(null);
  });

  afterEach(async () => {
    await registry.closeAll();
    await new Promise<void>((resolve) => redirectServer.close(() => resolve()));
    await new Promise<void>((resolve) => victimServer.close(() => resolve()));
  });

  it.each<McpProtocolRevision>(["2025-11-25", "2026-07-28"])(
    "protocol %s: refuses a downstream redirect and never contacts its target",
    async (protocol) => {
      const injector = new McpInjector(null, registry);
      await expect(
        run(injector, httpConfig(`http://127.0.0.1:${redirectPort}/mcp`, protocol)),
      ).rejects.toMatchObject({ code: ErrorCode.REDIRECT_POLICY_VIOLATION });
      expect(victimHits).toBe(0);
    },
  );
});

describe("MCP Streamable HTTP failed connect: the vault's refusal among its causes", () => {
  function causedBy(refusal: unknown, causes: number): unknown {
    let err = refusal;
    for (let depth = 0; depth < causes; depth += 1) {
      err = new Error("wrapped", { cause: err });
    }
    return err;
  }

  function failing(failure: unknown) {
    const { log, logger } = captureLogger();
    const registry = {
      acquire: () => Promise.reject(failure as Error),
    } as unknown as McpConnectionRegistry;
    return {
      use: () =>
        run(
          new McpInjector(logger, registry),
          httpConfig("http://mcp.pinned.test/mcp", "2026-07-28"),
        ),
      errors: () => log.mock.calls.map((c) => (c[0] as AuditLogOptions).detail?.["error"]),
    };
  }

  function redirected(): VaultError {
    return new VaultError(ErrorCode.REDIRECT_POLICY_VIOLATION, vaultText`redirected`);
  }

  it.each([1, 2, 3])("%i down: it keeps its code, its row that code", async (causes) => {
    const refusal = redirected();
    const { use, errors } = failing(causedBy(refusal, causes));

    expect(await expectVaultError(use, ErrorCode.REDIRECT_POLICY_VIOLATION)).toBe(refusal);
    expect(errors()).toEqual([ErrorCode.REDIRECT_POLICY_VIOLATION]);
  });

  it("the search ends behind the third cause", async () => {
    const { use, errors } = failing(causedBy(redirected(), 4));

    await expectVaultError(use, ErrorCode.MCP_CONNECT_FAILED);
    expect(errors()).toEqual([ErrorCode.MCP_CONNECT_FAILED]);
  });

  it("the search ends in a chain that closes on itself", async () => {
    let reads = 0;
    const circular = Object.defineProperty(new Error("round"), "cause", {
      get() {
        reads += 1;
        if (reads > 100) throw new Error("the search went on");
        return circular;
      },
    });
    const { use, errors } = failing(circular);

    await expectVaultError(use, ErrorCode.MCP_CONNECT_FAILED);
    expect(errors()).toEqual([ErrorCode.MCP_CONNECT_FAILED]);
  });

  it("another's error that carries a code of the vault's is no refusal", async () => {
    const foreign = Object.assign(new Error("remote said"), { code: ErrorCode.SSRF_BLOCKED });
    const { use, errors } = failing(causedBy(foreign, 1));

    await expectVaultError(use, ErrorCode.MCP_CONNECT_FAILED);
    expect(errors()).toEqual([ErrorCode.MCP_CONNECT_FAILED]);
  });
});

describe("MCP downstream protocol revision", () => {
  let httpServer: Server;
  let port: number;
  let registry: McpConnectionRegistry;

  beforeEach(async () => {
    const handler = createMcpHandler(
      () => {
        const downstream = new McpServer({ name: "modern-downstream", version: "1.0.0" });
        downstream.registerTool("echo", { description: "Echo" }, async () => ({
          content: [{ type: "text" as const, text: "modern-ok" }],
        }));
        return downstream;
      },
      { legacy: "reject" },
    );
    const nodeHandler = toNodeHandler(handler);

    httpServer = createServer((req, res) => {
      nodeHandler(req, res).catch(() => res.destroy());
    });
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    port = (httpServer.address() as AddressInfo).port;
    registry = new McpConnectionRegistry(null);
  });

  afterEach(async () => {
    await registry.closeAll();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  });

  it("pins the configured modern revision on the downstream client", async () => {
    const injector = new McpInjector(null, registry);
    const result = await run(injector, httpConfig(`http://127.0.0.1:${port}/mcp`, "2026-07-28"));

    expect(JSON.stringify(result.content)).toContain("modern-ok");
  });

  it("never negotiates: a legacy pin is refused by the modern-only downstream", async () => {
    const injector = new McpInjector(null, registry);
    await expectVaultError(
      () => run(injector, httpConfig(`http://127.0.0.1:${port}/mcp`, "2025-11-25")),
      ErrorCode.MCP_CONNECT_FAILED,
    );
  });
});
