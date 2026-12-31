import { randomBytes, randomUUID } from "node:crypto";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { json } from "node:stream/consumers";
import { createSecureContext, getCACertificates, setDefaultCACertificates } from "node:tls";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { NodeStreamableHTTPServerTransport, toNodeHandler } from "@modelcontextprotocol/node";
import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
import type { InjectionPolicy, McpProtocolRevision, McpResult } from "@harpoc/shared";
import { AuditEventType, ErrorCode, VaultError, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError, onKeyExchange, pqPeerOptions, pqPeerRows } from "@harpoc/test-utils";
import type { PqPeer } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { makeApiKey, registryOf, secretUseRows } from "../__fixtures__/engine-seams.js";
import { deferred, quiet } from "../__fixtures__/render-suite.js";
import type { AuditLogger, AuditLogOptions } from "../audit/audit-logger.js";
import { VaultEngine } from "../vault-engine.js";
import {
  POLICY,
  STDIO_CONFIG,
  mcpAction,
  mcpTestServer,
  notingCalls,
  payloadPidOf,
  recordingLogger,
  secretBytes,
} from "./__fixtures__/mcp-downstream.js";
import { untilGone } from "./__fixtures__/spawn-children.js";
import { McpInjector } from "./mcp-injector.js";
import { McpConnectionRegistry } from "./mcp-registry.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
const pem = (name: string): string => readFileSync(join(CERTS, name), "utf8");
const TRUSTED = { cert: pem("second-ca-cert.pem"), key: pem("second-ca-key.pem") };
const UNTRUSTED = { cert: pem("rsa-cert.pem"), key: pem("rsa-key.pem") };

const HANDLE = "secret://k";
const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };
const REFUSED_TEXT = VaultError.pqKeyExchangeRequired("refused").message;
const NODE_TEXT = VaultError.pqKeyExchangeRequired("node").message;
const CONTEXT_TEXT = VaultError.pqKeyExchangeRequired("context").message;

// The context takes no CA of its own, so the peer's certificate stands in the default store.
const store = getCACertificates("default");
beforeAll(() => setDefaultCACertificates([...store, TRUSTED.cert]));
afterAll(() => setDefaultCACertificates(store));

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.restoreAllMocks();
  vi.mocked(createSecureContext).mockReset();
});

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}

interface McpPeer {
  url: string;
  /** Requests that arrived. */
  requests: number;
  /** Connections whose key exchange the server agreed to. */
  agreed: number;
  /** TCP connections accepted. */
  dials: number;
  /** Sessions initialized (`2025-11-25`) and probes of a new client (`2026-07-28`). */
  connections: number;
  /** Tool calls that arrived. */
  calls: number;
  /** Its TCP connections that are open. */
  open: Set<Socket>;
  /** Asked for each request before it is served; `true` where it has dealt with it. */
  intercept?: (req: IncomingMessage, res: ServerResponse) => boolean | Promise<boolean>;
  /** Takes the peer's options for every handshake from now on. */
  become(peer: PqPeer): void;
  /** Ends its connections that hold no request, or all of them. */
  drop(which: "idle" | "all"): void;
  close(): Promise<void>;
}

function downstream(): McpServer {
  const server = new McpServer({ name: "pq-downstream", version: "1.0.0" });
  server.registerTool("echo", { description: "Echo" }, () => ({
    content: [{ type: "text" as const, text: "pong" }],
  }));
  return server;
}

/** A downstream MCP server over TLS that speaks both revisions, each session on a transport of its own. */
async function startMcpPeer(peer: PqPeer, pair = TRUSTED): Promise<McpPeer> {
  const sessions = new Map<string, NodeStreamableHTTPServerTransport>();
  const modern = toNodeHandler(createMcpHandler(downstream, { legacy: "reject" }));

  const serve = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    state.requests += 1;
    if (await state.intercept?.(req, res)) return;
    const body = req.method === "POST" ? ((await json(req)) as { method?: string }) : undefined;
    if (body?.method === "tools/call") state.calls += 1;
    const method = req.headers["mcp-method"];
    if (method !== undefined) {
      if (method === "server/discover") state.connections += 1;
      await modern(req, res, body);
      return;
    }
    const known = sessions.get(String(req.headers["mcp-session-id"]));
    if (known !== undefined) {
      await known.handleRequest(req, res, body);
      return;
    }
    state.connections += 1;
    const id = randomUUID();
    const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: () => id });
    sessions.set(id, transport);
    await downstream().connect(transport);
    await transport.handleRequest(req, res, body);
  };

  const server = createServer({ ...pair, ...pqPeerOptions(peer) }, (req, res) => {
    serve(req, res).catch(() => res.destroy());
  });
  const state: McpPeer = {
    url: "",
    requests: 0,
    agreed: 0,
    dials: 0,
    connections: 0,
    calls: 0,
    open: new Set(),
    become: (next) => server.setSecureContext({ ...pair, ...pqPeerOptions(next) }),
    drop: (which) =>
      which === "idle" ? server.closeIdleConnections() : server.closeAllConnections(),
    close: async () => {
      for (const transport of sessions.values()) await transport.close();
      for (const socket of state.open) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
  onKeyExchange(server, () => (state.agreed += 1));
  server.on("connection", (socket: Socket) => {
    state.dials += 1;
    state.open.add(socket);
    socket.on("error", () => undefined);
    socket.on("close", () => state.open.delete(socket));
  });
  state.url = `https://127.0.0.1:${await listen(server)}/mcp`;
  return state;
}

/** A peer the row ends. */
async function mcpPeer(peer: PqPeer, pair = TRUSTED): Promise<McpPeer> {
  const server = await startMcpPeer(peer, pair);
  closers.push(server.close);
  return server;
}

/** The client's socket of each connection undici makes, until the row ends. */
function clientSockets(): Socket[] {
  const sockets: Socket[] = [];
  const onConnected = (message: unknown): void => {
    sockets.push((message as { socket: Socket }).socket);
  };
  subscribe("undici:client:connected", onConnected);
  closers.push(() => Promise.resolve(unsubscribe("undici:client:connected", onConnected)));
  return sockets;
}

/** The url of a server that resets each connection at its client's hello. */
async function resettingUrl(): Promise<string> {
  const server = createTcpServer((socket) => {
    socket.on("error", () => undefined);
    socket.once("data", () => socket.resetAndDestroy());
  });
  closers.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return `https://127.0.0.1:${await listen(server)}/mcp`;
}

// node's TLS server has no way to send an alert of its choice, so the client's socket is given its error.
const alert40 = (): Error =>
  Object.assign(
    new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40"),
    { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
  );

const allowing = (url: string): string => `${new URL(url).origin}/*`;

// Of the engine's own uses its guard refuses such a call before the decrypt: vault-engine.pq-context.test.ts.
it("a stdio call under the field, the injector used without the engine, is refused behind the command's allowlist: one failed row, no child, where the same call without the field is served", async () => {
  const { logger, rows } = recordingLogger();
  const registry = new McpConnectionRegistry(logger);
  closers.push(() => registry.closeAll());
  const injector = new McpInjector(logger, registry);
  const use = (policy: Partial<InjectionPolicy>): Promise<McpResult> =>
    injector.executeWithSecret(
      mcpAction("pid"),
      secretBytes(),
      { ...POLICY, ...policy },
      STDIO_CONFIG,
      "s1",
    );

  const refusal = await expectVaultError(
    () => use({ pq_key_exchange: true }),
    ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
  );
  expect(refusal.message).toBe(CONTEXT_TEXT);
  await expectVaultError(
    () => use({ pq_key_exchange: true, command_allowlist: [] }),
    ErrorCode.COMMAND_NOT_ALLOWED,
  );
  expect(registry.get("s1")).toBeUndefined();
  expect(rows).toEqual(
    [ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, ErrorCode.COMMAND_NOT_ALLOWED].map((error) => ({
      eventType: AuditEventType.SECRET_USE,
      secretId: "s1",
      detail: { context: "mcp", server: "test-mcp", transport: "stdio", tool: "pid", error },
      success: false,
    })),
  );

  rows.length = 0;
  payloadPidOf(await use({}));
  expect(rows.map((row) => row.eventType)).toEqual(["mcp.spawn", "secret.use"]);
});

describe.each<McpProtocolRevision>(["2025-11-25", "2026-07-28"])("protocol %s", (protocol) => {
  describe("McpInjector under pq_key_exchange", () => {
    interface Direct {
      registry: McpConnectionRegistry;
      rows: AuditLogOptions[];
      use(url: string): Promise<McpResult>;
    }

    /** An injector on a registry the row ends, with the rows it writes. */
    function direct(): Direct {
      const rows: AuditLogOptions[] = [];
      const logger = { log: (row: AuditLogOptions) => rows.push(row) } as unknown as AuditLogger;
      const registry = new McpConnectionRegistry(logger);
      closers.push(() => registry.closeAll());
      const injector = new McpInjector(logger, registry);
      return {
        registry,
        rows,
        use: (url) =>
          injector.executeWithSecret(
            { type: "mcp", server: "docs", tool: "echo" },
            new TextEncoder().encode("tok"),
            injectionPolicyInputSchema.parse({
              url_allowlist: [allowing(url)],
              pq_key_exchange: true,
            }),
            { server_name: "docs", transport: "http", protocol, url },
            "s1",
          ),
      };
    }

    pqPeerRows({
      start: (peer) => startMcpPeer(peer),
      use: ({ url }) => direct().use(url),
      reached: (server) => server.requests,
      agreed: (server) => server.agreed,
      stop: (server) => server.close(),
    });

    it("on a Node without the groups the connector is refused in the audited try: one failed row, nothing dialled", async () => {
      const server = await mcpPeer("hybrid-only");
      const { registry, rows, use } = direct();
      vi.mocked(createSecureContext).mockImplementationOnce(() => {
        throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
      });

      const refusal = await expectVaultError(
        () => use(server.url),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(refusal.message).toBe(NODE_TEXT);
      expect(server.dials).toBe(0);
      expect(rows).toMatchObject([
        { eventType: "secret.use", success: false, detail: { error: "PQ_KEY_EXCHANGE_REQUIRED" } },
      ]);
      expect(registry.get("s1")).toBeUndefined();
    });

    it.each<{ what: string; peer: PqPeer; error: ErrorCode; facts: object }>([
      {
        what: "the server agrees to none",
        peer: "classical-tls13",
        error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        facts: {},
      },
      {
        what: "the server answers 500",
        peer: "hybrid-only",
        error: ErrorCode.MCP_CONNECT_FAILED,
        facts: HYBRID,
      },
    ])(
      "two calls on one connect, $what: each row its code and its facts",
      async ({ peer, error, facts }) => {
        const server = await mcpPeer(peer);
        server.intercept = (_req, res) => {
          res.writeHead(500).end();
          return true;
        };
        const { rows, use } = direct();

        const answers = await Promise.allSettled([use(server.url), use(server.url)]);

        expect(server.dials).toBe(1);
        expect(answers).toMatchObject([{ reason: { code: error } }, { reason: { code: error } }]);
        const detail = {
          context: "mcp",
          server: "docs",
          tool: "echo",
          transport: "http",
          error,
          ...facts,
        };
        expect(rows.map((row) => row.detail)).toStrictEqual([detail, detail]);
      },
    );
  });

  describe("useSecret (mcp), its secret.use rows and what ends its connection", () => {
    let tempDir: string;
    let engine: VaultEngine;
    let id: string;

    beforeEach(async () => {
      tempDir = mkdtempSync(join(tmpdir(), "harpoc-mcp-pq-"));
      engine = new VaultEngine({
        dbPath: join(tempDir, "test.vault.db"),
        sessionPath: join(tempDir, "session.json"),
      });
      await engine.initVault("password");
      id = await makeApiKey(engine, "k", randomBytes(18).toString("base64url"));
    });

    afterEach(async () => {
      await engine.destroy();
      rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    async function configure(url: string, through = engine): Promise<void> {
      await through.setMcpServerConfig(HANDLE, {
        server_name: "docs",
        transport: "http",
        protocol,
        url,
      });
    }

    const setField = (url: string, pqKeyExchange: boolean, through = engine): Promise<void> =>
      through.setInjectionPolicy(HANDLE, {
        url_allowlist: [allowing(url)],
        pq_key_exchange: pqKeyExchange,
      });

    async function stored(url: string, pqKeyExchange: boolean): Promise<void> {
      await setField(url, pqKeyExchange);
      await configure(url);
    }

    /** `write` through a second engine on the same database, which has no hand on this one's connections. */
    async function fromAnotherEngine(write: (second: VaultEngine) => Promise<void>): Promise<void> {
      const second = new VaultEngine({
        dbPath: join(tempDir, "test.vault.db"),
        sessionPath: join(tempDir, "other-session.json"),
      });
      try {
        await second.unlock("password");
        await write(second);
      } finally {
        await second.destroy();
      }
    }

    const call = (): Promise<unknown> =>
      engine.useSecret(HANDLE, { type: "mcp", server: "docs", tool: "echo" });

    const served = { type: "mcp", content: [{ type: "text", text: "pong" }] };

    const terminated = (): { reason: unknown }[] =>
      engine
        .queryAudit({ eventType: AuditEventType.MCP_TERMINATE, secretId: id })
        .map((row) => ({ reason: row.detail?.["reason"] }));

    /** The `secret.use` rows, oldest first, each its outcome and what stands beside the four fields of every row. */
    function rows(): { success: boolean }[] {
      return secretUseRows(engine, id)
        .reverse()
        .map(({ success, detail }) => {
          const { context, server, tool, transport, ...fields } = detail as Record<string, unknown>;
          expect({ context, server, tool, transport }).toStrictEqual({
            context: "mcp",
            server: "docs",
            tool: "echo",
            transport: "http",
          });
          return { success, ...fields };
        });
    }

    const SERVED = { success: true, is_error: false, truncated: false };
    const UNDER = { pq_key_exchange: true };

    /** Every client socket the server has dropped is closed on the client too, so the next request dials. */
    const settled = (sockets: Socket[], server: McpPeer): Promise<void> =>
      vi.waitFor(() =>
        expect(sockets.filter((socket) => !socket.destroyed)).toHaveLength(server.open.size),
      );

    it.each(["classical-tls13", "tls12"] as const)(
      "%s: the refused use leaves one failed row with the flag and no facts",
      async (peer) => {
        const server = await mcpPeer(peer);
        await stored(server.url, true);

        const refusal = await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

        expect(refusal.message).toBe(REFUSED_TEXT);
        expect(server).toMatchObject({ requests: 0, agreed: 0 });
        expect(rows()).toStrictEqual([
          { success: false, error: "PQ_KEY_EXCHANGE_REQUIRED", ...UNDER },
        ]);
        expect(registryOf(engine).get(id)).toBeUndefined();
      },
    );

    it("a refused dial is told as that refusal where the client's error names no cause", async () => {
      const server = await mcpPeer("classical-tls13");
      await stored(server.url, true);
      const { connect } = Client.prototype;
      vi.spyOn(Client.prototype, "connect").mockImplementation(function (this: Client, ...args) {
        return connect.apply(this, args).catch(() => {
          throw new Error("no connection");
        });
      });

      const refusal = await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      expect(refusal.message).toBe(REFUSED_TEXT);
      expect(rows()).toStrictEqual([
        { success: false, error: "PQ_KEY_EXCHANGE_REQUIRED", ...UNDER },
      ]);
    });

    it.each([
      ["hybrid-only", true, { ...HYBRID, ...UNDER }],
      ["hybrid-only", false, HYBRID],
      ["classical-tls13", false, { tls_version: "TLSv1.3", tls_group: "X25519" }],
      ["tls12", false, { tls_version: "TLSv1.2", tls_group: "X25519" }],
    ] as const)(
      "%s, the field %s: the use's row carries the facts of the connection it reused",
      async (peer, pqKeyExchange, facts) => {
        const server = await mcpPeer(peer);
        await stored(server.url, pqKeyExchange);

        expect(await call()).toStrictEqual(served);
        expect(await call()).toStrictEqual(served);

        expect(server.connections).toBe(1);
        expect(rows()).toStrictEqual([
          { ...SERVED, ...facts },
          { ...SERVED, ...facts },
        ]);
      },
    );

    it.each([
      [
        "a certificate the CA does not sign",
        async () => (await mcpPeer("hybrid-only", UNTRUSTED)).url,
      ],
      ["a dead port", async () => `https://127.0.0.1:${await deadPort()}/mcp`],
      ["a reset in the handshake", resettingUrl],
    ])("%s keeps MCP_CONNECT_FAILED, its row the flag", async (_what, start) => {
      await stored(await start(), true);
      await expectVaultError(call, ErrorCode.MCP_CONNECT_FAILED);
      expect(rows()).toStrictEqual([{ success: false, error: "MCP_CONNECT_FAILED", ...UNDER }]);
    });

    it("an alert 40 after the agreed handshake of the connect keeps the site's code, its row the facts", async () => {
      const server = await mcpPeer("hybrid-only");
      const sockets = clientSockets();
      server.intercept = () => {
        sockets[0]?.destroy(alert40());
        return true;
      };
      await stored(server.url, true);

      await expectVaultError(call, ErrorCode.MCP_CONNECT_FAILED);

      expect(server.requests).toBe(1);
      expect(rows()).toStrictEqual([
        { success: false, error: "MCP_CONNECT_FAILED", ...HYBRID, ...UNDER },
      ]);
    });

    it("an alert 40 after the agreed handshake of a call keeps the site's code, its row the facts", async () => {
      const server = await mcpPeer("hybrid-only");
      const sockets = clientSockets();
      await stored(server.url, true);
      await call();
      server.intercept = (req) => {
        sockets.find((socket) => socket.localPort === req.socket.remotePort)?.destroy(alert40());
        return true;
      };

      await expectVaultError(call, ErrorCode.MCP_PROTOCOL_ERROR);

      expect(rows()).toStrictEqual([
        { ...SERVED, ...HYBRID, ...UNDER },
        { success: false, error: "MCP_PROTOCOL_ERROR", ...HYBRID, ...UNDER },
      ]);
    });

    it("a kept connection whose server no longer agrees refuses the call, and a later call's own failure is not told as that refusal", async () => {
      const server = await mcpPeer("hybrid-only");
      const sockets = clientSockets();
      await stored(server.url, true);
      await call();

      server.become("classical-tls13");
      server.drop("all");
      await settled(sockets, server);
      const refusal = await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      server.become("hybrid-only");
      server.intercept = (req) => {
        req.socket.destroy();
        return true;
      };
      await expectVaultError(call, ErrorCode.MCP_PROTOCOL_ERROR);

      expect(refusal.message).toBe(REFUSED_TEXT);
      expect(server.connections).toBe(1);
      expect(rows()).toStrictEqual([
        { ...SERVED, ...HYBRID, ...UNDER },
        { success: false, error: "PQ_KEY_EXCHANGE_REQUIRED", ...HYBRID, ...UNDER },
        { success: false, error: "MCP_PROTOCOL_ERROR", ...HYBRID, ...UNDER },
      ]);
    });

    it("a use whose first dial is agreed to and whose next is not is refused, its row the first one's facts", async () => {
      const server = await mcpPeer("hybrid-only");
      server.intercept = (_req, res) => {
        server.become("classical-tls13");
        res.setHeader("connection", "close");
        return false;
      };
      await stored(server.url, true);

      const refusal = await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      expect(refusal.message).toBe(REFUSED_TEXT);
      expect(server).toMatchObject({ requests: 1, agreed: 1 });
      expect(rows()).toStrictEqual([
        { success: false, error: "PQ_KEY_EXCHANGE_REQUIRED", ...HYBRID, ...UNDER },
      ]);
    });

    it("a refused dial is told by its own call alone, not by one that runs beside it", async () => {
      const server = await mcpPeer("hybrid-only");
      const sockets = clientSockets();
      await stored(server.url, true);
      await call();
      const held = deferred<IncomingMessage>();
      // A 2025-11-25 client opens its stream (GET) beside its first call, and it can arrive after it.
      server.intercept = (req) => {
        if (req.method !== "POST") return false;
        held.resolve(req);
        return true;
      };
      const beside = expectVaultError(call, ErrorCode.MCP_PROTOCOL_ERROR);
      const request = await held.promise;

      server.become("classical-tls13");
      server.drop("idle");
      await settled(sockets, server);
      await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      request.socket.destroy();

      await beside;
      expect(terminated()).toStrictEqual([]);
    });

    it("a connection made before the field was set is ended at the next call, set by another engine on the same database", async () => {
      const server = await mcpPeer("hybrid-only");
      await stored(server.url, false);
      await call();
      const before = [...server.open];
      await fromAnotherEngine((second) => setField(server.url, true, second));

      expect(await call()).toStrictEqual(served);

      expect(terminated()).toEqual([{ reason: "pq_key_exchange_enabled" }]);
      expect(server.connections).toBe(2);
      expect(registryOf(engine).get(id)?.pqKeyExchange).toBe(true);
      expect(rows()).toStrictEqual([
        { ...SERVED, ...HYBRID },
        { ...SERVED, ...HYBRID, ...UNDER },
      ]);
      await vi.waitFor(() => expect(before.filter((socket) => !socket.destroyed)).toHaveLength(0));

      expect(await call()).toStrictEqual(served);
      expect(terminated()).toHaveLength(1);
      expect(server.connections).toBe(2);
    });

    it("a call that joins a connect begun before the field was set does not use it", async () => {
      const server = await mcpPeer("hybrid-only");
      await stored(server.url, false);
      const gate = deferred<false>();
      const arrived = deferred<undefined>();
      server.intercept = () => {
        arrived.resolve(undefined);
        return gate.promise;
      };
      const first = quiet(expectVaultError(call, ErrorCode.MCP_PROTOCOL_ERROR));
      await arrived.promise;
      await fromAnotherEngine((second) => setField(server.url, true, second));
      const acquire = vi.spyOn(registryOf(engine), "acquire");
      const joined = call();
      await vi.waitFor(() => expect(acquire).toHaveBeenCalledTimes(1));

      gate.resolve(false);

      expect(await joined).toStrictEqual(served);
      await first;
      expect(rows().filter((row) => !row.success)).toStrictEqual([
        { success: false, error: "MCP_PROTOCOL_ERROR", ...HYBRID },
      ]);
      expect(server.calls).toBe(1);
      expect(terminated()).toEqual([{ reason: "pq_key_exchange_enabled" }]);
      expect(server.connections).toBe(2);
      expect(registryOf(engine).get(id)?.pqKeyExchange).toBe(true);
    });

    it("a call over https that joins a stdio child's connect does not use the child", async () => {
      const server = await mcpPeer("hybrid-only");
      const childCalls = join(tempDir, "child-calls");
      await engine.setInjectionPolicy(
        HANDLE,
        { command_allowlist: [process.execPath] },
        { acknowledge_interpreters: true },
      );
      await engine.setMcpServerConfig(HANDLE, {
        server_name: "docs",
        transport: "stdio",
        command: process.execPath,
        args: ["-e", notingCalls(mcpTestServer("docs"), childCalls)],
        env_var: "DOWNSTREAM_TOKEN",
      });
      const registry = registryOf(engine);
      const acquire = registry.acquire.bind(registry);
      const connected = deferred<number>();
      const gate = deferred<undefined>();
      const spy = vi.spyOn(registry, "acquire").mockImplementationOnce((secretId, factory) =>
        acquire(secretId, async () => {
          const entry = await factory();
          connected.resolve(entry.stdioTransport?.pid as number);
          await gate.promise;
          return entry;
        }),
      );
      const first = quiet(expectVaultError(call, ErrorCode.MCP_PROTOCOL_ERROR));
      const child = await connected.promise;
      await fromAnotherEngine(async (second) => {
        await setField(server.url, true, second);
        await configure(server.url, second);
      });
      const joined = call();
      await vi.waitFor(() => expect(spy).toHaveBeenCalledTimes(2));

      gate.resolve(undefined);

      expect(await joined).toStrictEqual(served);
      await first;
      const failed = secretUseRows(engine, id).filter((row) => !row.success);
      expect(failed.map((row) => row.detail)).toMatchObject([
        { transport: "stdio", error: "MCP_PROTOCOL_ERROR" },
      ]);
      expect(await untilGone(child)).toBe(true);
      expect(existsSync(childCalls)).toBe(false);
      expect(server.calls).toBe(1);
      expect(terminated()).toEqual([{ reason: "config_changed" }]);
      expect(server.connections).toBe(1);
      expect(registry.get(id)).toMatchObject({ transportKind: "http", pqKeyExchange: true });
      const over = secretUseRows(engine, id).filter((row) => row.detail?.["transport"] === "http");
      expect(over.map((row) => row.detail)).toMatchObject([{ ...HYBRID, ...UNDER }]);
    });

    it("a call that learns late that its connection was made before the field ends no successor", async () => {
      const server = await mcpPeer("hybrid-only");
      await stored(server.url, false);
      await call();
      await fromAnotherEngine((second) => setField(server.url, true, second));
      const registry = registryOf(engine);
      const acquire = registry.acquire.bind(registry);
      const got = deferred<undefined>();
      const gate = deferred<undefined>();
      vi.spyOn(registry, "acquire").mockImplementationOnce(async (...args) => {
        const entry = await acquire(...args);
        got.resolve(undefined);
        await gate.promise;
        return entry;
      });
      const late = call();
      await got.promise;

      expect(await call()).toStrictEqual(served);
      const successor = registry.get(id);
      gate.resolve(undefined);

      expect(await late).toStrictEqual(served);
      expect(registry.get(id)).toBe(successor);
      expect(terminated()).toEqual([{ reason: "pq_key_exchange_enabled" }]);
      expect(server.connections).toBe(2);
    });

    it("a connection whose configuration changed with the field is ended once, for the configuration", async () => {
      const server = await mcpPeer("hybrid-only");
      await stored(server.url, false);
      await call();
      await fromAnotherEngine(async (second) => {
        await setField(server.url, true, second);
        await configure(`${server.url}/v2`, second);
      });

      expect(await call()).toStrictEqual(served);

      expect(terminated()).toEqual([{ reason: "config_changed" }]);
      expect(server.connections).toBe(2);
    });

    it("a connection whose server stopped agreeing is ended at the next call once the field is cleared", async () => {
      const server = await mcpPeer("hybrid-only");
      const sockets = clientSockets();
      await stored(server.url, true);
      await call();
      server.become("classical-tls13");
      server.drop("all");
      await settled(sockets, server);
      await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      await setField(server.url, false);
      expect(terminated()).toEqual([]);
      expect(await call()).toStrictEqual(served);
      expect(await call()).toStrictEqual(served);

      expect(terminated()).toEqual([{ reason: "pq_key_exchange_disabled" }]);
      expect(server.connections).toBe(2);
      const classical = { tls_version: "TLSv1.3", tls_group: "X25519" };
      expect(rows()).toStrictEqual([
        { ...SERVED, ...HYBRID, ...UNDER },
        { success: false, error: "PQ_KEY_EXCHANGE_REQUIRED", ...HYBRID, ...UNDER },
        { ...SERVED, ...classical },
        { ...SERVED, ...classical },
      ]);
    });

    it("clearing the field leaves a connection without a refusal alone", async () => {
      const server = await mcpPeer("hybrid-only");
      await stored(server.url, true);
      await call();
      await fromAnotherEngine((second) => setField(server.url, false, second));

      expect(await call()).toStrictEqual(served);

      expect(terminated()).toEqual([]);
      expect(server.connections).toBe(1);
      expect(rows()).toStrictEqual([
        { ...SERVED, ...HYBRID, ...UNDER },
        { ...SERVED, ...HYBRID },
      ]);
    });
  });
});
