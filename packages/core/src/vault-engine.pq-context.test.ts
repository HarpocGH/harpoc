import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { createServer, Socket } from "node:net";
import type { AddressInfo, Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import type {
  ConnectionConfig,
  InjectionPolicyInput,
  McpServerConfigInput,
  UseSecretAction,
} from "@harpoc/shared";
import {
  AAD_CONNECTION_CONFIG,
  AAD_INJECTION_POLICY,
  AAD_MCP_SERVER_CONFIG,
  AAD_OAUTH_ACCESS_TOKEN,
  AAD_OAUTH_REFRESH_TOKEN,
  AAD_SECRET_PAYLOAD,
  AuditEventType,
  ErrorCode,
  injectionPolicyInputSchema,
  VaultError,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { decryptedAads, decryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import {
  installRenderSeam,
  makeApiKey,
  registerAgents,
  registryOf,
  secretUseRows,
  seedLiveStdioEntry,
  storeConfigBlob,
  storeInjectionPolicyBlob,
  storeOf,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import {
  agent,
  deferred,
  grant,
  internals as internalsOf,
  unparsed,
} from "./__fixtures__/render-suite.js";
import { fakeEntry, mcpTestServer } from "./injection/__fixtures__/mcp-downstream.js";
import { nativeSsh } from "./injection/__fixtures__/native-ssh-client.js";
import { approval, ENTRY_ONE, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import { isAlive, untilGone } from "./injection/__fixtures__/spawn-children.js";
import { BLOCK, BOOT } from "./injection/__fixtures__/ssh-public-keys.js";
import type { McpConnectionEntry } from "./injection/mcp-registry.js";
import type { PqStoredConfig } from "./injection/pq-context.js";
import { assertPqKeyExchange } from "./injection/pq-context.js";
import { pqTlsOptions } from "./injection/pq-tls.js";
import type { BootstrapOutcome } from "./injection/ssh-injector-bootstrap.js";
import type { SecretManager } from "./secrets/secret-manager.js";
import type { SshBootstrapSeam } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);
vi.mock("./injection/pq-tls.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pq-tls.js")>();
  return { ...actual, pqTlsOptions: vi.fn(actual.pqTlsOptions) };
});
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn(actual.spawn) };
});

// A bootstrap and a render resolve `ssh` on the vault's PATH; a host without one the product takes skips.
const itSsh = it.skipIf(nativeSsh() === null);

const HANDLE = "secret://k";
const PQ = { pq_key_exchange: true } as const;
const CONTEXT_TEXT =
  "A post-quantum key exchange is required, which this context or a connection without TLS cannot give";
const NODE_TEXT = VaultError.pqKeyExchangeRequired("node").message;

interface EngineInternals {
  secretManager: SecretManager;
  bootstrapHolds: Map<string, string>;
  sshBootstrap: SshBootstrapSeam;
  httpInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
  getOAuthAccessToken: (...args: unknown[]) => Promise<string>;
}

/** What a use is made of: its action and what is stored beside the secret. */
interface Use {
  action: UseSecretAction;
  mcp?: McpServerConfigInput;
  connection?: ConnectionConfig;
}

const PROCESS: UseSecretAction = {
  type: "process",
  command: process.execPath,
  args: ["-e", ""],
  env_var: "TOKEN",
};
const HTTPS: UseSecretAction = unparsed({
  type: "http",
  method: "GET",
  url: "https://api.example.com/",
  injection: { type: "bearer" },
});
const MCP: UseSecretAction = { type: "mcp", server: "docs", tool: "echo", arguments: {} };
const DOCKER: UseSecretAction = {
  type: "docker_registry",
  operation: "pull",
  image: "registry.example.com/app:1.0",
  timeout_ms: 300_000,
};
const LIST: UseSecretAction = {
  type: "sftp",
  host: "deploy.example.com",
  user: "deploy",
  operation: "list",
  remote_path: "/srv",
};
const SSH: UseSecretAction = {
  type: "ssh",
  host: "deploy.example.com",
  user: "deploy",
  command: "whoami",
};
const STDIO_SERVER: McpServerConfigInput = {
  server_name: "docs",
  transport: "stdio",
  command: process.execPath,
  args: ["-e", mcpTestServer("docs")],
  env_var: "DOWNSTREAM_TOKEN",
};

const clone = (repository: unknown): UseSecretAction =>
  unparsed({ type: "git", operation: "clone", repository });
const http = (url: unknown): UseSecretAction =>
  unparsed({ type: "http", method: "GET", url, injection: { type: "bearer" } });
const websocket = (url: string): UseSecretAction => ({
  type: "websocket",
  url,
  injection: { type: "bearer" },
});
const database = (host: string): UseSecretAction => ({
  type: "database",
  engine: "postgresql",
  host,
  database: "app",
  query: "SELECT 1",
});
const smtp = (host: string, security: "tls" | "starttls"): UseSecretAction => ({
  type: "smtp",
  host,
  security,
  from: "ops@example.com",
  to: ["dev@example.com"],
  subject: "build finished",
  text: "green",
});
const imap = (fields: Record<string, unknown> = {}): UseSecretAction =>
  unparsed({
    type: "imap",
    host: "imap.example.com",
    operation: { kind: "search", unseen: true },
    ...fields,
  });

let listener: Server;
let port: number;
let accepted = 0;

let tempDir: string;
let engine: VaultEngine;
let id: string;
let connects: MockInstance;

const at = (): EngineInternals => internalsOf<EngineInternals>(engine);

async function setPolicy(policy: InjectionPolicyInput = {}): Promise<void> {
  await engine.setInjectionPolicy(HANDLE, { ...PQ, ...policy }, { acknowledge_interpreters: true });
}

/** The field with every target of the loopback uses admitted, so that nothing but the requirement stops them. */
async function admitLoopback(): Promise<void> {
  await setPolicy({
    url_allowlist: [`http://127.0.0.1:${port}/*`, `ws://127.0.0.1:${port}/*`],
    command_allowlist: [process.execPath],
    host_allowlist: [`127.0.0.1:${port}`],
  });
}

async function store(use: Omit<Use, "action">, through = engine): Promise<void> {
  if (use.mcp) await through.setMcpServerConfig(HANDLE, use.mcp);
  if (use.connection) await through.setConnectionConfig(HANDLE, use.connection);
}

/** `run` with a second engine on the same database: a config write through the first would end its child itself. */
async function withSecondEngine(run: (second: VaultEngine) => Promise<void>): Promise<void> {
  const second = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "other-session.json"),
  });
  try {
    await second.unlock("password");
    await run(second);
  } finally {
    await second.destroy();
  }
}

/** Start counting: what was decrypted, spawned and dialled from here on is the use's. */
function watch(): void {
  resetDecrypted();
  vi.mocked(spawn).mockClear();
  vi.mocked(pqTlsOptions).mockClear();
  connects.mockClear();
  accepted = 0;
}

const values = (): number => decryptedFor(AAD_SECRET_PAYLOAD(id, 1)).length;

function expectNothingLeft(): void {
  expect(vi.mocked(spawn)).toHaveBeenCalledTimes(0);
  expect(connects).toHaveBeenCalledTimes(0);
  expect(accepted).toBe(0);
}

function useRows(secretId = id): { success: boolean; detail: Record<string, unknown> | null }[] {
  return secretUseRows(engine, secretId)
    .reverse()
    .map((row) => ({ success: row.success, detail: row.detail }));
}

function terminateDetails(): (Record<string, unknown> | null)[] {
  return engine
    .queryAudit({ eventType: AuditEventType.MCP_TERMINATE, secretId: id })
    .map((row) => row.detail);
}

/** An OAuth secret under the field, its token endpoint the plain listener; its id. */
async function makeOAuth(expiresAt?: number): Promise<{ handle: string; tokenId: string }> {
  const made = await engine.createOAuthSecret("mailbox", {
    provider: "custom",
    grant_type: "authorization_code",
    auth_endpoint: `http://127.0.0.1:${port}/authorize`,
    token_endpoint: `http://127.0.0.1:${port}/token`,
    client_id: "cid",
  });
  await engine.completeOAuthFlow(made.secretId, "access", "refresh", expiresAt, made.flowMark);
  await engine.setInjectionPolicy(made.handle, PQ);
  return { handle: made.handle, tokenId: made.secretId };
}

function refuseNode(): void {
  vi.mocked(pqTlsOptions).mockImplementation(() => {
    throw VaultError.pqKeyExchangeRequired("node");
  });
}

beforeAll(async () => {
  listener = createServer((socket) => {
    accepted += 1;
    socket.destroy();
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  port = (listener.address() as AddressInfo).port;
});

afterAll(async () => {
  await new Promise<void>((resolve) => listener.close(() => resolve()));
});

beforeEach(async () => {
  tempDir = join(
    tmpdir(),
    `harpoc-pq-context-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  id = await makeApiKey(engine, "k", `ops:${randomBytes(18).toString("base64url")}`);
  connects = vi.spyOn(Socket.prototype, "connect");
});

afterEach(async () => {
  const actual =
    await vi.importActual<typeof import("./injection/pq-tls.js")>("./injection/pq-tls.js");
  vi.restoreAllMocks();
  vi.mocked(pqTlsOptions).mockImplementation(actual.pqTlsOptions);
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("a use under pq_key_exchange that nothing can give the exchange", () => {
  it.each<{ at: string; context: string; use: () => Use; config?: "mcp" | "connection" }>([
    { at: "process", context: "process", use: () => ({ action: PROCESS }) },
    { at: "docker_registry", context: "docker_registry", use: () => ({ action: DOCKER }) },
    {
      at: "git at https://",
      context: "git",
      use: () => ({ action: clone("https://git.example.com/o/r.git") }),
    },
    {
      at: "git at http://",
      context: "git",
      use: () => ({ action: clone(`HTTP://127.0.0.1:${port}/r.git`) }),
    },
    {
      at: "mcp over stdio",
      context: "mcp",
      use: () => ({ action: MCP, mcp: STDIO_SERVER }),
      config: "mcp",
    },
    {
      at: "mcp at http://127.0.0.1",
      context: "mcp",
      use: () => ({
        action: MCP,
        mcp: { server_name: "docs", transport: "http", url: `http://127.0.0.1:${port}/` },
      }),
      config: "mcp",
    },
    {
      at: "http at http://127.0.0.1",
      context: "http",
      use: () => ({ action: http(`http://127.0.0.1:${port}/`) }),
    },
    {
      at: "websocket at ws://127.0.0.1",
      context: "websocket",
      use: () => ({ action: websocket(`ws://127.0.0.1:${port}/`) }),
    },
    {
      at: "database, tls_mode disable",
      context: "database",
      use: () => ({
        action: database(`127.0.0.1:${port}`),
        connection: { database: { tls_mode: "disable" } },
      }),
      config: "connection",
    },
    {
      at: "smtp tls, mail.tls false",
      context: "smtp",
      use: () => ({
        action: smtp(`127.0.0.1:${port}`, "tls"),
        connection: { mail: { tls: false } },
      }),
      config: "connection",
    },
  ])(
    "$at is refused before the decrypt: one failed row, nothing spawned, nothing dialled",
    async ({ context, use, config }) => {
      const { action, ...stored } = use();
      await admitLoopback();
      await store(stored);
      watch();

      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, action),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(err.message).toBe(CONTEXT_TEXT);
      expect(values()).toBe(0);
      expect(decryptedAads()).toContain(AAD_INJECTION_POLICY(id));
      if (config === "mcp") expect(decryptedAads()).toContain(AAD_MCP_SERVER_CONFIG(id));
      if (config === "connection") expect(decryptedAads()).toContain(AAD_CONNECTION_CONFIG(id));
      expectNothingLeft();
      expect(useRows()).toStrictEqual([
        {
          success: false,
          detail: {
            handle: HANDLE,
            context,
            error: "PQ_KEY_EXCHANGE_REQUIRED",
            pq_key_exchange: true,
          },
        },
      ]);
    },
  );

  it("a live stdio child of the secret ends with the refusal", async () => {
    await admitLoopback();
    await seedLiveStdioEntry(engine, id);

    await expectVaultError(
      () => engine.useSecret(HANDLE, PROCESS),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(registryOf(engine).get(id)).toBeUndefined();
    expect(terminateDetails()).toStrictEqual([
      {
        server: "docs",
        transport: "stdio",
        reason: "pq_key_exchange_enabled",
        uptime_ms: expect.any(Number) as number,
      },
    ]);
  });

  it("an OAuth secret whose token is due is refused with no refresh: no token decrypted, nothing dialled", async () => {
    const { handle, tokenId } = await makeOAuth(Date.now() - 1000);
    watch();

    await expectVaultError(
      () => engine.useSecret(handle, PROCESS),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect({
      dials: connects.mock.calls.length,
      refreshTokens: decryptedFor(AAD_OAUTH_REFRESH_TOKEN(tokenId)).length,
      refreshRows: engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH }).length,
      accessTokens: decryptedFor(AAD_OAUTH_ACCESS_TOKEN(tokenId)).length,
    }).toStrictEqual({ dials: 0, refreshTokens: 0, refreshRows: 0, accessTokens: 0 });
    expect(useRows(tokenId)).toStrictEqual([
      {
        success: false,
        detail: {
          handle,
          context: "process",
          error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
          pq_key_exchange: true,
        },
      },
    ]);
  });

  it("a stdio child the vault spawned before the field was set is gone after the refusal", async () => {
    await engine.setInjectionPolicy(
      HANDLE,
      { command_allowlist: [process.execPath] },
      { acknowledge_interpreters: true },
    );
    await store({ mcp: STDIO_SERVER });
    await engine.useSecret(HANDLE, MCP);
    const pid = registryOf(engine).get(id)?.stdioTransport?.pid as number;
    expect(isAlive(pid)).toBe(true);
    // As another process writes it: this engine's own setter has the registry at hand.
    storeInjectionPolicyBlob(engine, id, injectionPolicyInputSchema.parse(PQ));

    await expectVaultError(
      () => engine.useSecret(HANDLE, PROCESS),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(await untilGone(pid)).toBe(true);
    expect(terminateDetails().map((detail) => detail?.["reason"])).toStrictEqual([
      "pq_key_exchange_enabled",
    ]);
  });

  it("mcp: a configuration another engine turns to stdio during the decrypt is refused, and the secret's live stdio child ends", async () => {
    await admitLoopback();
    await store({
      mcp: { server_name: "docs", transport: "http", url: "https://mcp.example.com/mcp" },
    });
    await seedLiveStdioEntry(engine, id);
    await withSecondEngine(async (second) => {
      wipeDuring(at().secretManager, "getSecretValue", () =>
        second.setMcpServerConfig(HANDLE, STDIO_SERVER),
      );
      watch();

      await expectVaultError(
        () => engine.useSecret(HANDLE, MCP),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );
    });

    expect(values()).toBe(1);
    expectNothingLeft();
    expect(useRows()).toStrictEqual([
      {
        success: false,
        detail: {
          handle: HANDLE,
          context: "mcp",
          error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
          pq_key_exchange: true,
        },
      },
    ]);
    expect(registryOf(engine).get(id)).toBeUndefined();
    expect(terminateDetails().map((detail) => detail?.["reason"])).toStrictEqual([
      "pq_key_exchange_enabled",
    ]);
  });

  describe("the secret's MCP connection at a refusal", () => {
    const entryOf = (
      transportKind: McpConnectionEntry["transportKind"],
    ): { entry: McpConnectionEntry; close: MockInstance } => {
      const close = vi.fn(() => Promise.resolve());
      return { entry: { ...fakeEntry("docs", id, close), transportKind }, close };
    };

    it.each<{ at: string; action: UseSecretAction; node?: true }>([
      { at: "process", action: PROCESS },
      { at: "docker_registry", action: DOCKER },
      { at: "http on a Node without the groups", action: HTTPS, node: true },
    ])("$at: a live one over HTTP stays live, with no mcp.terminate row", async (refused) => {
      await setPolicy();
      const { entry, close } = entryOf("http");
      await registryOf(engine).acquire(id, () => Promise.resolve(entry));
      if (refused.node) refuseNode();

      await expectVaultError(
        () => engine.useSecret(HANDLE, refused.action),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(registryOf(engine).get(id)).toBe(entry);
      expect(entry.state).toBe("ready");
      expect(close).toHaveBeenCalledTimes(0);
      expect(terminateDetails()).toStrictEqual([]);
    });

    it.each<{ at: string; url: string; node?: true }>([
      { at: "a configuration without TLS", url: "http://127.0.0.1:9/mcp" },
      { at: "a Node without the groups", url: "https://mcp.example.com/mcp", node: true },
    ])(
      "an mcp use refused for $at ends the one over HTTP, made before another engine set the field",
      async ({ url, node }) => {
        await engine.setInjectionPolicy(HANDLE, {});
        await store({ mcp: { server_name: "docs", transport: "http", url } });
        const { entry, close } = entryOf("http");
        await registryOf(engine).acquire(id, () => Promise.resolve(entry));
        await withSecondEngine((second) => second.setInjectionPolicy(HANDLE, PQ));
        if (node) refuseNode();

        await expectVaultError(
          () => engine.useSecret(HANDLE, MCP),
          ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        );

        expect(registryOf(engine).get(id)).toBeUndefined();
        expect(close).toHaveBeenCalledTimes(1);
        expect(terminateDetails()).toStrictEqual([
          {
            server: "docs",
            transport: "http",
            reason: "pq_key_exchange_enabled",
            uptime_ms: expect.any(Number) as number,
          },
        ]);
        expect(useRows()).toHaveLength(1);
      },
    );

    it.each<{ kind: McpConnectionEntry["transportKind"]; reasons: string[] }>([
      { kind: "http", reasons: [] },
      { kind: "stdio", reasons: ["pq_key_exchange_enabled"] },
    ])(
      "one still connecting over $kind: terminates $reasons once it is connected",
      async ({ kind, reasons }) => {
        await setPolicy();
        const { entry, close } = entryOf(kind);
        const connected = deferred<McpConnectionEntry>();
        const connecting = registryOf(engine).acquire(id, () => connected.promise);
        const refused = expectVaultError(
          () => engine.useSecret(HANDLE, PROCESS),
          ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        );
        await vi.waitFor(() => expect(useRows()).toHaveLength(1));

        connected.resolve(entry);

        await connecting;
        await refused;
        expect(terminateDetails().map((detail) => detail?.["reason"])).toStrictEqual(reasons);
        expect(close).toHaveBeenCalledTimes(reasons.length);
        expect(registryOf(engine).get(id)).toBe(reasons.length === 0 ? entry : undefined);
      },
    );

    it("a connect that fails while a refusal waits for it changes nothing about the refusal", async () => {
      await setPolicy();
      const connected = deferred<McpConnectionEntry>();
      const connecting = registryOf(engine).acquire(id, async () => {
        await connected.promise;
        throw new Error("no connection");
      });
      const failed = expect(connecting).rejects.toThrow("no connection");
      const refused = expectVaultError(
        () => engine.useSecret(HANDLE, PROCESS),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );
      await vi.waitFor(() => expect(useRows()).toHaveLength(1));

      connected.resolve(entryOf("stdio").entry);

      await failed;
      await refused;
      expect(terminateDetails()).toStrictEqual([]);
      expect(useRows()).toHaveLength(1);
    });
  });

  it("the requirement is judged ahead of timeout_ms", async () => {
    await setPolicy();

    await expectVaultError(
      () => engine.useSecret(HANDLE, { ...PROCESS, timeout_ms: 0 } as UseSecretAction),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(useRows()).toHaveLength(1);
  });

  it.each<{ context: string; use: () => Use; then: () => Omit<Use, "action"> }>([
    {
      context: "mcp",
      use: () => ({
        action: MCP,
        mcp: { server_name: "docs", transport: "http", url: "https://mcp.example.com/mcp" },
      }),
      then: () => ({ mcp: STDIO_SERVER }),
    },
    {
      context: "database",
      use: () => ({ action: database(`127.0.0.1:${port}`) }),
      then: () => ({ connection: { database: { tls_mode: "disable" } } }),
    },
    {
      context: "smtp",
      use: () => ({ action: smtp(`127.0.0.1:${port}`, "tls") }),
      then: () => ({ connection: { mail: { tls: false } } }),
    },
  ])(
    "$context: a configuration that loses TLS during the decrypt is refused all the same, nothing spawned or dialled, a live stdio child ended",
    async ({ context, use, then }) => {
      const { action, ...stored } = use();
      await admitLoopback();
      await store(stored);
      await seedLiveStdioEntry(engine, id);

      await withSecondEngine(async (second) => {
        wipeDuring(at().secretManager, "getSecretValue", () => store(then(), second));
        watch();

        const err = await expectVaultError(
          () => engine.useSecret(HANDLE, action),
          ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        );

        expect(err.message).toBe(CONTEXT_TEXT);
      });

      expect(values()).toBe(1);
      expectNothingLeft();
      expect(useRows()).toStrictEqual([
        {
          success: false,
          detail: {
            handle: HANDLE,
            context,
            error: "PQ_KEY_EXCHANGE_REQUIRED",
            pq_key_exchange: true,
          },
        },
      ]);
      expect(terminateDetails()).toStrictEqual([
        {
          server: "docs",
          transport: "stdio",
          reason: "pq_key_exchange_enabled",
          uptime_ms: expect.any(Number) as number,
        },
      ]);
      expect(registryOf(engine).get(id)).toBeUndefined();
    },
  );
});

/** Uses the guard lets through; with no allowlist set each ends at its context's own target test, behind the decrypt. */
const PASSED: { at: string; use: Use; tls: boolean; code: ErrorCode }[] = [
  {
    at: "git at ssh://",
    use: { action: clone("ssh://git@git.example.com/o/r.git") },
    tls: false,
    code: ErrorCode.COMMAND_NOT_ALLOWED,
  },
  {
    at: "git at git@host:path",
    use: { action: clone("git@git.example.com:o/r.git") },
    tls: false,
    code: ErrorCode.COMMAND_NOT_ALLOWED,
  },
  { at: "ssh", use: { action: SSH }, tls: false, code: ErrorCode.HOST_NOT_ALLOWED },
  { at: "sftp", use: { action: LIST }, tls: false, code: ErrorCode.HOST_NOT_ALLOWED },
  {
    at: "mcp at https://",
    use: {
      action: MCP,
      mcp: { server_name: "docs", transport: "http", url: "https://mcp.example.com/mcp" },
    },
    tls: true,
    code: ErrorCode.URL_NOT_ALLOWED,
  },
  { at: "http at https://", use: { action: HTTPS }, tls: true, code: ErrorCode.URL_NOT_ALLOWED },
  {
    at: "websocket at wss://",
    use: { action: websocket("wss://stream.example.com/feed") },
    tls: true,
    code: ErrorCode.URL_NOT_ALLOWED,
  },
  {
    at: "database, nothing stored",
    use: { action: database("db.example.com") },
    tls: true,
    code: ErrorCode.HOST_NOT_ALLOWED,
  },
  {
    at: "database, tls_mode require",
    use: {
      action: database("db.example.com"),
      connection: { database: { tls_mode: "require" } },
    },
    tls: true,
    code: ErrorCode.HOST_NOT_ALLOWED,
  },
  {
    at: "smtp tls",
    use: { action: smtp("smtp.example.com", "tls") },
    tls: true,
    code: ErrorCode.HOST_NOT_ALLOWED,
  },
  {
    at: "smtp starttls",
    use: { action: smtp("smtp.example.com", "starttls") },
    tls: true,
    code: ErrorCode.HOST_NOT_ALLOWED,
  },
  { at: "imap", use: { action: imap() }, tls: true, code: ErrorCode.HOST_NOT_ALLOWED },
];

describe("a use under pq_key_exchange over TLS or ssh", () => {
  it.each(PASSED)(
    "$at passes the guard: the value is decrypted and the context's own row carries the flag",
    async ({ use: { action, ...stored }, tls, code }) => {
      await setPolicy();
      await store(stored);
      watch();

      await expectVaultError(() => engine.useSecret(HANDLE, action), code);

      expect(values()).toBe(1);
      expect(vi.mocked(pqTlsOptions).mock.calls.length > 0).toBe(tls);
      expect(useRows()).toStrictEqual([
        {
          success: false,
          detail: expect.objectContaining({
            context: action.type,
            error: code,
            pq_key_exchange: true,
          }) as unknown,
        },
      ]);
    },
  );

  it("an OAuth secret passes the guard: imap with its account ends at the host's own refusal, behind the token's decrypt", async () => {
    const { handle, tokenId } = await makeOAuth();
    watch();

    await expectVaultError(
      () => engine.useSecret(handle, imap({ account: "ops@example.com" })),
      ErrorCode.HOST_NOT_ALLOWED,
    );

    expect(decryptedFor(AAD_OAUTH_ACCESS_TOKEN(tokenId))).toHaveLength(1);
    expectNothingLeft();
    expect(useRows(tokenId)).toStrictEqual([
      {
        success: false,
        detail: expect.objectContaining({
          context: "imap",
          error: ErrorCode.HOST_NOT_ALLOWED,
          pq_key_exchange: true,
        }) as unknown,
      },
    ]);
  });

  it.each(PASSED.filter(({ tls }) => tls))(
    "$at on a Node without the groups is refused before the decrypt, a live stdio child ended",
    async ({ use: { action, ...stored } }) => {
      await setPolicy();
      await store(stored);
      await seedLiveStdioEntry(engine, id);
      refuseNode();
      watch();

      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, action),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(err.message).toBe(NODE_TEXT);
      expect(values()).toBe(0);
      expectNothingLeft();
      expect(useRows()).toStrictEqual([
        {
          success: false,
          detail: {
            handle: HANDLE,
            context: action.type,
            error: "PQ_KEY_EXCHANGE_REQUIRED",
            pq_key_exchange: true,
          },
        },
      ]);
      expect(terminateDetails().map((detail) => detail?.["reason"])).toStrictEqual([
        "pq_key_exchange_enabled",
      ]);
    },
  );
});

describe("what today's code refuses in its own words keeps them", () => {
  it.each<{ at: string; use: Use; policy?: InjectionPolicyInput; code: ErrorCode }>([
    {
      at: "git, a repository that is no string",
      use: { action: clone(7) },
      code: ErrorCode.INVALID_GIT_CONFIG,
    },
    {
      at: "git, a blank before the address",
      use: { action: clone(" https://git.example.com/o/r.git") },
      code: ErrorCode.INVALID_GIT_CONFIG,
    },
    {
      at: "git, no known transport",
      use: { action: clone("git://git.example.com/o/r.git") },
      code: ErrorCode.GIT_UNSUPPORTED_TRANSPORT,
    },
    {
      at: "mcp, no stored configuration",
      use: { action: MCP },
      code: ErrorCode.MCP_SERVER_NOT_CONFIGURED,
    },
    {
      at: "http, a url that does not parse",
      use: { action: http("no url") },
      code: ErrorCode.URL_NOT_ALLOWED,
    },
    {
      at: "http, a url that is no string",
      use: { action: http(7) },
      code: ErrorCode.URL_NOT_ALLOWED,
    },
    {
      at: "http, an allowlisted ftp: url",
      use: { action: http("ftp://files.example.com/a") },
      policy: { url_allowlist: ["ftp://files.example.com/*"] },
      code: ErrorCode.URL_HTTPS_REQUIRED,
    },
    {
      at: "websocket, an allowlisted https: url",
      use: { action: websocket("https://stream.example.com/feed") },
      policy: { url_allowlist: ["https://stream.example.com/*"] },
      code: ErrorCode.URL_HTTPS_REQUIRED,
    },
    {
      at: "websocket, an allowlisted http: url",
      use: { action: websocket("http://127.0.0.1/feed") },
      policy: { url_allowlist: ["http://127.0.0.1/*"] },
      code: ErrorCode.URL_HTTPS_REQUIRED,
    },
  ])("$at: $code, nothing spawned, nothing dialled", async ({ use, policy, code }) => {
    await setPolicy(policy);
    watch();

    await expectVaultError(() => engine.useSecret(HANDLE, use.action), code);

    expectNothingLeft();
    expect(useRows()).toStrictEqual([
      {
        success: false,
        detail: expect.objectContaining({ error: code, pq_key_exchange: true }) as unknown,
      },
    ]);
  });
});

describe("assertPqKeyExchange, on what the engine cannot hand it or the table does not show", () => {
  it.each<{ at: string; action: UseSecretAction; stored?: PqStoredConfig; refuses: boolean }>([
    {
      at: "smtp starttls, mail.tls false",
      action: smtp("smtp.example.com", "starttls"),
      stored: { connection: { mail: { tls: false } } },
      refuses: true,
    },
    {
      at: "imap, mail.tls false",
      action: imap(),
      stored: { connection: { mail: { tls: false } } },
      refuses: true,
    },
    {
      at: "a url in an array, as the parser reads it",
      action: http(["http://127.0.0.1/"]),
      refuses: true,
    },
    { at: "an upper-case scheme", action: http("HTTP://127.0.0.1/"), refuses: true },
    { at: "no repository", action: clone(undefined), refuses: false },
    { at: "a helper transport", action: clone("ext::sh -c id"), refuses: false },
  ])("$at: refused is $refuses, the Node not asked", async ({ action, stored, refuses }) => {
    watch();
    const judge = (): void => assertPqKeyExchange(action, stored ?? {});

    if (refuses) {
      const err = await expectVaultError(judge, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(err.message).toBe(CONTEXT_TEXT);
    } else {
      expect(judge).not.toThrow();
    }

    expect(vi.mocked(pqTlsOptions)).toHaveBeenCalledTimes(0);
  });
});

/** An ssh bootstrap seam whose client passes and whose run answers a key installed. */
function installBootstrapSeam(): void {
  const done: BootstrapOutcome = {
    kind: "done",
    key: "installed",
    sudoers: "not_asked",
    spawn: { exit_code: 0, timed_out: false, network_isolation: false, fs_isolation: false },
  };
  at().sshBootstrap = {
    refuseVaultHost: () => undefined,
    refuseOldClient: () => Promise.resolve(),
    refuseClassicalClient: () => Promise.resolve([]),
    refuseClientWithoutKeyType: () => Promise.resolve(),
    run: () => Promise.resolve(done),
  };
}

interface Refusal {
  at: string;
  /** A failed row of the use's own, as `useSecret` with `action` leaves it. */
  arrange?: () => unknown;
  policy?: InjectionPolicyInput;
  action?: UseSecretAction;
  code: ErrorCode;
  /** The use locks the vault: unlocked again before its row is read. */
  locks?: true;
}

const raw = (): never => {
  throw new Error("boom");
};

describe("every refusal behind the policy's read carries the flag", () => {
  it.each<Refusal>([
    {
      at: "the secret's status",
      arrange: () => engine.revokeSecret(HANDLE),
      code: ErrorCode.SECRET_REVOKED,
    },
    {
      at: "a render entry",
      policy: keyPolicy([ENTRY_ONE]),
      code: ErrorCode.RENDER_ONLY_KEY,
    },
    {
      at: "a bootstrap block",
      policy: { command_allowlist: ["ssh"], ssh_bootstrap: BLOCK },
      code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    },
    {
      at: "another bootstrap's mark",
      arrange: () => storeOf(engine).claimBootstrapMark(id, "another", Date.now()),
      code: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
    },
    {
      at: "a mark this engine holds",
      arrange: () => {
        storeOf(engine).claimBootstrapMark(id, "own", Date.now());
        at().bootstrapHolds.set(id, "own");
      },
      code: ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT,
    },
    {
      at: "docker beside network_isolation",
      policy: { network_isolation: true },
      action: DOCKER,
      code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
    },
    {
      at: "docker beside fs_isolation",
      policy: { fs_isolation: true },
      action: DOCKER,
      code: ErrorCode.FS_ISOLATION_UNAVAILABLE,
    },
    {
      at: "smtp starttls, mail.tls false",
      arrange: () => store({ connection: { mail: { tls: false } } }),
      action: smtp("smtp.example.com", "starttls"),
      code: ErrorCode.INVALID_INPUT,
    },
    {
      at: "imap, mail.tls false",
      arrange: () => store({ connection: { mail: { tls: false } } }),
      action: imap(),
      code: ErrorCode.INVALID_INPUT,
    },
    {
      at: "imap, an account on a password",
      action: imap({ account: "ops@example.com" }),
      code: ErrorCode.INVALID_INPUT,
    },
    {
      at: "an imap operation of no kind",
      action: imap({ operation: { kind: "purge" } }),
      code: ErrorCode.INVALID_INPUT,
    },
    {
      at: "timeout_ms",
      action: unparsed({ ...HTTPS, timeout_ms: 0 }),
      code: ErrorCode.INVALID_INPUT,
    },
    {
      at: "a failed decrypt",
      arrange: () =>
        vi
          .spyOn(at().secretManager, "getSecretValue")
          .mockRejectedValue(VaultError.vaultCorrupted("the value does not decrypt")),
      code: ErrorCode.VAULT_CORRUPTED,
    },
    {
      at: "the net ahead of the decrypt",
      arrange: () => vi.spyOn(storeOf(engine), "readBootstrapMark").mockImplementation(raw),
      code: ErrorCode.INTERNAL_ERROR,
    },
    {
      at: "the net behind the decrypt",
      arrange: () => {
        at().httpInjector = { executeWithSecret: () => Promise.reject(new Error("boom")) };
      },
      policy: { url_allowlist: ["https://api.example.com/*"] },
      code: ErrorCode.INTERNAL_ERROR,
    },
    {
      at: "a connection config, at the guard",
      arrange: () => storeConfigBlob(engine, "connection", id, "{"),
      action: database("db.example.com"),
      code: ErrorCode.VAULT_CORRUPTED,
    },
    {
      at: "a connection config, in its arm",
      arrange: () => storeConfigBlob(engine, "connection", id, "{"),
      action: SSH,
      code: ErrorCode.VAULT_CORRUPTED,
    },
    {
      at: "an mcp config that does not load",
      arrange: () => storeConfigBlob(engine, "mcp", id, "{"),
      action: MCP,
      code: ErrorCode.VAULT_CORRUPTED,
    },
    { at: "no mcp configuration", action: MCP, code: ErrorCode.MCP_SERVER_NOT_CONFIGURED },
    { at: "http outside the url allowlist", code: ErrorCode.URL_NOT_ALLOWED },
    {
      at: "http with a looser response mode",
      policy: { url_allowlist: ["https://api.example.com/*"] },
      action: unparsed({ ...HTTPS, response_mode: "full" }),
      code: ErrorCode.RESPONSE_MODE_NOT_ALLOWED,
    },
    {
      at: "a lock under the use",
      arrange: () => {
        at().httpInjector = {
          executeWithSecret: async () => {
            await engine.lock();
            throw VaultError.vaultLocked();
          },
        };
      },
      policy: { url_allowlist: ["https://api.example.com/*"] },
      code: ErrorCode.VAULT_LOCKED,
      locks: true,
    },
  ])("$at: one failed row, $code", async ({ arrange, policy, action, code, locks }) => {
    await setPolicy(policy);
    await arrange?.();

    await expectVaultError(() => engine.useSecret(HANDLE, action ?? HTTPS), code);

    if (locks) await engine.unlock("password");
    expect(useRows()).toStrictEqual([
      {
        success: false,
        detail: expect.objectContaining({ error: code, pq_key_exchange: true }) as unknown,
      },
    ]);
  });

  it("a failed refresh of an OAuth token: one failed row, OAUTH_REFRESH_FAILED", async () => {
    const made = await engine.createOAuthSecret("mailbox", {
      provider: "google",
      grant_type: "client_credentials",
      token_endpoint: "https://oauth.example.com/token",
      client_id: "cid",
    });
    await engine.completeOAuthFlow(made.secretId, "access", undefined, undefined, made.flowMark);
    await engine.setInjectionPolicy(made.handle, PQ);
    vi.spyOn(at(), "getOAuthAccessToken").mockRejectedValue(
      VaultError.oauthRefreshFailed("the token endpoint refused"),
    );

    await expectVaultError(
      () => engine.useSecret(made.handle, HTTPS),
      ErrorCode.OAUTH_REFRESH_FAILED,
    );

    expect(useRows(made.secretId)).toStrictEqual([
      {
        success: false,
        detail: {
          handle: made.handle,
          context: "http",
          error: ErrorCode.OAUTH_REFRESH_FAILED,
          pq_key_exchange: true,
        },
      },
    ]);
  });

  it("the caller's columns and interface stand beside it, on a row of auditDenied's and on one of auditUse's", async () => {
    registerAgents(engine, "alice");
    grant(engine, id, "alice", ["use"]);
    await setPolicy();

    await expectVaultError(
      () => engine.useSecret(HANDLE, PROCESS, agent("alice")),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    await engine.revokeSecret(HANDLE);
    await expectVaultError(
      () => engine.useSecret(HANDLE, HTTPS, agent("alice")),
      ErrorCode.SECRET_REVOKED,
    );

    const rows = secretUseRows(engine, id).reverse();
    expect(
      rows.map((row) => [row.principal_type, row.principal_id, row.session_id !== null]),
    ).toStrictEqual([
      ["agent", "alice", true],
      ["agent", "alice", true],
    ]);
    expect(rows.map((row) => row.detail)).toStrictEqual([
      {
        handle: HANDLE,
        context: "process",
        error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        interface: "rest",
        pq_key_exchange: true,
      },
      {
        handle: HANDLE,
        context: "http",
        error: ErrorCode.SECRET_REVOKED,
        interface: "rest",
        pq_key_exchange: true,
      },
    ]);
  });

  itSsh(
    "a bootstrap passes the guard, and both of its rows carry it, the secret.revoke row not",
    async () => {
      await setPolicy({ command_allowlist: ["ssh"], ssh_bootstrap: BLOCK });
      installBootstrapSeam();
      refuseNode();
      watch();

      await engine.useSecret(HANDLE, BOOT);

      expect(vi.mocked(pqTlsOptions)).toHaveBeenCalledTimes(0);
      expect(useRows()).toStrictEqual([
        {
          success: true,
          detail: expect.objectContaining({ began: true, pq_key_exchange: true }) as unknown,
        },
        {
          success: true,
          detail: expect.objectContaining({ key: "installed", pq_key_exchange: true }) as unknown,
        },
      ]);
      expect(
        engine
          .queryAudit({ eventType: AuditEventType.SECRET_REVOKE, secretId: id })
          .map((row) => row.detail),
      ).toStrictEqual([{ handle: HANDLE, reason: "ssh_bootstrap" }]);
    },
  );
});

describe("a render whose key's policy holds the field", () => {
  const RENDER: UseSecretAction = unparsed({ type: "sftp", operation: "render", entry: "pem" });
  let slotId: string;

  beforeEach(async () => {
    slotId = await makeApiKey(engine, "bot-token", randomBytes(18).toString("hex"));
    await setPolicy(keyPolicy([ENTRY_ONE]));
    installRenderSeam(engine);
    refuseNode();
  });

  const approve = (policy: InjectionPolicyInput = {}): Promise<void> =>
    engine.setInjectionPolicy("secret://bot-token", {
      render: { entries: [], approvals: [approval(id, ENTRY_ONE)] },
      ...policy,
    });

  itSsh("passes the guard, and the key's row and the slot's carry it", async () => {
    await approve();
    watch();

    await engine.useSecret(HANDLE, RENDER);

    expect(vi.mocked(pqTlsOptions)).toHaveBeenCalledTimes(0);
    for (const of of [id, slotId]) {
      expect(useRows(of)).toStrictEqual([
        {
          success: true,
          detail: expect.objectContaining({
            context: "sftp",
            operation: "render",
            pq_key_exchange: true,
          }) as unknown,
        },
      ]);
    }
  });

  it.skipIf(nativeSsh() === null).each<{
    at: string;
    arrange: () => Promise<void>;
    as?: string;
    code: ErrorCode;
  }>([
    {
      at: "without an approval",
      arrange: () => Promise.resolve(),
      code: ErrorCode.RENDER_NOT_APPROVED,
    },
    {
      at: "under a bootstrap block",
      arrange: () =>
        engine.setInjectionPolicy("secret://bot-token", {
          command_allowlist: ["ssh"],
          ssh_bootstrap: BLOCK,
        }),
      code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    },
    {
      at: "whose own policy does not load",
      arrange: () => {
        storeInjectionPolicyBlob(engine, slotId, undefined, { raw: "{" });
        return Promise.resolve();
      },
      code: ErrorCode.VAULT_CORRUPTED,
    },
    {
      at: "the caller holds no grant on",
      arrange: async () => {
        await approve();
        registerAgents(engine, "alice");
        grant(engine, id, "alice", ["use"]);
      },
      as: "alice",
      code: ErrorCode.ACCESS_DENIED,
    },
  ])("a slot $at: its one failed row carries it, $code", async ({ arrange, as, code }) => {
    await arrange();

    await expectVaultError(
      () => engine.useSecret(HANDLE, RENDER, as === undefined ? undefined : agent(as)),
      ErrorCode.RENDER_SLOT_REFUSED,
    );

    expect(useRows()).toStrictEqual([]);
    expect(useRows(slotId)).toStrictEqual([
      {
        success: false,
        detail: expect.objectContaining({ error: code, pq_key_exchange: true }) as unknown,
      },
    ]);
  });
});

describe("a row written without the policy read carries no flag", () => {
  const flagged = (detail: Record<string, unknown> | null | undefined): boolean =>
    "pq_key_exchange" in (detail as object);

  it("the caller's gate", async () => {
    registerAgents(engine, "alice");
    await setPolicy();

    await expectVaultError(
      () => engine.useSecret(HANDLE, PROCESS, agent("alice")),
      ErrorCode.SECRET_NOT_FOUND,
    );

    expect(useRows().map(({ detail }) => [detail?.["error"], flagged(detail)])).toStrictEqual([
      [ErrorCode.ACCESS_DENIED, false],
    ]);
  });

  it("an unknown handle", async () => {
    await setPolicy();

    await expectVaultError(
      () => engine.useSecret("secret://nope", PROCESS),
      ErrorCode.SECRET_NOT_FOUND,
    );

    expect(
      secretUseRows(engine).map(({ detail }) => [detail?.["error"], flagged(detail)]),
    ).toStrictEqual([[ErrorCode.SECRET_NOT_FOUND, false]]);
  });

  it("a policy that does not load", async () => {
    storeInjectionPolicyBlob(engine, id, undefined, { raw: "{" });

    await expectVaultError(() => engine.useSecret(HANDLE, PROCESS), ErrorCode.VAULT_CORRUPTED);

    expect(useRows().map(({ detail }) => [detail?.["error"], flagged(detail)])).toStrictEqual([
      [ErrorCode.VAULT_CORRUPTED, false],
    ]);
  });

  it("a use whose policy does not hold the field, whose Node is not asked for the groups", async () => {
    await engine.setInjectionPolicy(HANDLE, {});
    watch();

    await expectVaultError(() => engine.useSecret(HANDLE, HTTPS), ErrorCode.URL_NOT_ALLOWED);
    await expectVaultError(() => engine.useSecret(HANDLE, PROCESS), ErrorCode.COMMAND_NOT_ALLOWED);

    expect(vi.mocked(pqTlsOptions)).toHaveBeenCalledTimes(0);
    expect(useRows().map(({ detail }) => [detail?.["error"], flagged(detail)])).toStrictEqual([
      [ErrorCode.URL_NOT_ALLOWED, false],
      [ErrorCode.COMMAND_NOT_ALLOWED, false],
    ]);
  });
});
