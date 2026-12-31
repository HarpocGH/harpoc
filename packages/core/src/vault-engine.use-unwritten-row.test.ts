import { createServer } from "node:http";
import type { Server } from "node:http";
import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { OAuthProviderConfig, UseSecretAction } from "@harpoc/shared";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import {
  installRenderSeam,
  registerAgents,
  registryOf,
  seedLiveStdioEntry,
  storeOf,
} from "./__fixtures__/engine-seams.js";
import {
  agent,
  BOT,
  bytes,
  draw,
  grant,
  HOOK_TIMEOUT_MS,
  internals,
  KEY,
} from "./__fixtures__/render-suite.js";
import { STDIO_CONFIG } from "./injection/__fixtures__/mcp-downstream.js";
import {
  preferNativeSsh,
  resolveNativeSshClient,
} from "./injection/__fixtures__/native-ssh-client.js";
import { approval, ENTRY_ONE, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import { BLOCK, BOOT } from "./injection/__fixtures__/ssh-public-keys.js";
import type { SqliteStore } from "./storage/sqlite-store.js";
import type { SshBootstrapSeam } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

// A bootstrap and a render resolve `ssh` as the product does; a host without the native client skips their rows.
preferNativeSsh();
const SSH = resolveNativeSshClient("ssh");
const itSsh = it.skipIf(SSH === null);

const ALICE = agent("alice");
const PW = "secret://pw";
const HTTP = { type: "http", method: "GET", url: "https://api.example.com/" } as UseSecretAction;
const RENDER = { type: "sftp", operation: "render", entry: ENTRY_ONE.name } as UseSecretAction;

let tempDir: string;
let engine: VaultEngine;
let tokenServer: Server;
let tokenUrl: string;

beforeAll(async () => {
  tokenServer = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ access_token: "a2", refresh_token: "r2", expires_in: 3600 }));
  });
  await new Promise<void>((resolve) => {
    tokenServer.listen(0, "127.0.0.1", () => resolve());
  });
  tokenUrl = `http://127.0.0.1:${(tokenServer.address() as { port: number }).port}`;
});

afterAll(() => {
  tokenServer.close();
});

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-unwritten-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  registerAgents(engine, "alice");
}, HOOK_TIMEOUT_MS);

afterEach(async () => {
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function store(): SqliteStore {
  return storeOf(engine);
}

function failFirstRowOf(eventType: AuditEventType): void {
  const live = store();
  const insert = live.insertAuditEvent.bind(live);
  let failed = false;
  vi.spyOn(live, "insertAuditEvent").mockImplementation(
    (...args: Parameters<SqliteStore["insertAuditEvent"]>) => {
      if (!failed && args[0].event_type === eventType) {
        failed = true;
        throw new Error("audit unavailable");
      }
      return insert(...args);
    },
  );
}

function useErrors(secretId: string): unknown[] {
  return engine
    .queryAudit({ eventType: AuditEventType.SECRET_USE, secretId })
    .map((row) => row.detail?.error);
}

async function makeSecret(handle: string): Promise<string> {
  await engine.createSecret({
    name: handle.slice("secret://".length),
    type: "api_key",
    value: bytes(draw()),
  });
  return engine.resolveSecretId(handle);
}

async function renderKey(): Promise<{ keyId: string; botId: string }> {
  const keyId = await makeSecret(KEY);
  const botId = await makeSecret(BOT);
  await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY_ONE]));
  grant(engine, keyId, "alice", ["use"]);
  installRenderSeam(engine);
  return { keyId, botId };
}

describe("the use path reads a row it could not write as a fault, as it read the raw error", () => {
  it("an auto-refresh whose row cannot be written answers OAUTH_REFRESH_FAILED", async () => {
    const provider: OAuthProviderConfig = {
      provider: "github",
      grant_type: "authorization_code",
      token_endpoint: tokenUrl,
      auth_endpoint: "https://github.com/login/oauth/authorize",
      client_id: "client-id",
      client_secret: "client-secret",
    };
    const { handle, secretId, flowMark } = await engine.createOAuthSecret("oauth", provider);
    await engine.completeOAuthFlow(secretId, "a1", "r1", Date.now() - 1000, flowMark);
    failFirstRowOf(AuditEventType.OAUTH_REFRESH);

    await expectVaultError(() => engine.useSecret(handle, HTTP), ErrorCode.OAUTH_REFRESH_FAILED);
  });

  it("a downstream spawn whose row cannot be written answers MCP_CONNECT_FAILED", async () => {
    const secretId = await makeSecret("secret://mcp");
    await engine.setInjectionPolicy(
      "secret://mcp",
      { command_allowlist: [process.execPath] },
      { acknowledge_interpreters: true },
    );
    await engine.setMcpServerConfig("secret://mcp", STDIO_CONFIG);
    failFirstRowOf(AuditEventType.MCP_SPAWN);

    await expectVaultError(
      () => engine.useSecret("secret://mcp", { type: "mcp", server: "test-mcp", tool: "echo" }),
      ErrorCode.MCP_CONNECT_FAILED,
    );
    expect(registryOf(engine).get(secretId)).toBeUndefined();
  });

  itSsh(
    "a bootstrap's claim whose expiry row cannot be written leaves the net's one row",
    async () => {
      const secretId = await makeSecret(PW);
      await engine.setInjectionPolicy(PW, { command_allowlist: ["ssh"], ssh_bootstrap: BLOCK });
      internals<{ sshBootstrap: SshBootstrapSeam }>(engine).sshBootstrap = {
        refuseVaultHost: () => undefined,
        refuseOldClient: () => Promise.resolve(),
        refuseClassicalClient: () => Promise.resolve([]),
        refuseClientWithoutKeyType: () => Promise.resolve(),
        run: () => Promise.reject(new Error("the claim refuses before the run")),
      };
      const manager = internals(engine).secretManager;
      const decrypt = manager.getSecretValue.bind(manager);
      vi.spyOn(manager, "getSecretValue").mockImplementation(async (...args) => {
        const value = await decrypt(...args);
        store().updateSecret(secretId, { expires_at: Date.now() - 1 });
        failFirstRowOf(AuditEventType.SECRET_EXPIRE);
        return value;
      });

      await expectVaultError(() => engine.useSecret(PW, BOOT), ErrorCode.INTERNAL_ERROR);

      expect(useErrors(secretId)).toStrictEqual([ErrorCode.INTERNAL_ERROR]);
    },
  );

  itSsh(
    "a render slot whose grant refusal row cannot be written leaves the slot's one row",
    async () => {
      const { botId } = await renderKey();
      failFirstRowOf(AuditEventType.SECRET_USE);

      await expectVaultError(
        () => engine.useSecret(KEY, RENDER, ALICE),
        ErrorCode.RENDER_SLOT_REFUSED,
      );

      expect(useErrors(botId)).toStrictEqual([ErrorCode.INTERNAL_ERROR]);
    },
  );

  itSsh(
    "a render slot whose bootstrap refusal row cannot be written leaves the slot's one row",
    async () => {
      const { botId } = await renderKey();
      grant(engine, botId, "alice", ["use"]);
      await engine.setInjectionPolicy(BOT, { ssh_bootstrap: BLOCK });
      failFirstRowOf(AuditEventType.SECRET_USE);

      await expectVaultError(
        () => engine.useSecret(KEY, RENDER, ALICE),
        ErrorCode.RENDER_SLOT_REFUSED,
      );

      expect(useErrors(botId)).toStrictEqual([ErrorCode.INTERNAL_ERROR]);
    },
  );

  itSsh(
    "a render's end of the key's child whose row cannot be written leaves the net's own text",
    async () => {
      const { keyId, botId } = await renderKey();
      grant(engine, botId, "alice", ["use"]);
      await engine.setInjectionPolicy(BOT, {
        render: { entries: [], approvals: [approval(keyId, ENTRY_ONE)] },
      });
      await seedLiveStdioEntry(engine, keyId);
      vi.spyOn(internals(engine).secretManager, "getSecretValue").mockRejectedValueOnce(
        VaultError.secretRevoked(),
      );
      failFirstRowOf(AuditEventType.MCP_TERMINATE);

      const err = await expectVaultError(
        () => engine.useSecret(KEY, RENDER, ALICE),
        ErrorCode.INTERNAL_ERROR,
      );

      expect(err.message).toBe("the injection context failed unexpectedly");
    },
  );
});
