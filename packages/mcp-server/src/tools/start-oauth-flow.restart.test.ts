import { createServer } from "node:http";
import type { Server, ServerResponse } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { McpServer } from "@modelcontextprotocol/server";
import {
  inMemoryClientFor,
  silenceTokenlessWarning,
  storeDbOf,
  stubbedDerivations,
} from "@harpoc/test-utils";
import type { CertManager } from "@harpoc/cert-manager";
import { VaultEngine } from "@harpoc/core";
import { DeviceCodeFlow, OAuthManager } from "@harpoc/oauth-proxy";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { createMcpServer } from "../server.js";

vi.mock("../../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

/**
 * The tool's flows on a real engine, restarted by whoever else starts one on
 * it: a manager of its own, as REST beside MCP holds, and the tool's
 * authorization-code grant, which starts through the engine and leaves the
 * browser leg to `harpoc oauth connect`.
 */

silenceTokenlessWarning();

/** Each row builds a real engine and runs flows over loopback, which a loaded runner takes past the package's 5 s. */
const ROW_TIMEOUT_MS = 30_000;
const SETTLED = { timeout: 10_000 };

const NAME = "gh-app";
const HANDLE = `secret://${NAME}`;
const AUTH_ENDPOINT = "https://idp.example.com/authorize";
const TOOL_ACCESS_TOKEN = "S3CRET-TOKEN-tool-flow";
const RESTART_ACCESS_TOKEN = "S3CRET-TOKEN-restart";
const SUPERSEDED = {
  code: ErrorCode.OAUTH_FLOW_FAILED,
  message: "OAuth flow failed: OAuth flow superseded",
};
const REFUSED_ROW = {
  success: false,
  detail: { status: "pending", error: ErrorCode.OAUTH_FLOW_FAILED },
};

interface Statements {
  prepare(sql: string): { get(...params: unknown[]): unknown };
}

let endpoint: Server;
let endpointUrl = "";
let releasePoll: (() => void) | undefined;

let tempDir = "";
let engine: VaultEngine;
let server: McpServer;
let errors: unknown[];

function answer(res: ServerResponse, body: Record<string, unknown>): void {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

beforeAll(async () => {
  endpoint = createServer((req, res) => {
    req.resume();
    if (req.url === "/device") {
      answer(res, {
        device_code: "dc-1",
        user_code: "USER-1",
        verification_uri: "https://idp.example.com/device",
        interval: 1,
        expires_in: 600,
      });
    } else if (req.url === "/restart") {
      answer(res, { access_token: RESTART_ACCESS_TOKEN, expires_in: 3600 });
    } else {
      releasePoll = () => {
        answer(res, { access_token: TOOL_ACCESS_TOKEN, expires_in: 3600 });
      };
    }
  });
  await new Promise<void>((resolve) => endpoint.listen(0, "127.0.0.1", () => resolve()));
  endpointUrl = `http://127.0.0.1:${String((endpoint.address() as { port: number }).port)}`;
});

afterAll(async () => {
  endpoint.closeAllConnections();
  await new Promise<void>((resolve) => endpoint.close(() => resolve()));
});

beforeEach(async () => {
  vi.spyOn(
    DeviceCodeFlow.prototype as unknown as { sleep: () => Promise<void> },
    "sleep",
  ).mockResolvedValue(undefined);
  releasePoll = undefined;
  errors = [];
  tempDir = mkdtempSync(join(tmpdir(), "harpoc-mcp-oauth-restart-"));
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
    sessionMode: "memory",
  });
  await engine.initVault("password");
  server = createMcpServer({
    engine,
    allowTokenless: true,
    oauthManager: new OAuthManager(engine, {
      callbackPort: 0,
      onBackgroundFlowError: (_secretId, err) => {
        errors.push(err);
      },
    }),
    certManager: {} as unknown as CertManager,
  });
}, ROW_TIMEOUT_MS);

afterEach(async () => {
  await server.close();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  vi.restoreAllMocks();
});

async function startByTool(grant: "device_code" | "authorization_code"): Promise<string> {
  const result = await (
    await inMemoryClientFor(server)
  ).callTool("start_oauth_flow", {
    name: NAME,
    provider: "custom",
    grant_type: grant,
    client_id: `${grant}-client`,
    token_endpoint: `${endpointUrl}/token`,
    ...(grant === "device_code"
      ? { device_authorization_endpoint: `${endpointUrl}/device` }
      : { auth_endpoint: AUTH_ENDPOINT }),
  });
  expect(result.isError).toBeUndefined();
  return (result.content[0] as { text: string }).text;
}

async function heldPoll(): Promise<() => void> {
  await vi.waitFor(() => expect(releasePoll === undefined).toBe(false), SETTLED);
  return releasePoll as () => void;
}

async function startByAnotherManager(): Promise<{ authorize: () => Promise<void> }> {
  const config: OAuthProviderConfig = {
    provider: "custom",
    grant_type: "authorization_code",
    client_id: "restart-client",
    auth_endpoint: AUTH_ENDPOINT,
    token_endpoint: `${endpointUrl}/restart`,
  };
  const start = await new OAuthManager(engine, {
    callbackPort: 0,
  }).startAuthorizationCodeDeferred(NAME, config);
  return {
    authorize: async () => {
      const { searchParams } = new URL(start.authUrl);
      const callback = new URL(searchParams.get("redirect_uri") as string);
      callback.searchParams.set("code", "redirect-code");
      callback.searchParams.set("state", searchParams.get("state") as string);
      expect((await fetch(callback)).status).toBe(200);
      await start.completion;
    },
  };
}

async function storedFlow(): Promise<unknown> {
  return storeDbOf<Statements>(engine)
    .prepare(
      `SELECT s.status, o.grant_type, o.token_endpoint, o.access_token_encrypted IS NOT NULL AS has_access
         FROM secrets s JOIN oauth_tokens o ON o.secret_id = s.id WHERE s.id = ?`,
    )
    .get(await engine.resolveSecretId(HANDLE));
}

async function callbackRows(): Promise<unknown[]> {
  const secretId = await engine.resolveSecretId(HANDLE);
  return engine
    .queryAudit({ secretId, eventType: AuditEventType.OAUTH_CALLBACK })
    .map(({ success, detail }) => ({ success, detail }));
}

describe(
  "start_oauth_flow — a flow restarted on the same engine",
  { timeout: ROW_TIMEOUT_MS },
  () => {
    it("the Argon2 stub answers the engine's key derivations", () => {
      expect(stubbedDerivations()).toBeGreaterThan(0);
    });

    it("control: a device flow started by the tool and left alone completes", async () => {
      await startByTool("device_code");

      (await heldPoll())();

      await vi.waitFor(async () => {
        expect(await storedFlow()).toMatchObject({ status: "active", has_access: 1 });
      }, SETTLED);
      expect(errors).toHaveLength(0);
    });

    it("a flow started by the tool and restarted by a manager is not completed by the tool's first completion", async () => {
      await startByTool("device_code");
      const release = await heldPoll();
      const restart = await startByAnotherManager();
      const restarted = {
        status: "pending",
        grant_type: "authorization_code",
        token_endpoint: `${endpointUrl}/restart`,
        has_access: 0,
      };

      release();
      await vi.waitFor(async () => expect(await callbackRows()).toHaveLength(1), SETTLED);

      expect(await callbackRows()).toEqual([REFUSED_ROW]);
      expect(await storedFlow()).toEqual(restarted);
      await vi.waitFor(() => expect(errors).toHaveLength(1), SETTLED);
      expect(errors[0]).toMatchObject(SUPERSEDED);

      await restart.authorize();
      expect(await storedFlow()).toEqual({ ...restarted, status: "active", has_access: 1 });
    });

    it("a manager's flow restarted by the tool's authorization_code grant is not completed by the manager, and a connect after it completes", async () => {
      await startByTool("device_code");
      const release = await heldPoll();
      const text = await startByTool("authorization_code");

      release();
      await vi.waitFor(async () => expect(await callbackRows()).toHaveLength(1), SETTLED);

      expect(await callbackRows()).toEqual([REFUSED_ROW]);
      expect(await storedFlow()).toEqual({
        status: "pending",
        grant_type: "authorization_code",
        token_endpoint: `${endpointUrl}/token`,
        has_access: 0,
      });
      await vi.waitFor(() => expect(errors).toHaveLength(1), SETTLED);
      expect(errors[0]).toMatchObject(SUPERSEDED);
      expect(Object.keys(JSON.parse(text) as object).sort()).toEqual([
        "handle",
        "message",
        "status",
      ]);

      await (await startByAnotherManager()).authorize();
      expect(await storedFlow()).toMatchObject({ status: "active", has_access: 1 });
      expect(await engine["getOAuthAccessToken"](await engine.resolveSecretId(HANDLE))).toBe(
        RESTART_ACCESS_TOKEN,
      );
    });
  },
);
