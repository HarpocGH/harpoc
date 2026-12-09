import { createServer } from "node:http";
import type { Server } from "node:http";
import { mkdirSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { VaultEngine } from "./vault-engine.js";

const PIN = vi.hoisted(() => ({ host: "token.pinned.test" }));
const REFRESHED_ACCESS_TOKEN = "pinned-refreshed-access-token";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

// The .test name never resolves in real DNS: the refresh reaches the server
// only through the addresses the validator answered for it.
vi.mock("./injection/url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/url-validator.js")>();
  return {
    ...actual,
    validateUrl: vi.fn(async (...args: Parameters<typeof actual.validateUrl>) => {
      const url = new URL(args[0]);
      return url.hostname === PIN.host
        ? { url, resolvedAddresses: ["127.0.0.1"] }
        : actual.validateUrl(...args);
    }),
  };
});

const hosts: (string | undefined)[] = [];
let server: Server;
let port: number;
let tempDir: string;
let engine: VaultEngine;

beforeAll(async () => {
  server = createServer((req, res) => {
    hosts.push(req.headers.host);
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ access_token: REFRESHED_ACCESS_TOKEN, expires_in: 3600 }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) =>
    server.close((err) => (err ? reject(err) : resolve())),
  );
});

beforeEach(async () => {
  hosts.length = 0;
  tempDir = join(tmpdir(), `harpoc-oauth-pin-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("refreshOAuthToken — the POST is pinned to the addresses validateUrl answered", () => {
  it("a stored endpoint whose name is pinned to the server is refreshed there, the Host header kept", async () => {
    const { secretId } = await engine.createOAuthSecret("pinned", {
      provider: "github",
      grant_type: "authorization_code",
      token_endpoint: `http://${PIN.host}:${port}/token`,
      auth_endpoint: "https://github.com/login/oauth/authorize",
      client_id: "pinned-client-id",
      client_secret: "pinned-client-secret",
    });
    await engine.completeOAuthFlow(secretId, "old-access", "old-refresh", Date.now() - 1000);

    const expiresAt = await engine.refreshOAuthToken(secretId);

    expect(hosts).toEqual([`${PIN.host}:${port}`]);
    expect(engine.getOAuthTokenStatus(secretId).access_token_expires_at).toBe(expiresAt);
    expect(await engine["getOAuthAccessToken"](secretId)).toBe(REFRESHED_ACCESS_TOKEN);
  });
});
