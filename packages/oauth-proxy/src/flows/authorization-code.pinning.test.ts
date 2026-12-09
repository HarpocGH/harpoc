import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthorizationCodeFlow } from "./authorization-code.js";

const PIN = vi.hoisted(() => ({ host: "token.pinned.test" }));
const PINNED_ACCESS_TOKEN = "pinned-exchange-access-token";

// The .test name never resolves in real DNS: the exchange reaches the server
// only through the addresses the validator answered for it.
vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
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

beforeAll(async () => {
  server = createServer((req, res) => {
    hosts.push(req.headers.host);
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ access_token: PINNED_ACCESS_TOKEN, expires_in: 3600 }));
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

beforeEach(() => {
  hosts.length = 0;
});

describe("AuthorizationCodeFlow.handleCallback — the code exchange is pinned to the addresses validateUrl answered", () => {
  it("a token endpoint whose name is pinned to the server is reached there, the Host header kept", async () => {
    const result = await new AuthorizationCodeFlow().handleCallback(
      "pinned-code",
      {
        provider: "custom",
        grant_type: "authorization_code",
        token_endpoint: `http://${PIN.host}:${port}/token`,
        auth_endpoint: "https://example.com/auth",
        client_id: "pinned-client",
        client_secret: "pinned-client-secret",
      },
      "http://localhost:19876/oauth/callback",
      "pinned-verifier",
    );

    expect(hosts).toEqual([`${PIN.host}:${port}`]);
    expect(result.access_token).toBe(PINNED_ACCESS_TOKEN);
  });
});
