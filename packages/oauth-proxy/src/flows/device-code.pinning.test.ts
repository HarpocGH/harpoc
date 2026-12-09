import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { validateUrl } from "@harpoc/core";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { DeviceCodeFlow } from "./device-code.js";

const PIN = vi.hoisted(() => ({ host: "token.pinned.test" }));
const PINNED_DEVICE_CODE = "pinned-device-code";
const PINNED_ACCESS_TOKEN = "pinned-device-access-token";

// The .test name never resolves in real DNS: each request reaches the server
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

const seen: { path: string | undefined; host: string | undefined }[] = [];
const tokenErrors: string[] = [];
let server: Server;
let port: number;

beforeAll(async () => {
  server = createServer((req, res) => {
    seen.push({ path: req.url, host: req.headers.host });
    req.resume();
    req.on("end", () => {
      if (req.url === "/device") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            device_code: PINNED_DEVICE_CODE,
            user_code: "USER-1",
            verification_uri: "https://example.com/device",
            interval: 5,
            expires_in: 900,
          }),
        );
        return;
      }
      const error = tokenErrors.shift();
      if (error !== undefined) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error }));
        return;
      }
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
  seen.length = 0;
  tokenErrors.length = 0;
  vi.mocked(validateUrl).mockClear();
});

function config(): OAuthProviderConfig {
  return {
    provider: "custom",
    grant_type: "device_code",
    token_endpoint: `http://${PIN.host}:${port}/token`,
    device_authorization_endpoint: `http://${PIN.host}:${port}/device`,
    client_id: "pinned-device-client",
  };
}

function unwaitingFlow(): DeviceCodeFlow {
  const flow = new DeviceCodeFlow();
  vi.spyOn(flow as unknown as { sleep: () => Promise<void> }, "sleep").mockResolvedValue(undefined);
  return flow;
}

function tokenRequest(): { path: string; host: string } {
  return { path: "/token", host: `${PIN.host}:${port}` };
}

describe("DeviceCodeFlow.startFlow — the device authorization is pinned to the addresses validateUrl answered", () => {
  it("a device authorization endpoint whose name is pinned to the server is reached there, the Host header kept", async () => {
    const result = await new DeviceCodeFlow().startFlow(config());

    expect(seen).toEqual([{ path: "/device", host: `${PIN.host}:${port}` }]);
    expect(result.device_code).toBe(PINNED_DEVICE_CODE);
  });
});

describe("DeviceCodeFlow.pollForToken — every POST is pinned to the addresses validated before the loop", () => {
  it("a token endpoint whose name is pinned to the server is reached there, the Host header kept", async () => {
    const result = await unwaitingFlow().pollForToken(PINNED_DEVICE_CODE, 5, config(), 900);

    expect(seen).toEqual([tokenRequest()]);
    expect(result.access_token).toBe(PINNED_ACCESS_TOKEN);
  });

  it.each(["authorization_pending", "slow_down"])(
    "after an answer of %s the next POST reaches the server under the pinned name",
    async (error) => {
      tokenErrors.push(error);

      const result = await unwaitingFlow().pollForToken(PINNED_DEVICE_CODE, 5, config(), 900);

      expect(seen).toEqual([tokenRequest(), tokenRequest()]);
      expect(result.access_token).toBe(PINNED_ACCESS_TOKEN);
    },
  );

  it("the poll validates its token endpoint once, before its loop", async () => {
    tokenErrors.push("authorization_pending", "slow_down");

    const result = await unwaitingFlow().pollForToken(PINNED_DEVICE_CODE, 5, config(), 900);

    expect(vi.mocked(validateUrl).mock.calls).toEqual([[`http://${PIN.host}:${port}/token`]]);
    expect(seen).toEqual([tokenRequest(), tokenRequest(), tokenRequest()]);
    expect(result.access_token).toBe(PINNED_ACCESS_TOKEN);
  });
});
