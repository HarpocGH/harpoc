import { beforeEach, describe, expect, it, vi } from "vitest";
import { pinnedPost, validateUrl } from "@harpoc/core";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { AuthorizationCodeFlow } from "./authorization-code.js";
import { ClientCredentialsFlow } from "./client-credentials.js";
import { DeviceCodeFlow } from "./device-code.js";
import { useImmediatePolls } from "../__fixtures__/oauth-manager-fixtures.js";

/**
 * `beforeRequest`, the last parameter of the three flows: what is asked there is asked of the
 * very request that carries the client secret, so nothing may come between the two.
 */

vi.mock("@harpoc/core", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@harpoc/core")>()),
  validateUrl: vi.fn(),
  pinnedPost: vi.fn(),
}));

const PENDING_ANSWER = { status: 400, text: JSON.stringify({ error: "authorization_pending" }) };
const TOKEN_ANSWER = { status: 200, text: JSON.stringify({ access_token: "answer-token" }) };

const CONFIG: OAuthProviderConfig = {
  provider: "custom",
  grant_type: "authorization_code",
  token_endpoint: "https://provider.example/token",
  client_id: "hook-client",
  client_secret: "hook-secret",
};

const FLOWS: {
  flow: string;
  run: (beforeRequest: () => void) => Promise<unknown>;
  requests: number;
}[] = [
  {
    flow: "the code exchange",
    run: (ask) =>
      new AuthorizationCodeFlow().handleCallback(
        "code",
        CONFIG,
        "http://localhost/cb",
        "verifier",
        ask,
      ),
    requests: 1,
  },
  {
    flow: "the client-credentials request",
    run: (ask) => new ClientCredentialsFlow().authenticate(CONFIG, ask),
    requests: 1,
  },
  {
    flow: "a device poll",
    run: (ask) => new DeviceCodeFlow().pollForToken("dc", 1, CONFIG, 600, undefined, ask),
    requests: 2,
  },
];

const steps: string[] = [];

beforeEach(() => {
  steps.length = 0;
  vi.mocked(validateUrl)
    .mockReset()
    .mockImplementation(async (url) => {
      steps.push("validated");
      return { url: new URL(url), resolvedAddresses: ["192.0.2.1"] };
    });
  vi.mocked(pinnedPost).mockReset();
});

describe("a flow's beforeRequest", () => {
  useImmediatePolls();

  it.each(FLOWS)(
    "$flow: asked ahead of each request, behind the endpoint's validation and in the request's own turn",
    async ({ run, requests }) => {
      let sent = 0;
      vi.mocked(pinnedPost).mockImplementation(async () => {
        steps.push("sent");
        sent += 1;
        return sent < requests ? PENDING_ANSWER : TOKEN_ANSWER;
      });

      await run(() => {
        steps.push("asked");
        queueMicrotask(() => steps.push("the turn ended"));
      });

      expect(steps).toEqual([
        "validated",
        ...Array.from({ length: requests }, () => ["asked", "sent", "the turn ended"]).flat(),
      ]);
    },
  );

  it.each(FLOWS)("$flow: what it throws leaves as thrown, and nothing is sent", async ({ run }) => {
    const refusal = new Error("asked and refused");
    vi.mocked(pinnedPost).mockResolvedValue(TOKEN_ANSWER);

    await expect(
      run(() => {
        throw refusal;
      }),
    ).rejects.toBe(refusal);

    expect(vi.mocked(pinnedPost)).toHaveBeenCalledTimes(0);
  });
});
