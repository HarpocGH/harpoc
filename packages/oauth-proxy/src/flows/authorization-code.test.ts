import { createServer } from "node:http";
import type { Server } from "node:http";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { pinnedPost } from "@harpoc/core";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { AuthorizationCodeFlow } from "./authorization-code.js";
import { generateCodeChallenge } from "../pkce.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import {
  closingHandler,
  falsyValues,
  fetchFailures,
  jsonTextHandler,
  nonObjectAnswers,
  nonStringValues,
  redirectingHandler,
  secondsAnswers,
} from "../__fixtures__/oauth-manager-fixtures.js";

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, pinnedPost: vi.fn(actual.pinnedPost) };
});

const MARKER = "zq-foreign-text-marker";
const ANSWER_ACCESS_TOKEN = "answer-access-token";

let tokenServer: Server;
let tokenServerUrl: string;
let tokenHandler: (
  req: import("node:http").IncomingMessage,
  res: import("node:http").ServerResponse,
) => void;

beforeAll(async () => {
  tokenServer = createServer((req, res) => {
    tokenHandler(req, res);
  });
  await new Promise<void>((resolve) => {
    tokenServer.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = tokenServer.address() as { port: number };
  tokenServerUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(() => {
  tokenServer.close();
});

function makeConfig(overrides?: Partial<OAuthProviderConfig>): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: tokenServerUrl,
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "test-client-id",
    client_secret: "test-client-secret",
    scopes: ["repo", "user"],
    ...overrides,
  };
}

describe("AuthorizationCodeFlow.startFlow", () => {
  const flow = new AuthorizationCodeFlow();
  const redirectUri = "http://localhost:19876/oauth/callback";

  it("constructs auth URL with required parameters", () => {
    const config = makeConfig();
    const result = flow.startFlow(config, redirectUri);

    const url = new URL(result.auth_url);
    expect(url.origin + url.pathname).toBe("https://github.com/login/oauth/authorize");
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("client_id")).toBe("test-client-id");
    expect(url.searchParams.get("redirect_uri")).toBe(redirectUri);
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  });

  it("includes PKCE code_challenge", () => {
    const result = flow.startFlow(makeConfig(), redirectUri);
    const url = new URL(result.auth_url);

    expect(url.searchParams.get("code_challenge")).toBeTruthy();
    expect(url.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("generates unique state per call", () => {
    const r1 = flow.startFlow(makeConfig(), redirectUri);
    const r2 = flow.startFlow(makeConfig(), redirectUri);
    expect(r1.state).not.toBe(r2.state);
  });

  it("state is 64-character hex string (32 random bytes)", () => {
    const result = flow.startFlow(makeConfig(), redirectUri);
    expect(result.state).toHaveLength(64);
    expect(result.state).toMatch(/^[0-9a-f]+$/);
  });

  it("returns code_verifier for token exchange", () => {
    const result = flow.startFlow(makeConfig(), redirectUri);
    expect(result.code_verifier).toHaveLength(43);
    expect(result.code_verifier).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("includes scopes joined by space", () => {
    const result = flow.startFlow(makeConfig(), redirectUri);
    const url = new URL(result.auth_url);
    expect(url.searchParams.get("scope")).toBe("repo user");
  });

  it("omits scope if no scopes configured", () => {
    const result = flow.startFlow(makeConfig({ scopes: undefined }), redirectUri);
    const url = new URL(result.auth_url);
    expect(url.searchParams.get("scope")).toBeNull();
  });

  it("throws when auth_endpoint is missing", async () => {
    await expectVaultError(
      () => flow.startFlow(makeConfig({ auth_endpoint: undefined }), redirectUri),
      ErrorCode.OAUTH_FLOW_FAILED,
    );
  });
});

describe("AuthorizationCodeFlow.handleCallback", () => {
  const flow = new AuthorizationCodeFlow();
  const redirectUri = "http://localhost:19876/oauth/callback";

  it("exchanges code for tokens", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          access_token: "gh-access-token",
          refresh_token: "gh-refresh-token",
          expires_in: 7200,
        }),
      );
    };

    const config = makeConfig();
    const result = await flow.handleCallback("auth-code-123", config, redirectUri, "verifier123");

    expect(result.access_token).toBe("gh-access-token");
    expect(result.refresh_token).toBe("gh-refresh-token");
    expect(result.expires_in).toBe(7200);
  });

  it("handles response without refresh_token", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ access_token: "tok-only" }));
    };

    const result = await flow.handleCallback("code", makeConfig(), redirectUri, "v");
    expect(result.access_token).toBe("tok-only");
    expect(result.refresh_token).toBeUndefined();
    expect(result.expires_in).toBeUndefined();
  });

  it("throws OAUTH_TOKEN_EXCHANGE_FAILED on HTTP error", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_grant" }));
    };

    await expect(
      flow.handleCallback("bad-code", makeConfig(), redirectUri, "v"),
    ).rejects.toMatchObject({ code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED });
  });

  it("throws when response has no access_token", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ token_type: "bearer" }));
    };

    await expect(flow.handleCallback("code", makeConfig(), redirectUri, "v")).rejects.toMatchObject(
      { code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED },
    );
  });

  it("rejects a private-address token_endpoint before the client_secret is sent", async () => {
    await expect(
      flow.handleCallback(
        "code",
        makeConfig({ token_endpoint: "https://192.168.1.1/token" }),
        redirectUri,
        "v",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSRF_BLOCKED });
  });

  it("rejects a non-loopback plain-HTTP token_endpoint", async () => {
    await expect(
      flow.handleCallback(
        "code",
        makeConfig({ token_endpoint: "http://169.254.169.254/token" }),
        redirectUri,
        "v",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_HTTPS_REQUIRED });
  });
});

describe("AuthorizationCodeFlow.handleCallback — a token endpoint it cannot use is named in fixed words", () => {
  const flow = new AuthorizationCodeFlow();
  const redirectUri = "http://localhost:19876/oauth/callback";

  afterEach(() => {
    vi.mocked(pinnedPost).mockReset();
  });

  it("the POST carries the configuration's pq_key_exchange, its refusal left as itself", async () => {
    vi.mocked(pinnedPost).mockClear();
    tokenHandler = jsonTextHandler(JSON.stringify({ access_token: ANSWER_ACCESS_TOKEN }));

    await flow.handleCallback("code", makeConfig(), redirectUri, "v");
    const refusal = await expectVaultError(
      () => flow.handleCallback("code", makeConfig({ pq_key_exchange: true }), redirectUri, "v"),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
    expect(vi.mocked(pinnedPost).mock.calls.map((call) => call[3])).toStrictEqual([
      { pqKeyExchange: false },
      { pqKeyExchange: true },
    ]);
  });

  it("a token endpoint that closes the socket reads its code", async () => {
    tokenHandler = closingHandler;

    const err = await expectVaultError(
      () => flow.handleCallback("code", makeConfig(), redirectUri, "v"),
      ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    );

    expect(err.message).toBe(
      "OAuth token exchange failed: the token endpoint could not be reached (UND_ERR_SOCKET)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it.each(fetchFailures(MARKER))(
    "a POST that fails names a code, never fetch's text — $what",
    async ({ thrown, word }) => {
      vi.mocked(pinnedPost).mockRejectedValue(thrown());

      const err = await expectVaultError(
        () => flow.handleCallback("code", makeConfig(), redirectUri, "v"),
        ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        `OAuth token exchange failed: the token endpoint could not be reached (${word})`,
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it("a token endpoint that answers 307 is not followed", async () => {
    const redirecting = redirectingHandler();
    tokenHandler = redirecting.handler;

    const err = await expectVaultError(
      () => flow.handleCallback("code", makeConfig(), redirectUri, "v"),
      ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    );

    expect(err.message).toBe(
      "OAuth token exchange failed: the token endpoint answered with a redirect",
    );
    expect(redirecting.followed()).toBe(0);
  });

  it.each(nonObjectAnswers(MARKER))(
    "an answer whose JSON is no object reads as invalid JSON — $what",
    async ({ answer }) => {
      tokenHandler = jsonTextHandler(answer);

      const err = await expectVaultError(
        () => flow.handleCallback("code", makeConfig(), redirectUri, "v"),
        ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth token exchange failed: Invalid JSON response from token endpoint",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("AuthorizationCodeFlow.handleCallback — a token the answer holds is taken only as a string", () => {
  const flow = new AuthorizationCodeFlow();
  const redirectUri = "http://localhost:19876/oauth/callback";

  it.each(nonStringValues(MARKER))(
    "an access_token that is $what ends the exchange: the token endpoint's answer holds no usable token",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(JSON.stringify({ access_token: value }));

      const err = await expectVaultError(
        () => flow.handleCallback("code", makeConfig(), redirectUri, "v"),
        ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth token exchange failed: the token endpoint's answer holds no usable token",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it.each(nonStringValues(MARKER))(
    "a refresh_token that is $what ends the exchange: the token endpoint's answer holds no usable token",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(JSON.stringify({ access_token: "tok", refresh_token: value }));

      const err = await expectVaultError(
        () => flow.handleCallback("code", makeConfig(), redirectUri, "v"),
        ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth token exchange failed: the token endpoint's answer holds no usable token",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it.each(falsyValues())(
    "a refresh_token that is $what leaves the result without one",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(JSON.stringify({ access_token: "tok", refresh_token: value }));

      const result = await flow.handleCallback("code", makeConfig(), redirectUri, "v");

      expect(result.access_token).toBe("tok");
      expect(result.refresh_token).toBeUndefined();
    },
  );
});

describe("AuthorizationCodeFlow.handleCallback — an answer's expires_in", () => {
  const flow = new AuthorizationCodeFlow();
  const redirectUri = "http://localhost:19876/oauth/callback";

  it.each(secondsAnswers())("an expires_in of $what reads $seconds", async ({ raw, seconds }) => {
    tokenHandler = jsonTextHandler(`{"access_token":"${ANSWER_ACCESS_TOKEN}","expires_in":${raw}}`);

    const result = await flow.handleCallback("code", makeConfig(), redirectUri, "v");

    expect(result.expires_in).toBe(seconds);
  });
});

describe("PKCE code_verifier at token exchange", () => {
  const flow = new AuthorizationCodeFlow();
  const redirectUri = "http://localhost:19876/oauth/callback";

  it("sends the exact verifier whose S256 challenge went out in the auth URL", async () => {
    const start = flow.startFlow(makeConfig(), redirectUri);
    const challengeInUrl = new URL(start.auth_url).searchParams.get("code_challenge");

    let body = "";
    tokenHandler = (req, res) => {
      let data = "";
      req.on("data", (c: Buffer) => (data += c.toString()));
      req.on("end", () => {
        body = data;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "tok" }));
      });
    };

    await flow.handleCallback("auth-code", makeConfig(), redirectUri, start.code_verifier);

    const params = new URLSearchParams(body);
    // The verifier is transmitted at exchange — a silent PKCE downgrade
    // (verifier generated but never sent) fails here.
    expect(params.get("code_verifier")).toBe(start.code_verifier);
    // And it is the verifier behind the challenge the browser saw.
    expect(generateCodeChallenge(start.code_verifier)).toBe(challengeInUrl);
    expect(params.get("grant_type")).toBe("authorization_code");
  });
});
