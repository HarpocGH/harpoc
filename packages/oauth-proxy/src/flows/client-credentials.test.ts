import { createServer } from "node:http";
import type { Server } from "node:http";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { pinnedPost } from "@harpoc/core";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { ClientCredentialsFlow } from "./client-credentials.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import {
  closingHandler,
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

const OAUTH_CLIENT_SECRET = "service-secret";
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
    provider: "custom",
    grant_type: "client_credentials",
    token_endpoint: tokenServerUrl,
    client_id: "service-client",
    client_secret: "service-secret",
    scopes: ["read", "write"],
    ...overrides,
  };
}

describe("ClientCredentialsFlow", () => {
  const flow = new ClientCredentialsFlow();

  it("exchanges client credentials for access token", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ access_token: "cc-access-token", expires_in: 3600 }));
    };

    const result = await flow.authenticate(makeConfig());
    expect(result.access_token).toBe("cc-access-token");
    expect(result.expires_in).toBe(3600);
  });

  it("handles response without expires_in", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ access_token: "tok" }));
    };

    const result = await flow.authenticate(makeConfig());
    expect(result.access_token).toBe("tok");
    expect(result.expires_in).toBeUndefined();
  });

  it("throws when client_secret is missing", async () => {
    await expect(flow.authenticate(makeConfig({ client_secret: undefined }))).rejects.toMatchObject(
      { code: ErrorCode.OAUTH_FLOW_FAILED },
    );
  });

  it("throws OAUTH_TOKEN_EXCHANGE_FAILED on HTTP error", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_client" }));
    };

    await expect(flow.authenticate(makeConfig())).rejects.toMatchObject({
      code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    });
  });

  it("throws when no access_token in response", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ token_type: "bearer" }));
    };

    await expect(flow.authenticate(makeConfig())).rejects.toMatchObject({
      code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    });
  });

  it("throws on invalid JSON response", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("not json");
    };

    await expect(flow.authenticate(makeConfig())).rejects.toMatchObject({
      code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    });
  });

  it("rejects a private-address token_endpoint before the client_secret is sent", async () => {
    await expect(
      flow.authenticate(makeConfig({ token_endpoint: "https://192.168.1.1/token" })),
    ).rejects.toMatchObject({ code: ErrorCode.SSRF_BLOCKED });
  });

  it("rejects a non-loopback plain-HTTP token_endpoint", async () => {
    await expect(
      flow.authenticate(makeConfig({ token_endpoint: "http://169.254.169.254/token" })),
    ).rejects.toMatchObject({ code: ErrorCode.URL_HTTPS_REQUIRED });
  });
});

describe("ClientCredentialsFlow — a token endpoint it cannot use is named in fixed words", () => {
  const flow = new ClientCredentialsFlow();

  afterEach(() => {
    vi.mocked(pinnedPost).mockReset();
  });

  it("the POST carries the configuration's pq_key_exchange, its refusal left as itself", async () => {
    vi.mocked(pinnedPost).mockClear();
    tokenHandler = jsonTextHandler(JSON.stringify({ access_token: ANSWER_ACCESS_TOKEN }));

    await flow.authenticate(makeConfig());
    const refusal = await expectVaultError(
      () => flow.authenticate(makeConfig({ pq_key_exchange: true })),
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
      () => flow.authenticate(makeConfig()),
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
        () => flow.authenticate(makeConfig()),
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
      () => flow.authenticate(makeConfig()),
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
        () => flow.authenticate(makeConfig()),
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

describe("ClientCredentialsFlow — a token the answer holds is taken only as a string", () => {
  const flow = new ClientCredentialsFlow();

  it.each(nonStringValues(MARKER))(
    "an access_token that is $what ends the exchange: the token endpoint's answer holds no usable token",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(JSON.stringify({ access_token: value }));

      const err = await expectVaultError(
        () => flow.authenticate(makeConfig()),
        ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth token exchange failed: the token endpoint's answer holds no usable token",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("ClientCredentialsFlow — an answer's expires_in", () => {
  const flow = new ClientCredentialsFlow();

  it.each(secondsAnswers())("an expires_in of $what reads $seconds", async ({ raw, seconds }) => {
    tokenHandler = jsonTextHandler(`{"access_token":"${ANSWER_ACCESS_TOKEN}","expires_in":${raw}}`);

    const result = await flow.authenticate(makeConfig());

    expect(result.expires_in).toBe(seconds);
  });
});

describe("ClientCredentialsFlow token endpoint auth methods", () => {
  const flow = new ClientCredentialsFlow();

  it("client_secret_basic sends Authorization: Basic and keeps credentials out of the body", async () => {
    let auth: string | undefined;
    let body = "";
    tokenHandler = (req, res) => {
      auth = req.headers.authorization;
      let data = "";
      req.on("data", (c: Buffer) => (data += c.toString()));
      req.on("end", () => {
        body = data;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "tok" }));
      });
    };

    await flow.authenticate(makeConfig({ token_endpoint_auth_method: "client_secret_basic" }));

    const expected = `Basic ${Buffer.from(`service-client:${OAUTH_CLIENT_SECRET}`, "utf8").toString("base64")}`;
    expect(auth).toBe(expected);
    expectAbsent(body, OAUTH_CLIENT_SECRET);
    expect(body).toContain("grant_type=client_credentials");
    expect(body).not.toContain("client_secret");
  });

  it("client_secret_post (the default) keeps credentials in the body with no auth header", async () => {
    let auth: string | undefined;
    let body = "";
    tokenHandler = (req, res) => {
      auth = req.headers.authorization;
      let data = "";
      req.on("data", (c: Buffer) => (data += c.toString()));
      req.on("end", () => {
        body = data;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "tok" }));
      });
    };

    await flow.authenticate(makeConfig());

    expect(auth).toBeUndefined();
    expect(body).toContain("client_id=service-client");
    expect(body).toContain("client_secret=service-secret");
  });
});
