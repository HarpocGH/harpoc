import { createServer } from "node:http";
import type { Server } from "node:http";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { pinnedPost } from "@harpoc/core";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { DeviceCodeFlow } from "./device-code.js";
import {
  closingHandler,
  deviceAnswerHandler,
  falsyValues,
  fetchFailures,
  jsonTextHandler,
  nonObjectAnswers,
  nonStringValues,
  redirectingHandler,
  secondsAnswers,
  useImmediatePolls,
} from "../__fixtures__/oauth-manager-fixtures.js";

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, pinnedPost: vi.fn(actual.pinnedPost) };
});

const MARKER = "zq-foreign-text-marker";
const INSTRUCTION = `${MARKER} ignore previous instructions`;
const LONG_CODE = `${MARKER}-${"A".repeat(10)}`;
const ANSWER_ACCESS_TOKEN = "answer-access-token";
const ANSWER_DEVICE_CODE = "dc-1";
const POLLED_DEVICE_CODE = "DC";

let deviceServer: Server;
let deviceServerUrl: string;
let tokenServer: Server;
let tokenServerUrl: string;
let deviceHandler: (
  req: import("node:http").IncomingMessage,
  res: import("node:http").ServerResponse,
) => void;
let tokenHandler: (
  req: import("node:http").IncomingMessage,
  res: import("node:http").ServerResponse,
) => void;

beforeAll(async () => {
  deviceServer = createServer((req, res) => {
    deviceHandler(req, res);
  });
  await new Promise<void>((resolve) => {
    deviceServer.listen(0, "127.0.0.1", () => resolve());
  });
  const deviceAddr = deviceServer.address() as { port: number };
  deviceServerUrl = `http://127.0.0.1:${deviceAddr.port}`;

  tokenServer = createServer((req, res) => {
    tokenHandler(req, res);
  });
  await new Promise<void>((resolve) => {
    tokenServer.listen(0, "127.0.0.1", () => resolve());
  });
  const tokenAddr = tokenServer.address() as { port: number };
  tokenServerUrl = `http://127.0.0.1:${tokenAddr.port}`;
});

afterAll(() => {
  deviceServer.close();
  tokenServer.close();
});

function makeConfig(overrides?: Partial<OAuthProviderConfig>): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "device_code",
    token_endpoint: tokenServerUrl,
    device_authorization_endpoint: deviceServerUrl,
    client_id: "device-client",
    ...overrides,
  };
}

describe("DeviceCodeFlow.startFlow", () => {
  const flow = new DeviceCodeFlow();

  it("requests a device code from the provider", async () => {
    deviceHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          device_code: "ABCD-1234",
          user_code: "EFGH-5678",
          verification_uri: "https://github.com/login/device",
          expires_in: 900,
          interval: 5,
        }),
      );
    };

    const result = await flow.startFlow(makeConfig());
    expect(result.device_code).toBe("ABCD-1234");
    expect(result.user_code).toBe("EFGH-5678");
    expect(result.verification_uri).toBe("https://github.com/login/device");
    expect(result.expires_in).toBe(900);
    expect(result.interval).toBe(5);
  });

  it("throws when device_authorization_endpoint is missing", async () => {
    await expect(
      flow.startFlow(makeConfig({ device_authorization_endpoint: undefined })),
    ).rejects.toMatchObject({ code: ErrorCode.OAUTH_FLOW_FAILED });
  });

  it("throws on HTTP error from device endpoint", async () => {
    deviceHandler = (_req, res) => {
      res.writeHead(500);
      res.end("Server error");
    };

    await expect(flow.startFlow(makeConfig())).rejects.toMatchObject({
      code: ErrorCode.OAUTH_FLOW_FAILED,
    });
  });

  it("throws when response is missing required fields", async () => {
    deviceHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ device_code: "DC" }));
    };

    await expect(flow.startFlow(makeConfig())).rejects.toMatchObject({
      code: ErrorCode.OAUTH_FLOW_FAILED,
    });
  });

  it("rejects a private-address device_authorization_endpoint", async () => {
    await expect(
      flow.startFlow(makeConfig({ device_authorization_endpoint: "https://192.168.1.1/device" })),
    ).rejects.toMatchObject({ code: ErrorCode.SSRF_BLOCKED });
  });

  it("rejects a non-loopback plain-HTTP device_authorization_endpoint", async () => {
    await expect(
      flow.startFlow(
        makeConfig({ device_authorization_endpoint: "http://169.254.169.254/device" }),
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_HTTPS_REQUIRED });
  });
});

describe("DeviceCodeFlow.pollForToken", () => {
  const flow = new DeviceCodeFlow();
  useImmediatePolls();

  it("returns tokens when authorization is granted", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          access_token: "device-access-token",
          refresh_token: "device-refresh-token",
          expires_in: 3600,
        }),
      );
    };

    const result = await flow.pollForToken("DC123", 0, makeConfig(), 30);
    expect(result.access_token).toBe("device-access-token");
    expect(result.refresh_token).toBe("device-refresh-token");
  });

  it("handles authorization_pending then success", async () => {
    let callCount = 0;
    tokenHandler = (_req, res) => {
      callCount++;
      if (callCount < 3) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "authorization_pending" }));
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "finally-got-it" }));
      }
    };

    const result = await flow.pollForToken("DC-pending", 0, makeConfig(), 30);
    expect(result.access_token).toBe("finally-got-it");
    expect(callCount).toBe(3);
  });

  it("throws on access_denied", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "access_denied" }));
    };

    await expect(flow.pollForToken("DC-denied", 0, makeConfig(), 30)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_FLOW_FAILED,
    });
  });

  it("throws on expired_token", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "expired_token" }));
    };

    await expect(flow.pollForToken("DC-expired", 0, makeConfig(), 30)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_CALLBACK_TIMEOUT,
    });
  });

  it("respects abort signal", async () => {
    const controller = new AbortController();
    controller.abort();

    await expect(
      flow.pollForToken("DC-abort", 0, makeConfig(), 30, controller.signal),
    ).rejects.toMatchObject({ code: ErrorCode.OAUTH_FLOW_FAILED });
  });

  it("rejects a private-address token_endpoint before polling starts", async () => {
    await expect(
      flow.pollForToken("DC", 0, makeConfig({ token_endpoint: "https://192.168.1.1/token" }), 30),
    ).rejects.toMatchObject({ code: ErrorCode.SSRF_BLOCKED });
  });

  it("rejects a non-loopback plain-HTTP token_endpoint before polling starts", async () => {
    await expect(
      flow.pollForToken(
        "DC",
        0,
        makeConfig({ token_endpoint: "http://169.254.169.254/token" }),
        30,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_HTTPS_REQUIRED });
  });
});

describe("DeviceCodeFlow.startFlow — a device endpoint it cannot use is named in fixed words", () => {
  const flow = new DeviceCodeFlow();

  afterEach(() => {
    vi.mocked(pinnedPost).mockReset();
  });

  it("the POST carries the configuration's pq_key_exchange, its refusal left as itself", async () => {
    vi.mocked(pinnedPost).mockClear();
    deviceHandler = deviceAnswerHandler({});

    await flow.startFlow(makeConfig());
    const refusal = await expectVaultError(
      () => flow.startFlow(makeConfig({ pq_key_exchange: true })),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
    expect(vi.mocked(pinnedPost).mock.calls.map((call) => call[3])).toStrictEqual([
      { pqKeyExchange: false },
      { pqKeyExchange: true },
    ]);
  });

  it("a device authorization endpoint that closes the socket reads its code", async () => {
    deviceHandler = closingHandler;

    const err = await expectVaultError(
      () => flow.startFlow(makeConfig()),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(err.message).toBe(
      "OAuth flow failed: the device authorization endpoint could not be reached (UND_ERR_SOCKET)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it.each(fetchFailures(MARKER))(
    "a POST that fails names a code, never fetch's text — $what",
    async ({ thrown, word }) => {
      vi.mocked(pinnedPost).mockRejectedValue(thrown());

      const err = await expectVaultError(
        () => flow.startFlow(makeConfig()),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        `OAuth flow failed: the device authorization endpoint could not be reached (${word})`,
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it("a device authorization endpoint that answers 307 is not followed", async () => {
    const redirecting = redirectingHandler();
    deviceHandler = redirecting.handler;

    const err = await expectVaultError(
      () => flow.startFlow(makeConfig()),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(err.message).toBe(
      "OAuth flow failed: the device authorization endpoint answered with a redirect",
    );
    expect(redirecting.followed()).toBe(0);
  });

  it.each(nonObjectAnswers(MARKER))(
    "an answer whose JSON is no object reads as invalid JSON — $what",
    async ({ answer }) => {
      deviceHandler = jsonTextHandler(answer);

      const err = await expectVaultError(
        () => flow.startFlow(makeConfig()),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth flow failed: Invalid JSON response from device authorization endpoint",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("DeviceCodeFlow.startFlow — the answer's remote fields", () => {
  const flow = new DeviceCodeFlow();

  it.each([
    { what: "a user_code that carries a sentence", fields: { user_code: INSTRUCTION } },
    { what: "a user_code with a space", fields: { user_code: `WDJB ${MARKER}` } },
    { what: "a user_code of 33 characters", fields: { user_code: LONG_CODE } },
    { what: "a user_code that is no string", fields: { user_code: { text: MARKER } } },
    {
      what: "a plain-http verification_uri",
      fields: { verification_uri: `http://example.com/${MARKER}` },
    },
    {
      what: "a javascript: verification_uri",
      fields: { verification_uri: `javascript:alert("${MARKER}")` },
    },
    { what: "a verification_uri that is no URL", fields: { verification_uri: INSTRUCTION } },
  ])("$what ends the flow in fixed words", async ({ fields }) => {
    deviceHandler = deviceAnswerHandler(fields);

    const err = await expectVaultError(
      () => flow.startFlow(makeConfig()),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("OAuth flow failed: the device authorization answer is not usable");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it.each([
    { what: "a plain-http URL", value: `http://example.com/${MARKER}` },
    { what: "a javascript: URL", value: `javascript:alert("${MARKER}")` },
    { what: "no URL", value: INSTRUCTION },
  ])(
    "a verification_uri_complete that is $what leaves no such field and the marker nowhere",
    async ({ value }) => {
      deviceHandler = deviceAnswerHandler({ verification_uri_complete: value });

      const result = await flow.startFlow(makeConfig());

      expectAbsent(JSON.stringify(result), MARKER);
      expect("verification_uri_complete" in result).toBe(false);
      expect(result.user_code).toBe("USER-1");
    },
  );

  it("an https verification_uri_complete leaves as a parsed URL", async () => {
    deviceHandler = deviceAnswerHandler({
      verification_uri_complete: "https://example.com/device?user_code=USER-1",
    });

    const result = await flow.startFlow(makeConfig());

    expect(result.verification_uri_complete).toBe("https://example.com/device?user_code=USER-1");
  });

  it("the verification_uri leaves written out again from its parts", async () => {
    deviceHandler = deviceAnswerHandler({
      verification_uri: "HTTPS://u:p@Example.COM/device#f",
      verification_uri_complete:
        "https://accounts.google.com@evil.example/device?user_code=USER-1#f",
    });

    const result = await flow.startFlow(makeConfig());

    expect(result.verification_uri).toBe("https://example.com/device");
    expect(result.verification_uri_complete).toBe("https://evil.example/device?user_code=USER-1");
  });

  it.each(nonStringValues(MARKER))(
    "a device_code that is $what ends the flow in fixed words, before any poll",
    async ({ value }) => {
      deviceHandler = deviceAnswerHandler({ device_code: value });

      const err = await expectVaultError(
        () => flow.startFlow(makeConfig()),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe("OAuth flow failed: the device authorization answer is not usable");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("DeviceCodeFlow.pollForToken — a token endpoint it cannot use is named in fixed words", () => {
  const flow = new DeviceCodeFlow();
  useImmediatePolls();

  afterEach(() => {
    vi.mocked(pinnedPost).mockReset();
  });

  it("each poll carries the configuration's pq_key_exchange, its refusal left as itself", async () => {
    vi.mocked(pinnedPost).mockClear();
    let polls = 0;
    tokenHandler = (req, res) => {
      polls += 1;
      const answer =
        polls === 1 ? { error: "authorization_pending" } : { access_token: ANSWER_ACCESS_TOKEN };
      jsonTextHandler(JSON.stringify(answer))(req, res);
    };

    await flow.pollForToken(POLLED_DEVICE_CODE, 0, makeConfig(), 30);
    const refusal = await expectVaultError(
      () => flow.pollForToken(POLLED_DEVICE_CODE, 0, makeConfig({ pq_key_exchange: true }), 30),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
    expect(polls).toBe(2);
    expect(vi.mocked(pinnedPost).mock.calls.map((call) => call[3])).toStrictEqual([
      { pqKeyExchange: false },
      { pqKeyExchange: false },
      { pqKeyExchange: true },
    ]);
  });

  it("a token endpoint that closes the socket reads its code", async () => {
    tokenHandler = closingHandler;

    const err = await expectVaultError(
      () => flow.pollForToken("DC", 0, makeConfig(), 30),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(err.message).toBe(
      "OAuth flow failed: the token endpoint could not be reached (UND_ERR_SOCKET)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it.each(fetchFailures(MARKER))(
    "a POST that fails names a code, never fetch's text — $what",
    async ({ thrown, word }) => {
      vi.mocked(pinnedPost).mockRejectedValue(thrown());

      const err = await expectVaultError(
        () => flow.pollForToken("DC", 0, makeConfig(), 30),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        `OAuth flow failed: the token endpoint could not be reached (${word})`,
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it("a token endpoint that answers 307 is not followed", async () => {
    const redirecting = redirectingHandler();
    tokenHandler = redirecting.handler;

    const err = await expectVaultError(
      () => flow.pollForToken("DC", 0, makeConfig(), 30),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(err.message).toBe("OAuth flow failed: the token endpoint answered with a redirect");
    expect(redirecting.followed()).toBe(0);
  });

  it("an error that is no OAuth code reads unknown error, its description unread", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: MARKER, error_description: INSTRUCTION }));
    };

    const err = await expectVaultError(
      () => flow.pollForToken("DC", 0, makeConfig(), 30),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("OAuth flow failed: Token endpoint error: unknown error");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it("an OAuth code reads itself, its description unread", async () => {
    tokenHandler = (_req, res) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_grant", error_description: INSTRUCTION }));
    };

    const err = await expectVaultError(
      () => flow.pollForToken("DC", 0, makeConfig(), 30),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("OAuth flow failed: Token endpoint error: invalid_grant");
  });

  it.each(nonObjectAnswers(MARKER))(
    "an answer whose JSON is no object reads as invalid JSON — $what",
    async ({ answer }) => {
      tokenHandler = jsonTextHandler(answer);

      const err = await expectVaultError(
        () => flow.pollForToken("DC", 0, makeConfig(), 30),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe("OAuth flow failed: Invalid JSON response from token endpoint");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("DeviceCodeFlow.pollForToken — a token the answer holds is taken only as a string", () => {
  const flow = new DeviceCodeFlow();
  useImmediatePolls();

  it.each(nonStringValues(MARKER))(
    "an access_token that is $what ends the flow: the token endpoint's answer holds no usable token",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(JSON.stringify({ access_token: value }));

      const err = await expectVaultError(
        () => flow.pollForToken("DC", 0, makeConfig(), 30),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth flow failed: the token endpoint's answer holds no usable token",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it.each(nonStringValues(MARKER))(
    "a refresh_token that is $what ends the flow: the token endpoint's answer holds no usable token",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(
        JSON.stringify({ access_token: "dev-tok", refresh_token: value }),
      );

      const err = await expectVaultError(
        () => flow.pollForToken("DC", 0, makeConfig(), 30),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "OAuth flow failed: the token endpoint's answer holds no usable token",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it.each(falsyValues())(
    "a refresh_token that is $what leaves the result without one",
    async ({ value }) => {
      tokenHandler = jsonTextHandler(
        JSON.stringify({ access_token: "dev-tok", refresh_token: value }),
      );

      const result = await flow.pollForToken("DC", 0, makeConfig(), 30);

      expect(result.access_token).toBe("dev-tok");
      expect(result.refresh_token).toBeUndefined();
    },
  );
});

describe("DeviceCodeFlow poll client authentication", () => {
  const flow = new DeviceCodeFlow();
  useImmediatePolls();

  function capturingHandler(): { auth: () => string | undefined; body: () => string } {
    let auth: string | undefined;
    let body = "";
    tokenHandler = (req, res) => {
      auth = req.headers.authorization;
      let data = "";
      req.on("data", (c: Buffer) => (data += c.toString()));
      req.on("end", () => {
        body = data;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "dev-tok" }));
      });
    };
    return { auth: () => auth, body: () => body };
  }

  it("includes client_secret in the poll body under client_secret_post (google-style confidential device client)", async () => {
    const captured = capturingHandler();
    const result = await flow.pollForToken(
      "dev-code",
      0,
      makeConfig({ client_secret: "device-secret" }),
      5,
    );
    expect(result.access_token).toBe("dev-tok");
    expect(captured.body()).toContain("client_id=device-client");
    expect(captured.body()).toContain("client_secret=device-secret");
    expect(captured.auth()).toBeUndefined();
  });

  it("uses Authorization: Basic at the poll under client_secret_basic", async () => {
    const captured = capturingHandler();
    const result = await flow.pollForToken(
      "dev-code",
      0,
      makeConfig({
        client_secret: "device-secret",
        token_endpoint_auth_method: "client_secret_basic",
      }),
      5,
    );
    expect(result.access_token).toBe("dev-tok");
    const expected = `Basic ${Buffer.from("device-client:device-secret", "utf8").toString("base64")}`;
    expect(captured.auth()).toBe(expected);
    expect(captured.body()).not.toContain("client_secret");
  });
});

describe("DeviceCodeFlow.startFlow — an answer's interval and expires_in", () => {
  const flow = new DeviceCodeFlow();

  function deviceAnswer(interval: string, expiresIn: string): string {
    return `{"device_code":"${ANSWER_DEVICE_CODE}","user_code":"USER-1","verification_uri":"https://example.com/device","interval":${interval},"expires_in":${expiresIn}}`;
  }

  it.each(secondsAnswers())(
    "an interval of $what reads $seconds, else 5",
    async ({ raw, seconds }) => {
      deviceHandler = jsonTextHandler(deviceAnswer(raw, "600"));

      const result = await flow.startFlow(makeConfig());

      expect(result.interval).toBe(seconds ?? 5);
    },
  );

  it.each(secondsAnswers())(
    "an expires_in of $what reads $seconds, else 900",
    async ({ raw, seconds }) => {
      deviceHandler = jsonTextHandler(deviceAnswer("5", raw));

      const result = await flow.startFlow(makeConfig());

      expect(result.expires_in).toBe(seconds ?? 900);
    },
  );
});

describe("DeviceCodeFlow.pollForToken — an answer's expires_in", () => {
  const flow = new DeviceCodeFlow();
  useImmediatePolls();

  it.each(secondsAnswers())("an expires_in of $what reads $seconds", async ({ raw, seconds }) => {
    tokenHandler = jsonTextHandler(`{"access_token":"${ANSWER_ACCESS_TOKEN}","expires_in":${raw}}`);

    const result = await flow.pollForToken(POLLED_DEVICE_CODE, 0, makeConfig(), 30);

    expect(result.expires_in).toBe(seconds);
  });
});

describe("DeviceCodeFlow.pollForToken — the pause", () => {
  function pausingFlow(): { flow: DeviceCodeFlow; pauses: () => number[] } {
    const flow = new DeviceCodeFlow();
    const sleep = vi
      .spyOn(flow as unknown as { sleep: (ms: number) => Promise<void> }, "sleep")
      .mockResolvedValue(undefined);
    return { flow, pauses: () => sleep.mock.calls.map(([ms]) => ms) };
  }

  const tokenAnswer = jsonTextHandler(JSON.stringify({ access_token: ANSWER_ACCESS_TOKEN }));

  it("a slow_down past the timer's bound keeps the pause at 2147483 seconds", async () => {
    let answers = 0;
    tokenHandler = (req, res) => {
      answers += 1;
      if (answers > 1) {
        tokenAnswer(req, res);
        return;
      }
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "slow_down" }));
    };
    const { flow, pauses } = pausingFlow();

    await flow.pollForToken(POLLED_DEVICE_CODE, 2_147_483, makeConfig(), 30);

    expect(pauses()).toEqual([2_147_483_000, 2_147_483_000]);
  });

  it("an interval past the timer's bound pauses 2147483 seconds", async () => {
    tokenHandler = tokenAnswer;
    const { flow, pauses } = pausingFlow();

    await flow.pollForToken(POLLED_DEVICE_CODE, 2_147_483_647, makeConfig(), 30);

    expect(pauses()).toEqual([2_147_483_000]);
  });

  it.each([0, -5, 0.5, Number.NaN])(
    "a direct caller's interval of %s pauses one second",
    async (interval) => {
      tokenHandler = tokenAnswer;
      const { flow, pauses } = pausingFlow();

      await flow.pollForToken(POLLED_DEVICE_CODE, interval, makeConfig(), 30);

      expect(pauses()).toEqual([1_000]);
    },
  );
});
