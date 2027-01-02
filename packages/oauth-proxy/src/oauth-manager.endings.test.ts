import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import type { VaultEngine } from "@harpoc/core";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { expectVaultError, storeDbOf, stubbedDerivations } from "@harpoc/test-utils";
import { CallbackServer } from "./callback-server.js";
import { OAuthManager } from "./oauth-manager.js";
import type { OAuthManagerOptions } from "./oauth-manager.js";
import {
  answered,
  authCodeConfig,
  clientCredentialsConfig,
  defaultTokenHandler,
  deferred,
  deviceAnswerHandler,
  deviceCodeConfig,
  fakeEngineManager,
  IMMEDIATE_POLL_INTERVAL,
  makeFakeEngine,
  secretIdNow,
  sweep,
  useFlowEngine,
  useImmediatePolls,
  useLoopbackEndpoints,
} from "./__fixtures__/oauth-manager-fixtures.js";
import type { FakeEngine, Handler, Statements } from "./__fixtures__/oauth-manager-fixtures.js";

/**
 * Every end of a flow behind its start leaves one failed `oauth.callback` row: an end of the
 * flow's own the manager's, with where the flow stood, one the engine answered the engine's.
 * The manager's row stands by the time the flow's caller or its host can hear of the end.
 */

vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

const NAME = "gh";
const HANDLE = `secret://${NAME}`;
const PRIVATE_ENDPOINT = "https://10.0.0.1/token";
const BOUND_MS = 30_000;
const DAY_MS = 24 * 60 * 60 * 1000;

let posts: number;
let tokenHandler: Handler;
let deviceHandler: Handler;
const endpoints = useLoopbackEndpoints(
  () => (req, res) => {
    posts += 1;
    tokenHandler(req, res);
  },
  () => deviceHandler,
);
const codeConfig = (): OAuthProviderConfig => authCodeConfig(endpoints.tokenUrl());
const credentialsConfig = (): OAuthProviderConfig => clientCredentialsConfig(endpoints.tokenUrl());
const deviceConfig = (): OAuthProviderConfig =>
  deviceCodeConfig(endpoints.tokenUrl(), endpoints.deviceUrl());

const refusal =
  (error: string, status = 400): Handler =>
  (_req, res) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error }));
  };
const pending = refusal("authorization_pending");

let engine: VaultEngine;
let told: { secretId: string; err: unknown }[];

useImmediatePolls();
const vault = useFlowEngine("harpoc-flow-ends-");
const { managers } = vault;

beforeEach(() => {
  engine = vault.engine();
  posts = 0;
  told = [];
  tokenHandler = defaultTokenHandler;
  deviceHandler = deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL });
});

function managed(more?: OAuthManagerOptions): OAuthManager {
  const manager = new OAuthManager(engine, {
    callbackPort: 0,
    onBackgroundFlowError: (secretId, err) => told.push({ secretId, err }),
    ...more,
  });
  managers.push(manager);
  return manager;
}

/** A device flow's pause and its bound on a clock of the row's. */
function fakeTimeouts(): void {
  vi.useFakeTimers({
    toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"],
  });
}

const flushed = async (): Promise<void> => {
  for (let i = 0; i < 3; i++) await new Promise((resolve) => setImmediate(resolve));
};

const countOf = (table: "secrets" | "audit_log"): number =>
  (
    storeDbOf<Statements>(engine).prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as {
      n: number;
    }
  ).n;

const rowsOf = (secretId: string): unknown[] =>
  engine
    .queryAudit({ secretId, eventType: AuditEventType.OAUTH_CALLBACK })
    .map(({ success, principal_type, principal_id, detail }) => ({
      success,
      principal_type,
      principal_id,
      detail,
    }));

const failedRow = (action: string, error: ErrorCode, status = "pending") => ({
  success: false,
  principal_type: null,
  principal_id: null,
  detail: { status, action, error },
});

/** What `flow` rejects with, and the rows of the newest secret in the turn in which it did. */
function endOf(flow: Promise<unknown>): Promise<{ err: VaultError; rows: unknown[] }> {
  return flow.then(
    () => {
      throw new Error("the flow completed");
    },
    (err: unknown) => ({ err: err as VaultError, rows: rowsOf(secretIdNow(engine)) }),
  );
}

async function redirect(authUrl: string, params: Record<string, string>): Promise<void> {
  const { searchParams } = new URL(authUrl);
  const callback = new URL(searchParams.get("redirect_uri") as string);
  callback.searchParams.set("state", searchParams.get("state") as string);
  for (const [key, value] of Object.entries(params)) callback.searchParams.set(key, value);
  await fetch(callback);
}

/** A code flow whose browser comes back with `params`. */
async function codeFlow(
  manager: OAuthManager,
  params: Record<string, string> = { code: "redirect-code" },
  config = codeConfig(),
): Promise<void> {
  const { authUrl, completion } = await manager.startAuthorizationCodeDeferred(NAME, config);
  await redirect(authUrl, params);
  await completion;
}

const deviceFlow = async (manager: OAuthManager, config = deviceConfig()): Promise<void> =>
  (await manager.startDeviceCode(NAME, config)).completion;

/** The next request the token endpoint keeps open; `arrived` settles as it comes in. */
function heldRequest(): { arrived: Promise<void>; answer: (handler: Handler) => void } {
  let release: ((handler: Handler) => void) | undefined;
  const arrived = deferred();
  tokenHandler = (req, res) => {
    release = (handler) => {
      handler(req, res);
    };
    arrived.resolve();
  };
  return { arrived: arrived.promise, answer: (handler) => release?.(handler) };
}

interface Ending {
  what: string;
  action: "start" | "callback" | "exchange" | "device_start" | "poll";
  code: ErrorCode;
  /** A foreground end is its caller's to read: the host is not told. */
  foreground?: true;
  options?: OAuthManagerOptions;
  end: (manager: OAuthManager) => Promise<unknown>;
}

const ENDINGS: Ending[] = [
  {
    what: "a browser that does not open",
    action: "start",
    code: ErrorCode.OAUTH_FLOW_FAILED,
    foreground: true,
    options: {
      openBrowser: async () => {
        throw new Error("no display");
      },
    },
    end: (manager) => manager.startAuthorizationCode(NAME, codeConfig()),
  },
  {
    what: "a provider's error under the flow's state",
    action: "callback",
    code: ErrorCode.OAUTH_FLOW_FAILED,
    end: (manager) => codeFlow(manager, { error: "access_denied" }),
  },
  {
    what: "a callback without a code under the flow's state",
    action: "callback",
    code: ErrorCode.OAUTH_FLOW_FAILED,
    end: (manager) => codeFlow(manager, {}),
  },
  {
    what: "a callback time-out",
    action: "callback",
    code: ErrorCode.OAUTH_CALLBACK_TIMEOUT,
    options: { callbackTimeoutMs: 20 },
    end: async (manager) =>
      (await manager.startAuthorizationCodeDeferred(NAME, codeConfig())).completion,
  },
  {
    what: "a token endpoint refused behind the consent",
    action: "exchange",
    code: ErrorCode.SSRF_BLOCKED,
    end: (manager) =>
      codeFlow(manager, undefined, { ...codeConfig(), token_endpoint: PRIVATE_ENDPOINT }),
  },
  {
    what: "a refused code exchange",
    action: "exchange",
    code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    end: (manager) => {
      tokenHandler = refusal("invalid_grant");
      return codeFlow(manager);
    },
  },
  {
    what: "a refused client-credentials request",
    action: "exchange",
    code: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED,
    foreground: true,
    end: (manager) => {
      tokenHandler = refusal("invalid_client", 401);
      return manager.startClientCredentials(NAME, credentialsConfig());
    },
  },
  {
    what: "a refused device start",
    action: "device_start",
    code: ErrorCode.OAUTH_FLOW_FAILED,
    foreground: true,
    end: (manager) => {
      deviceHandler = refusal("invalid_client", 401);
      return manager.startDeviceCode(NAME, deviceConfig());
    },
  },
  {
    what: "a user's denial",
    action: "poll",
    code: ErrorCode.OAUTH_FLOW_FAILED,
    end: (manager) => {
      tokenHandler = refusal("access_denied");
      return deviceFlow(manager);
    },
  },
  {
    what: "a device code the provider calls expired",
    action: "poll",
    code: ErrorCode.OAUTH_CALLBACK_TIMEOUT,
    end: (manager) => {
      tokenHandler = refusal("expired_token");
      return deviceFlow(manager);
    },
  },
  {
    what: "a device code past its expires_in",
    action: "poll",
    code: ErrorCode.OAUTH_CALLBACK_TIMEOUT,
    end: (manager) => {
      deviceHandler = deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL, expires_in: 60 });
      tokenHandler = (req, res) => {
        vi.setSystemTime(Date.now() + 61_000);
        pending(req, res);
      };
      return deviceFlow(manager);
    },
  },
  {
    what: "a poll the provider refuses for another reason",
    action: "poll",
    code: ErrorCode.OAUTH_FLOW_FAILED,
    end: (manager) => {
      tokenHandler = refusal("invalid_client");
      return deviceFlow(manager);
    },
  },
  {
    what: "a device flow's token endpoint refused ahead of its first poll",
    action: "poll",
    code: ErrorCode.SSRF_BLOCKED,
    end: (manager) => deviceFlow(manager, { ...deviceConfig(), token_endpoint: PRIVATE_ENDPOINT }),
  },
];

describe("an end of the flow's own", () => {
  it("the Argon2 stub answers the engine's key derivations", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it.each(ENDINGS)(
    "$what: one failed row ($action, $code), there as the flow rejects, and none behind it",
    async ({ action, code, foreground, options, end }) => {
      const manager = managed(options);

      const { err, rows } = await endOf(end(manager));

      expect(err.code).toBe(code);
      const secretId = secretIdNow(engine);
      expect(rows).toEqual([failedRow(action, code)]);
      await flushed();
      sweep(3);
      expect(rowsOf(secretId)).toEqual(rows);
      expect(told).toEqual(foreground ? [] : [{ secretId, err }]);
      expect(manager.cancelFlow(secretId)).toBe(false);
    },
  );

  it("a listener that cannot bind: one failed row (start, OAUTH_FLOW_FAILED), there as the start rejects", async () => {
    const holder = createServer();
    await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", resolve));
    const { port } = holder.address() as AddressInfo;
    try {
      const { err, rows } = await endOf(
        managed({ callbackPort: port }).startAuthorizationCodeDeferred(NAME, codeConfig()),
      );

      expect(err.message).toBe("OAuth flow failed: unexpected failure (EADDRINUSE)");
      expect(rows).toEqual([failedRow("start", ErrorCode.OAUTH_FLOW_FAILED)]);
      expect(told).toEqual([]);
    } finally {
      await new Promise<void>((resolve) => holder.close(() => resolve()));
    }
  });

  it("the manager's cap: one failed row (start, RATE_LIMIT_EXCEEDED) on the secret it created, on a restart too, and none for the flow it superseded", async () => {
    deviceHandler = deviceAnswerHandler();
    const manager = managed({ maxPendingAuthorizations: 1 });
    await manager.startAuthorizationCodeDeferred("holder", codeConfig());
    const refused = failedRow("start", ErrorCode.RATE_LIMIT_EXCEEDED);

    const fresh = await endOf(manager.startAuthorizationCodeDeferred("fresh", codeConfig()));
    expect([fresh.err.code, fresh.rows]).toEqual([ErrorCode.RATE_LIMIT_EXCEEDED, [refused]]);

    const device = await manager.startDeviceCode(NAME, deviceConfig());
    const restart = await endOf(manager.startAuthorizationCodeDeferred(NAME, codeConfig()));
    await expect(device.completion).rejects.toBeDefined();
    await flushed();
    expect([restart.err.code, restart.rows]).toEqual([ErrorCode.RATE_LIMIT_EXCEEDED, [refused]]);
    expect(rowsOf(secretIdNow(engine))).toEqual([refused]);
    expect(told).toEqual([]);
  });

  it("the row names the status the secret has by then: a revoke while the exchange is refused", async () => {
    const request = heldRequest();
    const flow = endOf(codeFlow(managed()));
    await request.arrived;
    await engine.revokeSecret(HANDLE);
    request.answer(refusal("invalid_grant"));

    expect((await flow).rows).toEqual([
      failedRow("exchange", ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED, "revoked"),
    ]);
  });

  it("the row names no principal where a caller started the flow: the start's row names him", async () => {
    tokenHandler = refusal("invalid_client", 401);
    const { rows } = await endOf(
      managed().startClientCredentials(NAME, credentialsConfig(), undefined, {
        principal_type: "user",
        principal_id: "operator",
        admin_scope: true,
        interface: "rest",
      }),
    );

    expect(rows).toEqual([failedRow("exchange", ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED)]);
    const [start] = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(start).toMatchObject({ success: true, principal_id: "operator" });
  });

  it("a refused exchange whose listener is still closing is asked no more: a late sweep behind a revoke adds no second row, and a cancel by then does not silence its report", async () => {
    let close: () => void = () => undefined;
    const closing = new Promise<void>((resolve) => {
      close = resolve;
    });
    const realStop = CallbackServer.prototype.stop;
    const stop = vi.spyOn(CallbackServer.prototype, "stop").mockImplementation(async function (
      this: CallbackServer,
    ) {
      await closing;
      return realStop.call(this);
    });
    onTestFinished(() => {
      close();
      stop.mockRestore();
    });
    tokenHandler = refusal("invalid_grant");
    const manager = managed();
    const written = answered(engine, "auditOAuthFlowFailure");
    const flow = endOf(codeFlow(manager));
    flow.catch(() => undefined);
    await written;
    expect(posts).toBe(1);
    expect(rowsOf(secretIdNow(engine))).toHaveLength(1);
    await engine.revokeSecret(HANDLE);

    sweep(2);
    manager.cancelPendingFlows();
    close();

    const { err, rows } = await flow;
    expect(err.code).toBe(ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED);
    expect(rows).toEqual([failedRow("exchange", ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED)]);
    await flushed();
    expect(told).toHaveLength(1);
  });
});

describe("a browser that fails to open behind another end", () => {
  /** A blocking start whose browser fails once the row lets it. */
  function blocking(manager: OAuthManager): {
    url: () => string;
    opened: Promise<void>;
    fail: () => void;
  } {
    let url = "";
    let fail: () => void = () => undefined;
    const opened = deferred();
    (manager as unknown as { openBrowser: (url: string) => Promise<void> }).openBrowser = (
      address,
    ) => {
      url = address;
      opened.resolve();
      return new Promise((_, reject) => {
        fail = () => {
          reject(new Error("no display"));
        };
      });
    };
    return { url: () => url, opened: opened.promise, fail: () => fail() };
  }

  it("a flow that timed out meanwhile keeps its one row", async () => {
    const reported = deferred();
    const manager = managed({
      callbackTimeoutMs: 20,
      onBackgroundFlowError: (secretId, err) => {
        told.push({ secretId, err });
        reported.resolve();
      },
    });
    const browser = blocking(manager);
    const flow = endOf(manager.startAuthorizationCode(NAME, codeConfig()));
    await reported.promise;

    browser.fail();

    expect((await flow).rows).toEqual([failedRow("callback", ErrorCode.OAUTH_CALLBACK_TIMEOUT)]);
    await flushed();
    expect(told).toHaveLength(1);
  });

  it("a flow that completed meanwhile gets no failed row behind its success", async () => {
    const manager = managed();
    const browser = blocking(manager);
    const flow = endOf(manager.startAuthorizationCode(NAME, codeConfig()));
    await browser.opened;
    expect(browser.url()).toContain("state=");
    const completed = answered(engine, "completeOAuthFlow");
    await redirect(browser.url(), { code: "redirect-code" });
    await completed;
    expect(rowsOf(secretIdNow(engine))).toHaveLength(1);

    browser.fail();

    expect((await flow).rows).toEqual([expect.objectContaining({ success: true })]);
  });

  it("a flow restarted meanwhile gets none, and the restart goes on", async () => {
    const manager = managed();
    const browser = blocking(manager);
    const flow = endOf(manager.startAuthorizationCode(NAME, codeConfig()));
    await browser.opened;
    expect(browser.url()).toContain("state=");
    const restart = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());

    browser.fail();

    expect((await flow).rows).toEqual([]);
    await redirect(restart.authUrl, { code: "redirect-code" });
    await expect(restart.completion).resolves.toBeUndefined();
  });
});

describe("an end without a row of the manager's", () => {
  it.each([
    {
      what: "a refusal of the check",
      answer: (fake: FakeEngine) => fake.assertFlowPending,
      thrown: () => VaultError.secretRevoked(),
    },
    {
      what: "a fault of the check",
      answer: (fake: FakeEngine) => fake.assertFlowPending,
      thrown: () => VaultError.internalError("the OAuth flow check failed unexpectedly"),
    },
    {
      what: "a refusal of the completion",
      answer: (fake: FakeEngine) => fake.completeOAuthFlow,
      thrown: () => VaultError.oauthFlowFailed("OAuth flow superseded"),
    },
    {
      what: "a fault of the completion",
      answer: (fake: FakeEngine) => fake.completeOAuthFlow,
      thrown: () => new Error("store fault"),
    },
  ])("$what ends each flow, and the manager writes none", async ({ answer, thrown }) => {
    const fake = makeFakeEngine();
    answer(fake).mockImplementation(() => {
      throw thrown();
    });
    const manager = fakeEngineManager(fake, { callbackPort: 0 });
    managers.push(manager);

    await expect(codeFlow(manager)).rejects.toBeDefined();
    await expect(deviceFlow(manager)).rejects.toBeDefined();
    await expect(manager.startClientCredentials(NAME, credentialsConfig())).rejects.toBeDefined();

    expect(answer(fake)).toHaveBeenCalledTimes(3);
    expect(fake.auditOAuthFlowFailure).toHaveBeenCalledTimes(0);
  });

  it.each([
    {
      grant: "authorization_code",
      start: (manager: OAuthManager): Promise<{ completion: Promise<void> }> =>
        manager.startAuthorizationCodeDeferred(NAME, codeConfig()),
    },
    {
      grant: "device_code",
      start: (manager: OAuthManager): Promise<{ completion: Promise<void> }> => {
        deviceHandler = deviceAnswerHandler();
        return manager.startDeviceCode(NAME, deviceConfig());
      },
    },
  ])("a flow cancelled while it waits leaves none ($grant)", async ({ start }) => {
    const manager = managed();
    const { completion } = await start(manager);
    expect(vi.getTimerCount()).toBe(1);
    await flushed();
    manager.cancelPendingFlows();

    const { rows } = await endOf(completion);

    await flushed();
    expect([rows, rowsOf(secretIdNow(engine)), told]).toEqual([[], [], []]);
  });

  it("a predecessor superseded in its manager leaves none where its provider then refuses it", async () => {
    const request = heldRequest();
    const manager = managed();
    const first = endOf(deviceFlow(manager));
    await request.arrived;
    let answerRestart: (() => void) | undefined;
    const asked = deferred();
    deviceHandler = (req, res) => {
      answerRestart = () => {
        deviceAnswerHandler()(req, res);
      };
      asked.resolve();
    };
    const restart = manager.startDeviceCode(NAME, deviceConfig());
    await asked.promise;

    request.answer(refusal("access_denied"));

    expect((await first).rows).toEqual([]);
    answerRestart?.();
    await restart;
    await flushed();
    expect([rowsOf(secretIdNow(engine)), told]).toEqual([[], []]);
  });

  it.each([
    {
      what: "a sealed vault",
      arrange: () => engine.lock(),
    },
    {
      what: "a row that cannot be written",
      arrange: async () => {
        vi.spyOn(engine, "auditOAuthFlowFailure").mockImplementationOnce(() => {
          throw VaultError.internalError("the audit write failed unexpectedly");
        });
      },
    },
    {
      what: "an engine without the method",
      arrange: async () => {
        Object.assign(engine, { auditOAuthFlowFailure: undefined });
      },
    },
  ])("$what leaves the flow's own error to its caller and to its host", async ({ arrange }) => {
    const request = heldRequest();
    const before = countOf("audit_log");
    const flow = codeFlow(managed());
    flow.catch(() => undefined);
    await request.arrived;
    await arrange();
    const trail = countOf("audit_log");
    request.answer(refusal("invalid_grant"));

    const err = await expectVaultError(() => flow, ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED);

    expect(err.message).toBe("OAuth token exchange failed: Token endpoint returned HTTP 400");
    await flushed();
    expect(told).toEqual([{ secretId: secretIdNow(engine), err }]);
    expect(trail).toBeGreaterThan(before);
    expect(countOf("audit_log")).toBe(trail);
  });
});

describe("a configuration no flow of its grant can run on", () => {
  const without = (config: OAuthProviderConfig, key: keyof OAuthProviderConfig) => {
    const rest = Object.entries(config).filter(([name]) => name !== key);
    return Object.fromEntries(rest) as unknown as OAuthProviderConfig;
  };

  it.each([
    {
      what: "no auth_endpoint",
      message: "auth_endpoint is required for authorization_code flow",
      start: (manager: OAuthManager) =>
        manager.startAuthorizationCodeDeferred(NAME, without(codeConfig(), "auth_endpoint")),
    },
    {
      what: "no auth_endpoint, by the blocking start",
      message: "auth_endpoint is required for authorization_code flow",
      start: (manager: OAuthManager) =>
        manager.startAuthorizationCode(NAME, without(codeConfig(), "auth_endpoint")),
    },
    {
      what: "no device_authorization_endpoint",
      message: "device_authorization_endpoint is required for device_code flow",
      start: (manager: OAuthManager) =>
        manager.startDeviceCode(NAME, without(deviceConfig(), "device_authorization_endpoint")),
    },
    {
      what: "no client secret for client credentials",
      message: "client_secret is required for client_credentials flow",
      start: (manager: OAuthManager) =>
        manager.startClientCredentials(NAME, without(credentialsConfig(), "client_secret")),
    },
    {
      what: "an empty client secret for client credentials",
      message: "client_secret is required for client_credentials flow",
      start: (manager: OAuthManager) =>
        manager.startClientCredentials(NAME, { ...credentialsConfig(), client_secret: "" }),
    },
  ])(
    "$what is refused INVALID_INPUT ahead of the start: no secret, no row, no request",
    async ({ message, start }) => {
      const [secrets, trail] = [countOf("secrets"), countOf("audit_log")];

      const err = await expectVaultError(() => start(managed()), ErrorCode.INVALID_INPUT);

      expect(err.message).toBe(message);
      expect([countOf("secrets"), countOf("audit_log"), posts]).toEqual([secrets, trail, 0]);
    },
  );

  it("is judged on the preset's endpoints: a start that leaves them to the preset begins", async () => {
    const { authUrl } = await managed().startAuthorizationCodeDeferred(NAME, {
      provider: "github",
      grant_type: "authorization_code",
      client_id: "client-1",
    } as OAuthProviderConfig);

    expect(new URL(authUrl).host).toBe("github.com");
  });
});

describe("deviceTimeoutMs, a device flow's time bound", () => {
  const settling = (flow: Promise<unknown>): (() => VaultError | undefined) => {
    let end: VaultError | undefined;
    flow.catch((err: unknown) => {
      end = err as VaultError;
    });
    return () => end;
  };

  it("ends the flow inside its pause, from the device start's answer on: one failed row (poll), the host told once, no timer left", async () => {
    fakeTimeouts();
    let answerStart: (() => void) | undefined;
    const asked = deferred();
    deviceHandler = (req, res) => {
      answerStart = () => {
        deviceAnswerHandler({ interval: 60 })(req, res);
      };
      asked.resolve();
    };
    const manager = managed({ deviceTimeoutMs: BOUND_MS });
    const starting = manager.startDeviceCode(NAME, deviceConfig());
    await asked.promise;
    vi.advanceTimersByTime(2 * BOUND_MS);
    const armed = vi.spyOn(globalThis, "setTimeout");
    answerStart?.();
    const { completion } = await starting;
    const end = settling(completion);
    const bound = armed.mock.calls.findIndex(([, ms]) => ms === BOUND_MS);
    expect((armed.mock.results[bound]?.value as NodeJS.Timeout).hasRef()).toBe(false);
    armed.mockRestore();
    const secretId = secretIdNow(engine);

    vi.advanceTimersByTime(BOUND_MS - 1);
    await flushed();
    expect([end(), rowsOf(secretId)]).toEqual([undefined, []]);
    vi.advanceTimersByTime(1);

    const { err, rows } = await endOf(completion);
    expect(err.code).toBe(ErrorCode.OAUTH_CALLBACK_TIMEOUT);
    expect(rows).toEqual([failedRow("poll", ErrorCode.OAUTH_CALLBACK_TIMEOUT)]);
    await flushed();
    expect(told).toEqual([{ secretId, err }]);
    expect([posts, vi.getTimerCount()]).toEqual([0, 0]);
  });

  it("does not wait for a poll that is out, whose tokens are dropped", async () => {
    fakeTimeouts();
    const request = heldRequest();
    const { completion } = await managed({ deviceTimeoutMs: BOUND_MS }).startDeviceCode(
      NAME,
      deviceConfig(),
    );
    await request.arrived;

    const end = settling(completion);

    vi.advanceTimersByTime(BOUND_MS);
    await flushed();

    expect(end()?.code).toBe(ErrorCode.OAUTH_CALLBACK_TIMEOUT);
    const { rows } = await endOf(completion);
    request.answer(defaultTokenHandler);
    await flushed();
    expect(rows).toEqual([failedRow("poll", ErrorCode.OAUTH_CALLBACK_TIMEOUT)]);
    expect(rowsOf(secretIdNow(engine))).toEqual(rows);
    expect((await engine.getSecretInfo(HANDLE)).status).toBe("pending");
  });

  it("a flow cancelled while its poll is out is not turned into a time-out", async () => {
    fakeTimeouts();
    const request = heldRequest();
    const manager = managed({ deviceTimeoutMs: BOUND_MS });
    const { completion } = await manager.startDeviceCode(NAME, deviceConfig());
    await request.arrived;
    manager.cancelPendingFlows();

    vi.advanceTimersByTime(BOUND_MS);
    request.answer(pending);

    expect((await endOf(completion)).rows).toEqual([]);
    await flushed();
    expect(told).toEqual([]);
  });

  it("a flow superseded in its manager ends at its bound without a row or a report", async () => {
    fakeTimeouts();
    deviceHandler = deviceAnswerHandler({ interval: 60 });
    const manager = managed({ deviceTimeoutMs: BOUND_MS });
    const first = await manager.startDeviceCode(NAME, deviceConfig());
    const end = settling(first.completion);
    let answerRestart: (() => void) | undefined;
    const asked = deferred();
    deviceHandler = (req, res) => {
      answerRestart = () => {
        deviceAnswerHandler({ interval: 60 })(req, res);
      };
      asked.resolve();
    };
    const restart = manager.startDeviceCode(NAME, deviceConfig());
    await asked.promise;

    vi.advanceTimersByTime(BOUND_MS);
    await flushed();

    expect(end()?.code).toBe(ErrorCode.OAUTH_FLOW_FAILED);
    answerRestart?.();
    await restart;
    await flushed();
    expect([rowsOf(secretIdNow(engine)), told]).toEqual([[], []]);
  });

  it("a flow that completes inside its bound leaves no timer and no row behind its success", async () => {
    fakeTimeouts();
    const manager = managed({ deviceTimeoutMs: BOUND_MS });

    await deviceFlow(manager);
    await flushed();

    expect(vi.getTimerCount()).toBe(0);
    expect(rowsOf(secretIdNow(engine))).toEqual([expect.objectContaining({ success: true })]);
  });

  it.each([
    { given: undefined, what: "no bound", taken: undefined },
    { given: Number.NaN, what: "no bound", taken: undefined },
    { given: Number.POSITIVE_INFINITY, what: "no bound", taken: undefined },
    { given: 0, what: "no bound", taken: undefined },
    { given: -1, what: "no bound", taken: undefined },
    { given: 0.5, what: "no bound", taken: undefined },
    { given: 2_147_483_648, what: "no bound", taken: undefined },
    { given: 1, what: "a bound", taken: 1 },
    { given: 2_147_483_647, what: "a bound", taken: 2_147_483_647 },
  ])(
    "a deviceTimeoutMs of $given is $what: none where it is unset or no delay node's timer takes",
    async ({ given, taken }) => {
      fakeTimeouts();
      deviceHandler = deviceAnswerHandler({ interval: 2_000_000, expires_in: 2_147_483_647 });
      const fake = makeFakeEngine();
      const manager = fakeEngineManager(fake, { deviceTimeoutMs: given });
      managers.push(manager);
      const armed = vi.spyOn(globalThis, "setTimeout");
      const { completion } = await manager.startDeviceCode(NAME, deviceConfig());
      const end = settling(completion);
      const delays = armed.mock.calls.map(([, ms]) => ms);
      armed.mockRestore();

      expect(delays.filter((ms) => ms === taken || ms === given)).toEqual(
        taken === undefined ? [] : [taken],
      );
      vi.advanceTimersByTime(taken ?? DAY_MS);
      await flushed();

      expect(end()?.code).toBe(taken === undefined ? undefined : ErrorCode.OAUTH_CALLBACK_TIMEOUT);
    },
  );
});
