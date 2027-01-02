import { readFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import { join } from "node:path";
import { beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { pinnedPost, validateUrl, VaultEngine } from "@harpoc/core";
import {
  AuditEventType,
  DEFAULT_SESSION_TTL_MS,
  ErrorCode,
  OAUTH_FLOW_RECHECK_MS,
  VaultError,
  VaultState,
} from "@harpoc/shared";
import { expectVaultError, slideSettled, storeDbOf, stubbedDerivations } from "@harpoc/test-utils";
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
  gateCallbackServerStart,
  IMMEDIATE_POLL_INTERVAL,
  jsonTextHandler,
  makeFakeEngine,
  secretIdNow,
  sweep,
  useFlowEngine,
  useImmediatePolls,
  useLoopbackEndpoints,
} from "./__fixtures__/oauth-manager-fixtures.js";
import type { FakeEngine, Handler, Statements } from "./__fixtures__/oauth-manager-fixtures.js";

/**
 * A running flow asks the engine whether its secret still holds its start: ahead of each request
 * that carries the client secret, and by the manager's sweep while it waits. `setInterval` is
 * faked, so the sweep runs where a row says so and nowhere else.
 */

vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return {
    ...actual,
    pinnedPost: vi.fn(actual.pinnedPost),
    validateUrl: vi.fn(actual.validateUrl),
  };
});

const NAME = "gh";
const HANDLE = `secret://${NAME}`;
const REVOKED_ROW = {
  success: false,
  detail: { status: "revoked", error: ErrorCode.SECRET_REVOKED },
};
const SUPERSEDED_ROW = {
  success: false,
  detail: { status: "pending", error: ErrorCode.OAUTH_FLOW_FAILED },
};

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
const codeConfig = () => authCodeConfig(endpoints.tokenUrl());
const deviceConfig = () => ({
  ...deviceCodeConfig(endpoints.tokenUrl(), endpoints.deviceUrl()),
  client_secret: "device-secret",
});
const credentialsConfig = () => clientCredentialsConfig(endpoints.tokenUrl());

let engine: VaultEngine;
let told: { secretId: string; err: unknown }[];

const pendingAnswer: Handler = (_req, res) => {
  res.writeHead(400, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "authorization_pending" }));
};

useImmediatePolls();
const vault = useFlowEngine("harpoc-flow-check-");
const { managers } = vault;

beforeEach(() => {
  engine = vault.engine();
  posts = 0;
  told = [];
  tokenHandler = defaultTokenHandler;
  deviceHandler = deviceAnswerHandler();
});

function managed(more?: OAuthManagerOptions): OAuthManager {
  const manager = new OAuthManager(engine, options(more));
  managers.push(manager);
  return manager;
}

/** A manager on a fake engine, for a row about the check's own answer. */
function onFake(fake: FakeEngine, more?: OAuthManagerOptions): OAuthManager {
  const manager = fakeEngineManager(fake, options(more));
  managers.push(manager);
  return manager;
}

function options(more?: OAuthManagerOptions): OAuthManagerOptions {
  return {
    callbackPort: 0,
    onBackgroundFlowError: (secretId, err) => told.push({ secretId, err }),
    ...more,
  };
}

const SETTLED_MS = 5_000;

/** The code `completion` rejects with; a flow that runs on fails its row here, not at the row's limit. */
function endedBy(completion: Promise<unknown>, code: ErrorCode): Promise<VaultError> {
  const running = new Promise<never>((_, reject) => {
    setTimeout(() => {
      reject(new Error("the flow still runs"));
    }, SETTLED_MS).unref();
  });
  return expectVaultError(() => Promise.race([completion, running]), code);
}

const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

function callbackRows(secretId: string): unknown[] {
  return engine
    .queryAudit({ secretId, eventType: AuditEventType.OAUTH_CALLBACK })
    .map(({ success, detail }) => ({ success, detail }));
}

function trailLength(): number {
  const row = storeDbOf<Statements>(engine).prepare("SELECT COUNT(*) AS count FROM audit_log");
  return (row.get() as { count: number }).count;
}

function redirectOf(authUrl: string): URL {
  const { searchParams } = new URL(authUrl);
  const callback = new URL(searchParams.get("redirect_uri") as string);
  callback.searchParams.set("code", "redirect-code");
  callback.searchParams.set("state", searchParams.get("state") as string);
  return callback;
}

async function redirect(authUrl: string): Promise<void> {
  expect((await fetch(redirectOf(authUrl))).status).toBe(200);
}

const probe = (authUrl: string): Promise<Response> =>
  fetch(`http://127.0.0.1:${redirectOf(authUrl).port}/not-the-callback`);

async function expectListening(authUrl: string): Promise<void> {
  expect((await probe(authUrl)).status).toBe(404);
}

async function expectClosed(authUrl: string): Promise<void> {
  await expect(probe(authUrl)).rejects.toThrow();
}

async function secondEngine(): Promise<VaultEngine> {
  const other = new VaultEngine({
    dbPath: join(vault.dir(), "test.vault.db"),
    sessionPath: join(vault.dir(), "session.json"),
  });
  await expect(other.loadSession()).resolves.toBe(true);
  return other;
}

/** The token endpoint keeps each request open until the row answers it; `arrived` settles as the first comes in. */
function holdRequests(): { arrived: Promise<void>; answer: (handler: Handler) => void } {
  const open: { req: Parameters<Handler>[0]; res: ServerResponse }[] = [];
  const arrived = deferred();
  tokenHandler = (req, res) => {
    open.push({ req, res });
    arrived.resolve();
  };
  return {
    arrived: arrived.promise,
    answer: (handler) => {
      for (const { req, res } of open.splice(0)) handler(req, res);
    },
  };
}

/** The same for the next lookup of the token endpoint's address, which each flow awaits ahead of its request. */
function holdValidation(): { entered: Promise<void>; release: () => void } {
  let release: (() => void) | undefined;
  const entered = deferred();
  const real = vi.mocked(validateUrl).getMockImplementation() as typeof validateUrl;
  const tokenUrl = endpoints.tokenUrl();
  vi.mocked(validateUrl).mockImplementation(async (url, ...rest) => {
    const validated = await real(url, ...rest);
    if (url === tokenUrl) {
      await new Promise<void>((resolve) => {
        release = resolve;
        entered.resolve();
      });
    }
    return validated;
  });
  const restore = (): void => {
    vi.mocked(validateUrl).mockImplementation(real);
    release?.();
  };
  onTestFinished(restore);
  return { entered: entered.promise, release: restore };
}

/** The token endpoint answers each request with `answer`; `further(count)` settles once that many more have come in. */
function countRequests(answer: Handler): { further: (count: number) => Promise<void> } {
  let due = 0;
  let reached = deferred();
  tokenHandler = (req, res) => {
    due -= 1;
    if (due === 0) reached.resolve();
    answer(req, res);
  };
  return {
    further: (count) => {
      due = count;
      reached = deferred();
      return reached.promise;
    },
  };
}

interface Running {
  secretId: string;
  completion: Promise<unknown>;
}

const GRANTS: {
  grant: string;
  /** How often the host is told of the flow's own end: a foreground flow's caller reads it. */
  reports: number;
  run: (manager: OAuthManager) => Promise<Running>;
}[] = [
  {
    grant: "authorization_code",
    reports: 1,
    run: async (manager) => {
      const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
      await redirect(start.authUrl);
      return start;
    },
  },
  {
    grant: "device_code",
    reports: 1,
    run: async (manager) => {
      deviceHandler = deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL });
      const start = await manager.startDeviceCode(NAME, deviceConfig());
      return { secretId: secretIdNow(engine), completion: start.completion };
    },
  },
  {
    grant: "client_credentials",
    reports: 0,
    run: async (manager) => {
      const created = vi.spyOn(engine, "createOAuthSecret");
      const completion = manager.startClientCredentials(NAME, credentialsConfig());
      completion.catch(() => undefined);
      await (created.mock.results[0]?.value as Promise<unknown>);
      created.mockRestore();
      return { secretId: secretIdNow(engine), completion };
    },
  },
];

const statusOf = (secretId: string): unknown =>
  storeDbOf<Statements>(engine)
    .prepare(
      `SELECT s.status, o.access_token_encrypted AS token
         FROM secrets s JOIN oauth_tokens o ON o.secret_id = s.id WHERE s.id = ?`,
    )
    .get(secretId);

describe("a flow ahead of its request", () => {
  it("the Argon2 stub answers the engine's key derivations", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it.each(GRANTS)(
    "a secret revoked behind the start: no request carries the client secret, and the flow ends with its one row ($grant)",
    async ({ run, reports }) => {
      const create = engine.createOAuthSecret.bind(engine);
      vi.spyOn(engine, "createOAuthSecret").mockImplementationOnce(async (...args) => {
        const start = await create(...args);
        await engine.revokeSecret(HANDLE);
        return start;
      });

      const { secretId, completion } = await run(managed());

      const err = await endedBy(completion, ErrorCode.SECRET_REVOKED);
      await flushed();
      expect(posts).toBe(0);
      expect(callbackRows(secretId)).toEqual([REVOKED_ROW]);
      expect(told).toEqual(Array.from({ length: reports }, () => ({ secretId, err })));
      sweep(3);
      expect(callbackRows(secretId)).toHaveLength(1);
    },
  );

  it("each device poll asks: a revoke between two polls leaves the second unsent", async () => {
    const requests = holdRequests();
    const { secretId, completion } = await (GRANTS[1] as (typeof GRANTS)[number]).run(managed());
    await requests.arrived;

    await engine.revokeSecret(HANDLE);
    requests.answer(pendingAnswer);

    await endedBy(completion, ErrorCode.SECRET_REVOKED);
    expect(posts).toBe(1);
    expect(callbackRows(secretId)).toEqual([REVOKED_ROW]);
  });

  it.each([
    {
      what: "the engine's own fault",
      fault: () => VaultError.internalError("the OAuth flow check failed unexpectedly"),
      code: ErrorCode.INTERNAL_ERROR,
      message: "the OAuth flow check failed unexpectedly",
    },
    {
      what: "an error that is no VaultError",
      fault: () => new Error("zq-foreign-text"),
      code: ErrorCode.OAUTH_FLOW_FAILED,
      message: "OAuth flow failed: unexpected failure",
    },
    {
      what: "an engine without the check",
      fault: undefined,
      code: ErrorCode.OAUTH_FLOW_FAILED,
      message: "OAuth flow failed: unexpected failure",
    },
  ])("a fault of the check ends each flow unsent: $what", async ({ fault, code, message }) => {
    deviceHandler = deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL });
    const fake = makeFakeEngine();
    if (fault) {
      fake.assertFlowPending.mockImplementation(() => {
        throw fault();
      });
    } else {
      delete (fake as Partial<typeof fake>).assertFlowPending;
    }
    const manager = onFake(fake);

    const flow = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    await redirect(flow.authUrl);
    const ended = [await endedBy(flow.completion, code)];
    const device = await manager.startDeviceCode(NAME, deviceConfig());
    ended.push(await endedBy(device.completion, code));
    ended.push(
      await expectVaultError(() => manager.startClientCredentials(NAME, credentialsConfig()), code),
    );

    expect(ended.map((err) => err.message)).toEqual([message, message, message]);
    await flushed();
    expect(told.map(({ err }) => err)).toEqual(ended.slice(0, 2));
    expect(posts).toBe(0);
    expect(fake.completeOAuthFlow).toHaveBeenCalledTimes(0);
  });

  it.each([
    { grant: "authorization_code", entry: GRANTS[0] as (typeof GRANTS)[number] },
    { grant: "client_credentials", entry: GRANTS[2] as (typeof GRANTS)[number] },
  ])(
    "a flow that is over by the time its endpoint is looked up sends nothing ($grant)",
    async ({ entry }) => {
      const ends = [
        {
          end: async () => {
            await engine.revokeSecret(HANDLE);
            sweep();
          },
          code: ErrorCode.SECRET_REVOKED,
        },
        {
          end: (manager: OAuthManager) => {
            manager.cancelPendingFlows();
          },
          code: ErrorCode.OAUTH_FLOW_FAILED,
        },
      ];
      for (const { end, code } of ends) {
        const manager = managed();
        const validation = holdValidation();
        const { completion } = await entry.run(manager);
        await validation.entered;

        await end(manager);
        validation.release();

        await endedBy(completion, code);
        await flushed();
        expect(posts).toBe(0);
      }
    },
  );
});

describe("the sweep over the live flows", () => {
  it("a revoke by a second engine on the same file closes a waiting listener at the next sweep, and frees its slot", async () => {
    const manager = managed({ maxPendingAuthorizations: 1 });
    const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    const other = await secondEngine();
    try {
      await other.revokeSecret(HANDLE);
    } finally {
      await other.destroy();
    }

    vi.advanceTimersByTime(OAUTH_FLOW_RECHECK_MS - 1);
    await expectListening(start.authUrl);
    vi.advanceTimersByTime(1);

    const err = await endedBy(start.completion, ErrorCode.SECRET_REVOKED);
    await expectClosed(start.authUrl);
    await flushed();
    expect(told).toEqual([{ secretId: start.secretId, err }]);
    expect(callbackRows(start.secretId)).toEqual([REVOKED_ROW]);
    const next = await manager.startAuthorizationCodeDeferred("next", codeConfig());
    await expectListening(next.authUrl);
    manager.cancelPendingFlows();
    await expect(next.completion).rejects.toBeDefined();
    expect(posts).toBe(0);
  });

  it("a revoke ends a device flow inside a pause longer than the interval, with no request of it", async () => {
    const manager = managed();
    const { completion } = await manager.startDeviceCode(NAME, deviceConfig());
    const secretId = secretIdNow(engine);
    await engine.revokeSecret(HANDLE);

    sweep();

    const err = await endedBy(completion, ErrorCode.SECRET_REVOKED);
    await flushed();
    sweep(3);
    expect(posts).toBe(0);
    expect(told).toEqual([{ secretId, err }]);
    expect(callbackRows(secretId)).toEqual([REVOKED_ROW]);
  });

  it.each([
    {
      grant: "authorization_code",
      older: (manager: OAuthManager): Promise<{ completion: Promise<void> }> =>
        manager.startAuthorizationCodeDeferred(NAME, codeConfig()),
    },
    {
      grant: "device_code",
      older: (manager: OAuthManager): Promise<{ completion: Promise<void> }> =>
        manager.startDeviceCode(NAME, deviceConfig()),
    },
  ])(
    "a restart through a second manager ends the older flow at the next sweep with its one row, and the newer completes ($grant)",
    async ({ older }) => {
      const { completion } = await older(managed());
      const second = managed();
      const newer = await second.startAuthorizationCodeDeferred(NAME, codeConfig());

      sweep();

      const err = await endedBy(completion, ErrorCode.OAUTH_FLOW_FAILED);
      expect(err.message).toBe("OAuth flow failed: OAuth flow superseded");
      await flushed();
      expect(told).toEqual([{ secretId: newer.secretId, err }]);
      expect(callbackRows(newer.secretId)).toEqual([SUPERSEDED_ROW]);
      sweep(3);
      await redirect(newer.authUrl);
      await newer.completion;
      expect(callbackRows(newer.secretId)).toEqual([
        expect.objectContaining({ success: true }),
        SUPERSEDED_ROW,
      ]);
      expect(posts).toBe(1);
    },
  );

  it("a lock ends a code flow and a device flow with no row, and nothing is sent", async () => {
    const manager = managed();
    const code = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    const device = await manager.startDeviceCode("dev", deviceConfig());
    await engine.lock();
    const before = trailLength();

    sweep();

    const ended = [
      await endedBy(code.completion, ErrorCode.VAULT_LOCKED),
      await endedBy(device.completion, ErrorCode.VAULT_LOCKED),
    ];
    await expectClosed(code.authUrl);
    await flushed();
    expect(told.map(({ err }) => err)).toEqual(ended);
    expect(trailLength()).toBe(before);
    expect(posts).toBe(0);
  });

  it("a waiting flow holds no file session open: its expiry stays put, and behind it the engine seals and the flow ends with no row", async () => {
    const manager = managed();
    const { completion } = await manager.startDeviceCode(NAME, deviceConfig());
    const expiry = (): number =>
      (
        JSON.parse(readFileSync(join(vault.dir(), "session.json"), "utf8")) as {
          expires_at: number;
        }
      ).expires_at;
    await slideSettled(engine);
    const [before, trail] = [expiry(), trailLength()];

    const third = Math.floor(DEFAULT_SESSION_TTL_MS / OAUTH_FLOW_RECHECK_MS / 3) - 1;
    for (let i = 0; i < 3; i++) {
      sweep(third);
      await slideSettled(engine);
      expect(expiry()).toBe(before);
    }
    expect(engine.getState()).toBe(VaultState.UNLOCKED);
    expect(trailLength()).toBe(trail);
    const ended = vi.spyOn(engine, "assertFlowPending");
    sweep(6);

    await endedBy(completion, ErrorCode.VAULT_LOCKED);
    expect(engine.getState()).toBe(VaultState.SEALED);
    expect(ended.mock.results.map(({ type }) => type).filter((type) => type === "throw")).toEqual([
      "throw",
    ]);
  });

  it("while its flows pass, the trail gains nothing and each goes on", async () => {
    const manager = managed();
    const code = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    const device = await manager.startDeviceCode("dev", deviceConfig());
    const before = trailLength();
    const asked = vi.spyOn(engine, "assertFlowPending");

    sweep(3);

    expect(asked.mock.results.map(({ type }) => type)).toEqual(Array(6).fill("return"));
    expect(trailLength()).toBe(before);
    await expectListening(code.authUrl);
    await redirect(code.authUrl);
    await code.completion;
    manager.cancelPendingFlows();
    await expect(device.completion).rejects.toBeDefined();
    expect(told).toEqual([]);
  });

  it("a predecessor superseded in its own manager polls on unasked, with no row and no report, until the restart ends it", async () => {
    let starts = 0;
    let answerRestart: (() => void) | undefined;
    const asked = deferred();
    deviceHandler = (req, res) => {
      starts += 1;
      if (starts === 1) {
        deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL })(req, res);
        return;
      }
      answerRestart = () => {
        deviceAnswerHandler()(req, res);
      };
      asked.resolve();
    };
    const polls = countRequests(pendingAnswer);
    const manager = managed();
    const first = await manager.startDeviceCode(NAME, deviceConfig());
    const secretId = secretIdNow(engine);

    const restart = manager.startDeviceCode(NAME, deviceConfig());
    await asked.promise;
    const before = posts;
    await polls.further(3);
    expect(posts).toBeGreaterThan(before + 2);
    sweep(2);
    await polls.further(3);
    expect(posts).toBeGreaterThan(before + 5);
    expect(callbackRows(secretId)).toEqual([]);

    answerRestart?.();
    const second = await restart;
    await endedBy(first.completion, ErrorCode.OAUTH_FLOW_FAILED);
    await flushed();
    sweep();
    expect(callbackRows(secretId)).toEqual([]);
    expect(told).toEqual([]);
    expect(manager.cancelFlow(secretId)).toBe(true);
    await expect(second.completion).rejects.toBeDefined();
  });

  it.each([
    {
      what: "a completed flow",
      end: async () => undefined,
      writes: "completeOAuthFlow" as const,
      code: undefined,
      rows: [expect.objectContaining({ success: true })],
    },
    {
      what: "a flow refused ahead of its exchange",
      end: () => engine.revokeSecret(HANDLE),
      writes: "assertFlowPending" as const,
      code: ErrorCode.SECRET_REVOKED,
      rows: [REVOKED_ROW],
    },
  ])(
    "$what whose listener is still closing gets no row from a late sweep",
    async ({ end, writes, code, rows }) => {
      let release: () => void = () => undefined;
      const closing = new Promise<void>((resolve) => {
        release = resolve;
      });
      const realStop = CallbackServer.prototype.stop;
      const stop = vi.spyOn(CallbackServer.prototype, "stop").mockImplementation(async function (
        this: CallbackServer,
      ) {
        await closing;
        return realStop.call(this);
      });
      onTestFinished(() => {
        release();
        stop.mockRestore();
      });
      const manager = managed();
      const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
      await end();
      const written = answered(engine, writes);
      await redirect(start.authUrl);
      await written;
      expect(callbackRows(start.secretId)).toHaveLength(1);

      sweep(2);

      expect(callbackRows(start.secretId)).toEqual(rows);
      release();
      if (code === undefined) await expect(start.completion).resolves.toBeUndefined();
      else await endedBy(start.completion, code);
      await flushed();
      expect(told).toHaveLength(code === undefined ? 0 : 1);
    },
  );

  it.each([
    {
      grant: "authorization_code",
      start: async (manager: OAuthManager) => {
        await redirect((await manager.startAuthorizationCodeDeferred(NAME, codeConfig())).authUrl);
      },
    },
    {
      grant: "device_code",
      start: async (manager: OAuthManager) => {
        deviceHandler = deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL });
        await manager.startDeviceCode(NAME, deviceConfig());
      },
    },
    {
      grant: "client_credentials",
      start: async (manager: OAuthManager) => {
        void manager.startClientCredentials(NAME, credentialsConfig());
      },
    },
  ])(
    "from the turn in which its completion is called a flow is asked no more ($grant)",
    async ({ start }) => {
      const fake = makeFakeEngine();
      let finish: () => void = () => undefined;
      let asked: number | undefined;
      const completing = deferred();
      fake.completeOAuthFlow.mockImplementation(() => {
        sweep();
        asked = fake.assertFlowPending.mock.calls.length;
        completing.resolve();
        return new Promise<void>((resolve) => {
          finish = resolve;
        });
      });

      await start(onFake(fake));
      await completing.promise;
      sweep(2);

      expect([asked, fake.assertFlowPending.mock.calls.length]).toEqual([1, 1]);
      finish();
      await flushed();
      expect(vi.getTimerCount()).toBe(0);
      expect(fake.completeOAuthFlow).toHaveBeenCalledTimes(1);
    },
  );

  it.each([
    {
      what: "the engine's own fault",
      fault: () => VaultError.internalError("the OAuth flow check failed unexpectedly"),
    },
    { what: "an error that is no VaultError", fault: () => new Error("store fault") },
  ])("a fault of the check skips the sweep, and the next asks again: $what", async ({ fault }) => {
    const fake = makeFakeEngine();
    const manager = onFake(fake);
    const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    fake.assertFlowPending.mockImplementation(() => {
      throw fault();
    });

    sweep(2);
    await expectListening(start.authUrl);
    fake.assertFlowPending.mockImplementation(() => {
      throw VaultError.secretRevoked();
    });
    sweep();

    await endedBy(start.completion, ErrorCode.SECRET_REVOKED);
    await flushed();
    expect(fake.assertFlowPending.mock.calls).toEqual(Array(3).fill(["sid-1", "mark-1"]));
    expect(told).toHaveLength(1);
  });

  it("an engine without the check ends no waiting flow", async () => {
    const fake = makeFakeEngine();
    delete (fake as Partial<typeof fake>).assertFlowPending;
    const manager = onFake(fake);
    const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());

    sweep(2);

    await expectListening(start.authUrl);
    manager.cancelPendingFlows();
    await expect(start.completion).rejects.toBeDefined();
  });

  it("flowRecheckMs sets the interval", async () => {
    const fake = makeFakeEngine();
    const manager = onFake(fake, { flowRecheckMs: 250 });
    const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());

    vi.advanceTimersByTime(249);
    expect(fake.assertFlowPending).toHaveBeenCalledTimes(0);
    vi.advanceTimersByTime(1);
    expect(fake.assertFlowPending).toHaveBeenCalledTimes(1);

    manager.cancelPendingFlows();
    await expect(start.completion).rejects.toBeDefined();
  });

  it.each([
    { given: Number.NaN, taken: OAUTH_FLOW_RECHECK_MS },
    { given: 0, taken: OAUTH_FLOW_RECHECK_MS },
    { given: -5, taken: OAUTH_FLOW_RECHECK_MS },
    { given: 0.5, taken: OAUTH_FLOW_RECHECK_MS },
    { given: Number.POSITIVE_INFINITY, taken: OAUTH_FLOW_RECHECK_MS },
    { given: 2_147_483_648, taken: OAUTH_FLOW_RECHECK_MS },
    { given: 1, taken: 1 },
    { given: 2_147_483_647, taken: 2_147_483_647 },
  ])(
    "a flowRecheckMs of $given sweeps every $taken ms: one that is not finite, below 1 or above 2147483647 is the default",
    async ({ given, taken }) => {
      const timers = vi.spyOn(globalThis, "setInterval");
      try {
        const fake = makeFakeEngine();
        const manager = onFake(fake, { flowRecheckMs: given });
        const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());

        expect(timers.mock.calls.map(([, ms]) => ms)).toEqual([taken]);
        vi.advanceTimersByTime(taken);
        expect(fake.assertFlowPending).toHaveBeenCalledTimes(1);

        manager.cancelPendingFlows();
        await expect(start.completion).rejects.toBeDefined();
      } finally {
        timers.mockRestore();
      }
    },
  );

  it("one timer serves every live flow, holds no process open and goes with the last of them", async () => {
    const manager = managed();
    const timer = (): NodeJS.Timeout | null =>
      (manager as unknown as { recheckTimer: NodeJS.Timeout | null }).recheckTimer;
    expect(vi.getTimerCount()).toBe(0);

    const code = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    const device = await manager.startDeviceCode("dev", deviceConfig());
    expect(vi.getTimerCount()).toBe(1);
    expect(timer()?.hasRef()).toBe(false);

    await redirect(code.authUrl);
    await code.completion;
    await flushed();
    expect(vi.getTimerCount()).toBe(1);
    manager.cancelPendingFlows();
    await expect(device.completion).rejects.toBeDefined();
    await flushed();
    expect(vi.getTimerCount()).toBe(0);

    await manager.startClientCredentials("cc", credentialsConfig());
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a start that fails leaves no timer behind", async () => {
    const manager = managed();
    deviceHandler = (_req, res) => {
      res.writeHead(500);
      res.end();
    };
    const bind = vi
      .spyOn(CallbackServer.prototype, "start")
      .mockRejectedValueOnce(new Error("no port"));
    try {
      await expect(
        manager.startAuthorizationCodeDeferred(NAME, codeConfig()),
      ).rejects.toBeDefined();
      expect(vi.getTimerCount()).toBe(0);
      await expect(manager.startDeviceCode("dev", deviceConfig())).rejects.toBeDefined();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      bind.mockRestore();
    }
  });
});

describe("a flow that was ended", () => {
  it.each(GRANTS)(
    "a request in flight at the ending is not waited for, and its tokens are dropped ($grant)",
    async ({ run, reports }) => {
      const requests = holdRequests();
      const { secretId, completion } = await run(managed());
      await requests.arrived;
      await engine.revokeSecret(HANDLE);

      sweep();

      const err = await endedBy(completion, ErrorCode.SECRET_REVOKED);
      requests.answer(defaultTokenHandler);
      await expect(vi.mocked(pinnedPost).mock.results.at(-1)?.value).resolves.toMatchObject({
        status: 200,
      });
      await flushed();
      expect(statusOf(secretId)).toEqual({ status: "revoked", token: null });
      expect(callbackRows(secretId)).toEqual([REVOKED_ROW]);
      expect(told).toEqual(Array.from({ length: reports }, () => ({ secretId, err })));
      expect(posts).toBe(1);
    },
  );

  it.each(GRANTS)(
    "a flow cancelled while its request is out stores nothing, writes no row and is not reported ($grant)",
    async ({ run }) => {
      const requests = holdRequests();
      const manager = managed();
      const { secretId, completion } = await run(manager);
      await requests.arrived;

      expect(manager.cancelFlow(secretId)).toBe(true);
      requests.answer(defaultTokenHandler);

      const err = await endedBy(completion, ErrorCode.OAUTH_FLOW_FAILED);
      expect(err.message).toBe("OAuth flow failed: OAuth flow cancelled");
      await flushed();
      expect(statusOf(secretId)).toEqual({ status: "pending", token: null });
      expect(callbackRows(secretId)).toEqual([]);
      expect(told).toEqual([]);
      expect(posts).toBe(1);
    },
  );

  it("a lock while a poll is out: the completion refuses the tokens, with no row", async () => {
    const requests = holdRequests();
    const { secretId, completion } = await (GRANTS[1] as (typeof GRANTS)[number]).run(managed());
    await requests.arrived;
    await engine.lock();
    const before = trailLength();
    const completed = vi.spyOn(engine, "completeOAuthFlow");

    requests.answer(defaultTokenHandler);

    const err = await endedBy(completion, ErrorCode.VAULT_LOCKED);
    await flushed();
    expect(completed).toHaveBeenCalledTimes(1);
    expect(statusOf(secretId)).toEqual({ status: "pending", token: null });
    expect(trailLength()).toBe(before);
    expect(told).toEqual([{ secretId, err }]);
    expect(posts).toBe(1);
  });

  it("a cancel in the turn of the ending does not silence it", async () => {
    const manager = managed();
    const start = await manager.startAuthorizationCodeDeferred(NAME, codeConfig());
    await engine.revokeSecret(HANDLE);

    sweep();
    manager.cancelPendingFlows();

    const err = await endedBy(start.completion, ErrorCode.SECRET_REVOKED);
    await flushed();
    expect(told).toEqual([{ secretId: start.secretId, err }]);
  });

  it("a code flow ended inside its bind window: the listener goes as it is bound, and the completion holds the refusal", async () => {
    const { startSpy, entered, releaseBind } = gateCallbackServerStart();
    onTestFinished(() => {
      releaseBind();
      startSpy.mockRestore();
    });
    const starting = managed().startAuthorizationCodeDeferred(NAME, codeConfig());
    await entered;
    await engine.revokeSecret(HANDLE);
    sweep();
    releaseBind();

    const start = await starting;
    await endedBy(start.completion, ErrorCode.SECRET_REVOKED);
    await expectClosed(start.authUrl);
    expect(callbackRows(start.secretId)).toEqual([REVOKED_ROW]);
    expect(startSpy).toHaveBeenCalledTimes(1);
  });

  it.each([
    { what: "answers", answer: deviceAnswerHandler({ interval: IMMEDIATE_POLL_INTERVAL }) },
    { what: "fails", answer: jsonTextHandler("no JSON") },
  ])(
    "a device flow ended while its start is out holds the refusal where the start $what",
    async ({ answer }) => {
      let release: (() => void) | undefined;
      const asked = deferred();
      deviceHandler = (req, res) => {
        release = () => {
          answer(req, res);
        };
        asked.resolve();
      };
      const starting = managed().startDeviceCode(NAME, deviceConfig());
      starting.catch(() => undefined);
      await asked.promise;
      const secretId = secretIdNow(engine);
      await engine.revokeSecret(HANDLE);
      sweep();
      release?.();

      await endedBy(
        starting.then(({ completion }) => completion),
        ErrorCode.SECRET_REVOKED,
      );
      expect(posts).toBe(0);
      expect(callbackRows(secretId)).toEqual([REVOKED_ROW]);
    },
  );
});
