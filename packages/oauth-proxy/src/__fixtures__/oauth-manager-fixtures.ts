import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { OAUTH_FLOW_RECHECK_MS } from "@harpoc/shared";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { VaultEngine } from "@harpoc/core";
import { storeDbOf } from "@harpoc/test-utils";
import { CallbackServer } from "../callback-server.js";
import { DeviceCodeFlow } from "../flows/device-code.js";
import { OAuthManager } from "../oauth-manager.js";
import type { OAuthManagerOptions } from "../oauth-manager.js";

export type Handler = (req: IncomingMessage, res: ServerResponse) => void;

export const defaultTokenHandler: Handler = (_req, res) => {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(
    JSON.stringify({
      access_token: "mgr-access-token",
      refresh_token: "mgr-refresh-token",
      expires_in: 3600,
    }),
  );
};

/** Reads the request whole, then closes the socket unanswered: `fetch` fails with undici's `UND_ERR_SOCKET`. */
export const closingHandler: Handler = (req) => {
  req.resume();
  req.on("end", () => {
    req.socket.destroy();
  });
};

/** Answers `307` to `/beyond` on its own server; a request that follows it is counted and served a token. */
export function redirectingHandler(): { handler: Handler; followed: () => number } {
  let followed = 0;
  return {
    handler: (req, res) => {
      if (req.url === "/beyond") {
        followed += 1;
        defaultTokenHandler(req, res);
        return;
      }
      res.writeHead(307, { Location: "/beyond" });
      res.end();
    },
    followed: () => followed,
  };
}

/** `fetch` failures whose texts carry `marker`, each with the word a text must name it by. */
export function fetchFailures(
  marker: string,
): { what: string; thrown: () => unknown; word: string }[] {
  return [
    {
      what: "a listed code on the cause",
      thrown: () =>
        Object.assign(new TypeError(marker), {
          cause: Object.assign(new Error(marker), { code: "ECONNRESET" }),
        }),
      word: "ECONNRESET",
    },
    {
      what: "an unlisted code",
      thrown: () =>
        Object.assign(new TypeError(marker), {
          cause: Object.assign(new Error(marker), { code: marker }),
        }),
      word: "unknown error",
    },
    {
      what: "the timeout",
      thrown: () => new DOMException(marker, "TimeoutError"),
      word: "timeout",
    },
  ];
}

/** JSON answers that parse to no object; the string and the array carry `marker`. */
export function nonObjectAnswers(marker: string): { what: string; answer: string }[] {
  return [
    { what: "null", answer: "null" },
    { what: "a number", answer: "7" },
    { what: "a string", answer: JSON.stringify(marker) },
    { what: "an array", answer: JSON.stringify([marker]) },
  ];
}

/** Truthy JSON values that are no string; the object and the array carry `marker`. */
export function nonStringValues(marker: string): { what: string; value: unknown }[] {
  return [
    { what: "a number", value: 7 },
    { what: "an object", value: { text: marker } },
    { what: "an array", value: [marker] },
    { what: "true", value: true },
  ];
}

/** Falsy JSON values other than `null`. */
export function falsyValues(): { what: string; value: unknown }[] {
  return [
    { what: "an empty string", value: "" },
    { what: "0", value: 0 },
    { what: "false", value: false },
  ];
}

/** Answers `200` with `text` as its JSON body. */
export function jsonTextHandler(text: string): Handler {
  return (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(text);
  };
}

/** A usable device authorization answer, its `https` address included; `fields` replace or add to it. */
export function deviceAnswerHandler(fields: Record<string, unknown> = {}): Handler {
  return (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        device_code: "dc-1",
        user_code: "USER-1",
        verification_uri: "https://example.com/device",
        interval: 60,
        expires_in: 600,
        ...fields,
      }),
    );
  };
}

/** Two loopback servers for the file; each request goes to the handler the getter returns now. */
export function useLoopbackEndpoints(
  tokenHandler: () => Handler,
  deviceHandler: () => Handler,
): { tokenUrl: () => string; deviceUrl: () => string } {
  let tokenServer: Server;
  let tokenServerUrl = "";
  let deviceServer: Server;
  let deviceServerUrl = "";

  beforeAll(async () => {
    tokenServer = createServer((req, res) => {
      tokenHandler()(req, res);
    });
    await new Promise<void>((resolve) => {
      tokenServer.listen(0, "127.0.0.1", () => resolve());
    });
    const tokenAddr = tokenServer.address() as { port: number };
    tokenServerUrl = `http://127.0.0.1:${tokenAddr.port}`;

    deviceServer = createServer((req, res) => {
      deviceHandler()(req, res);
    });
    await new Promise<void>((resolve) => {
      deviceServer.listen(0, "127.0.0.1", () => resolve());
    });
    const deviceAddr = deviceServer.address() as { port: number };
    deviceServerUrl = `http://127.0.0.1:${deviceAddr.port}`;
  });

  afterAll(() => {
    tokenServer.close();
    deviceServer.close();
  });

  return { tokenUrl: () => tokenServerUrl, deviceUrl: () => deviceServerUrl };
}

/**
 * A real vault for each test of the file, its clock faked behind the unlock, so that the engine's
 * own monitor stays on the real one: a manager's sweep runs where a row says `sweep` and nowhere
 * else, and only the flow's check can seal. A manager that a row makes joins `managers`, which the
 * teardown cancels ahead of the engine's end.
 */
export function useFlowEngine(prefix: string): {
  engine: () => VaultEngine;
  dir: () => string;
  managers: OAuthManager[];
} {
  const managers: OAuthManager[] = [];
  let dir: string;
  let engine: VaultEngine;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), prefix));
    engine = new VaultEngine({
      dbPath: join(dir, "test.vault.db"),
      sessionPath: join(dir, "session.json"),
    });
    await engine.initVault("password");
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  });

  afterEach(async () => {
    for (const manager of managers.splice(0)) manager.cancelPendingFlows();
    vi.useRealTimers();
    await engine.destroy();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  return { engine: () => engine, dir: () => dir, managers };
}

export const sweep = (times = 1): void => {
  vi.advanceTimersByTime(times * OAUTH_FLOW_RECHECK_MS);
};

export interface Statements {
  prepare(sql: string): { get(...params: unknown[]): unknown };
}

/** The newest secret's id, read without a wait and without a row. */
export function secretIdNow(engine: VaultEngine): string {
  return (
    storeDbOf<Statements>(engine)
      .prepare("SELECT id FROM secrets ORDER BY created_at DESC, rowid DESC LIMIT 1")
      .get() as { id: string }
  ).id;
}

export function clientCredentialsConfig(tokenUrl: string): OAuthProviderConfig {
  return {
    provider: "custom",
    grant_type: "client_credentials",
    token_endpoint: tokenUrl,
    client_id: "cc-client",
    client_secret: "cc-secret",
    scopes: ["api.read"],
  };
}

export function authCodeConfig(tokenUrl: string): OAuthProviderConfig {
  return {
    provider: "custom",
    grant_type: "authorization_code",
    token_endpoint: tokenUrl,
    auth_endpoint: "https://example.com/auth",
    client_id: "auth-code-client",
    client_secret: "auth-code-secret",
  };
}

export function deviceCodeConfig(tokenUrl: string, deviceUrl: string): OAuthProviderConfig {
  return {
    provider: "custom",
    grant_type: "device_code",
    token_endpoint: tokenUrl,
    device_authorization_endpoint: deviceUrl,
    client_id: "device-client",
  };
}

export interface FakeEngine {
  createOAuthSecret: Mock;
  assertFlowPending: Mock;
  auditOAuthFlowFailure: Mock;
  completeOAuthFlow: Mock;
}

/** `pqKeyExchange` is what the engine answers, whatever the configuration of a start asks. */
export function makeFakeEngine({ pqKeyExchange = false } = {}): FakeEngine {
  let starts = 0;
  return {
    createOAuthSecret: vi.fn(async () => ({
      handle: "secret://gh",
      secretId: "sid-1",
      flowMark: `mark-${String(++starts)}`,
      pqKeyExchange,
    })),
    assertFlowPending: vi.fn(() => undefined),
    auditOAuthFlowFailure: vi.fn(() => undefined),
    completeOAuthFlow: vi.fn(async () => undefined),
  };
}

export function fakeEngineManager(fake: FakeEngine, options?: OAuthManagerOptions): OAuthManager {
  return new OAuthManager(fake as unknown as VaultEngine, options);
}

/** Distinct secretId per name — the cap is about *concurrent* flows. */
export function makePerNameFakeEngine(): FakeEngine {
  return {
    createOAuthSecret: vi.fn(async (name: string) => ({
      handle: `secret://${name}`,
      secretId: `sid-${name}`,
      flowMark: `mark-${name}`,
      pqKeyExchange: false,
    })),
    assertFlowPending: vi.fn(() => undefined),
    auditOAuthFlowFailure: vi.fn(() => undefined),
    completeOAuthFlow: vi.fn(async () => undefined),
  };
}

/**
 * A promise and the call that settles it. A stub makes that call where its event arrives, and the
 * row awaits the promise under its own time limit: a poll gives up after a second of real time.
 */
export function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve: () => void = () => undefined;
  const promise = new Promise<void>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

type EngineAnswer = "assertFlowPending" | "auditOAuthFlowFailure" | "completeOAuthFlow";

/**
 * Settles once the engine's next call of `method` has answered or thrown: what that call writes
 * is then written. The call itself runs in its caller's turn, as it does unwatched.
 */
export function answered(engine: VaultEngine, method: EngineAnswer): Promise<void> {
  const seam = engine as unknown as Record<EngineAnswer, (...args: unknown[]) => unknown>;
  const call = seam[method].bind(engine);
  const over = deferred();
  const settle = (): void => {
    over.resolve();
  };
  vi.spyOn(seam, method).mockImplementationOnce((...args) => {
    let answer: unknown;
    try {
      answer = call(...args);
    } finally {
      void Promise.resolve(answer).then(settle, settle);
    }
    return answer;
  });
  return over.promise;
}

/**
 * Hold every `CallbackServer.start` inside the bind: the spy waits for
 * `releaseBind()` and then delegates to the real implementation, so a test can
 * observe a flow that has been started but has not yet bound its port;
 * `entered` settles as the first start reaches the bind.
 */
export function gateCallbackServerStart(): {
  startSpy: MockInstance<CallbackServer["start"]>;
  entered: Promise<void>;
  releaseBind: () => void;
} {
  let releaseBind: () => void = () => {};
  const gate = new Promise<void>((resolve) => {
    releaseBind = resolve;
  });
  const entered = deferred();
  const realStart = CallbackServer.prototype.start;
  const startSpy = vi.spyOn(CallbackServer.prototype, "start").mockImplementation(async function (
    this: CallbackServer,
    state: string,
    timeoutMs?: number,
  ) {
    entered.resolve();
    await gate;
    return realStart.call(this, state, timeoutMs);
  });
  return { startSpy, entered: entered.promise, releaseBind };
}

/** The `interval`, in seconds, whose pause `immediatePolls()` ends at once. */
export const IMMEDIATE_POLL_INTERVAL = 1;

/**
 * End every device poll's pause of `IMMEDIATE_POLL_INTERVAL` seconds at once: a
 * spy on `DeviceCodeFlow.prototype`'s private `sleep`, which hands any other
 * pause to the flow's own `sleep`.
 */
export function immediatePolls(): MockInstance<
  (ms: number, signal?: AbortSignal) => Promise<void>
> {
  const prototype = DeviceCodeFlow.prototype as unknown as {
    sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  };
  const realSleep = prototype.sleep;
  return vi.spyOn(prototype, "sleep").mockImplementation(function (
    this: DeviceCodeFlow,
    ms: number,
    signal?: AbortSignal,
  ) {
    return ms === IMMEDIATE_POLL_INTERVAL * 1000
      ? Promise.resolve()
      : realSleep.call(this, ms, signal);
  });
}

/** `immediatePolls()` around each test of the file or the block that calls it. */
export function useImmediatePolls(): void {
  let polls: MockInstance<(ms: number, signal?: AbortSignal) => Promise<void>>;

  beforeEach(() => {
    polls = immediatePolls();
  });

  afterEach(() => {
    polls.mockRestore();
  });
}

/** JSON texts of an answer's `expires_in` or `interval`, each with the whole seconds `answerSeconds` reads. */
export function secondsAnswers(): { what: string; raw: string; seconds: number | undefined }[] {
  return [
    { what: "zero", raw: "0", seconds: undefined },
    { what: "a negative number", raw: "-1", seconds: undefined },
    { what: "half a second", raw: "0.5", seconds: undefined },
    { what: "a number past 2147483647", raw: "2147483648", seconds: undefined },
    { what: "1e400, which JSON reads as Infinity", raw: "1e400", seconds: undefined },
    { what: "a fraction over an hour", raw: "3600.5", seconds: 3600 },
    { what: "a text of digits", raw: '"3600"', seconds: 3600 },
  ];
}
