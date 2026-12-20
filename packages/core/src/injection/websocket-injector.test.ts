import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import type { MockInstance } from "vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicy, InjectionPolicyInput, WebsocketAction } from "@harpoc/shared";
import { ActionType, ErrorCode, injectionPolicyInputSchema } from "@harpoc/shared";
import type { FakeWsServer, FakeWsScript } from "./__fixtures__/fake-ws-server.js";
import { startFakeWsServer } from "./__fixtures__/fake-ws-server.js";
import { validateUrl } from "./url-validator.js";
import { buildWsAuditDetails, executeWebsocketAction } from "./websocket-injector.js";
import { copiesOf, expectAbsent, expectVaultError } from "@harpoc/test-utils";

vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return { ...actual, validateUrl: vi.fn(actual.validateUrl) };
});

const SECRET = "ws-secret-value";

function baseAction(partial: Record<string, unknown> = {}): WebsocketAction {
  return {
    type: ActionType.WEBSOCKET,
    url: "ws://127.0.0.1:0/",
    injection: { type: "bearer" },
    ...partial,
  } as unknown as WebsocketAction;
}

function basePolicy(partial: Partial<InjectionPolicyInput> = {}): InjectionPolicy {
  return injectionPolicyInputSchema.parse({
    url_allowlist: server ? [`ws://127.0.0.1:${server.port}/*`] : [],
    ...partial,
  });
}

function secretBytes(value = SECRET): Uint8Array {
  return new TextEncoder().encode(value);
}

let server: FakeWsServer | undefined;

async function start(script: FakeWsScript): Promise<FakeWsServer> {
  server = await startFakeWsServer(script);
  return server;
}

afterEach(async () => {
  if (server) {
    await server.close();
    server = undefined;
  }
});

describe("executeWebsocketAction — handshake credential injection", () => {
  it("carries a bearer credential in the Authorization header at the handshake", async () => {
    const fake = await start({});
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(fake.requests()).toHaveLength(1);
    expect(fake.requests()[0]?.headers.authorization).toBe(`Bearer ${SECRET}`);
  });

  it("carries a named header credential at the handshake", async () => {
    const fake = await start({});
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      injection: { type: "header", header_name: "X-Api-Key" },
    });

    await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(fake.requests()[0]?.headers["x-api-key"]).toBe(SECRET);
  });

  it("carries a query-param credential in the handshake URL", async () => {
    const fake = await start({});
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/connect`,
      injection: { type: "query", query_param: "token" },
    });

    await executeWebsocketAction(action, secretBytes(), basePolicy());

    const seenUrl = fake.requests()[0]?.url ?? "";
    expect(seenUrl).toContain(`token=${SECRET}`);
  });

  it("carries a basic_auth credential in the Authorization header at the handshake", async () => {
    const fake = await start({});
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      injection: { type: "basic_auth" },
    });

    await executeWebsocketAction(action, secretBytes("wsuser:ws-pass"), basePolicy());

    const authorization = fake.requests()[0]?.headers.authorization ?? "";
    expect(authorization).toBe(`Basic ${Buffer.from("wsuser:ws-pass").toString("base64")}`);
    expect(Buffer.from(authorization.slice("Basic ".length), "base64").toString("utf8")).toBe(
      "wsuser:ws-pass",
    );
  });

  it("offers the action's subprotocols in Sec-WebSocket-Protocol and completes when the server selects one", async () => {
    const fake = await start({ subprotocol: "chat.v1" });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      subprotocols: ["chat.v2", "chat.v1"],
    });

    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(fake.requests()[0]?.headers["sec-websocket-protocol"]).toBe("chat.v2, chat.v1");
    expect(result).toEqual({ type: ActionType.WEBSOCKET, messages: [], close_code: 1000 });
  });

  it("refuses WEBSOCKET_CONNECT_FAILED when the server selects none of the offered subprotocols", async () => {
    const fake = await start({});
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      subprotocols: ["chat.v2"],
    });

    await expectVaultError(
      () => executeWebsocketAction(action, secretBytes(), basePolicy()),
      ErrorCode.WEBSOCKET_CONNECT_FAILED,
    );
    expect(fake.requests()[0]?.headers["sec-websocket-protocol"]).toBe("chat.v2");
  });

  it("never places the credential in a sent frame", async () => {
    const fake = await start({});
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      message: "hello from the vault",
    });

    await executeWebsocketAction(action, secretBytes(), basePolicy());

    expectAbsent(fake.clientFrames()[0]?.payload.toString("utf8"), SECRET);
    expect(fake.clientFrames()).toHaveLength(1);
    expect(fake.clientFrames()[0]?.payload.toString("utf8")).toBe("hello from the vault");
  });
});

describe("executeWebsocketAction — bounded collect", () => {
  it("stops at max_messages when the server sends more", async () => {
    const fake = await start({ messages: ["m1", "m2", "m3", "m4", "m5"] });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      collect: { max_messages: 2, window_ms: 5_000 },
    });

    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(result.messages).toEqual(["m1", "m2"]);
  });

  it("stops at window_ms when the server stalls after fewer than max_messages", async () => {
    const fake = await start({ messages: ["only"], stall: true });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      collect: { max_messages: 5, window_ms: 150 },
    });

    const start2 = Date.now();
    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());
    const elapsed = Date.now() - start2;

    expect(result.messages).toEqual(["only"]);
    expect(elapsed).toBeGreaterThanOrEqual(140);
  }, 10_000);

  it("defaults to max_messages=1 when collect is not specified", async () => {
    const fake = await start({ messages: ["first", "second"] });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(result.messages).toEqual(["first"]);
  });
});

describe("executeWebsocketAction — binary frames", () => {
  it("decodes a binary frame's bytes as UTF-8 text", async () => {
    const fake = await start({ messages: ["h\u00e9llo \u2713"], binary: true });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });
    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());
    expect(result.messages).toEqual(["h\u00e9llo \u2713"]);
  });

  it("redacts the credential from a binary frame and reports sanitized", async () => {
    const fake = await start({ messages: [`echo: ${SECRET}`], binary: true });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });
    const execution = await executeWebsocketAction(action, secretBytes(), basePolicy());
    expectAbsent(JSON.stringify(execution.result.messages), SECRET);
    expect(execution.result.messages).toEqual(["echo: [REDACTED]"]);
    expect(execution.sanitized).toBe(true);
  });
});

describe("executeWebsocketAction — bounded close wait", () => {
  it("still resolves within timeout_ms when the server never completes the closing handshake", async () => {
    // Regression for the `waitWithTimeout` guard: a server that accepts the
    // connection, never sends anything, and then swallows our Close frame
    // (never acking it, never ending the TCP connection) must not hang the
    // exchange forever. Without the guard, this test hangs until vitest's
    // own test timeout — it does not fail cleanly with a bounded elapsed time.
    const fake = await start({ stall: true, neverAckClose: true });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      timeout_ms: 200,
      collect: { max_messages: 1, window_ms: 50 },
    });

    const started = Date.now();
    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());
    const elapsed = Date.now() - started;

    // No server Close frame was ever received, so undici's `close` event
    // never fires — the close code the injector observed is null.
    expect(result.close_code).toBeNull();
    // Bounded by collect's window_ms (50) plus the close-wait timeout (200),
    // not by vitest's own test timeout — proves the guard is what ended it.
    expect(elapsed).toBeGreaterThanOrEqual(230);
    expect(elapsed).toBeLessThan(3_000);
  }, 10_000);
});

describe("executeWebsocketAction — response_mode shaping", () => {
  it("redacts the credential from frames under filtered (the default)", async () => {
    const fake = await start({ messages: [`echo: ${SECRET}`] });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());

    expectAbsent(result.messages[0], SECRET);
    expect(result.messages[0]).toContain("[REDACTED]");
  });

  // The redaction is invisible in the wire result, so the execution
  // reports it and the engine stamps its success row from that.
  it("reports sanitized when a frame carried the credential", async () => {
    const fake = await start({ messages: [`echo: ${SECRET}`] });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    const execution = await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(execution.sanitized).toBe(true);
  });

  it("reports sanitized false under full, which redacts nothing", async () => {
    const fake = await start({ messages: [`echo: ${SECRET}`] });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      response_mode: "full",
    });

    const execution = await executeWebsocketAction(
      action,
      secretBytes(),
      basePolicy({ response_mode: "full" }),
    );

    expect(execution.sanitized).toBe(false);
  });

  it("returns frames verbatim under full", async () => {
    const fake = await start({ messages: [`echo: ${SECRET}`] });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      response_mode: "full",
    });

    const { result } = await executeWebsocketAction(
      action,
      secretBytes(),
      basePolicy({ response_mode: "full" }),
    );

    expect(result.messages[0]).toBe(`echo: ${SECRET}`);
  });

  it("returns no messages under status_only, only the close code", async () => {
    const fake = await start({ messages: [`echo: ${SECRET}`] });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      response_mode: "status_only",
    });

    const { result } = await executeWebsocketAction(action, secretBytes(), basePolicy());

    expect(result.messages).toEqual([]);
    expect(result.close_code).not.toBeNull();
  });

  it("refuses a loosening per-invocation override BEFORE dialing (RESPONSE_MODE_NOT_ALLOWED)", async () => {
    const fake = await start({});
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      response_mode: "full",
    });

    await expect(
      executeWebsocketAction(action, secretBytes(), basePolicy({ response_mode: "filtered" })),
    ).rejects.toMatchObject({ code: ErrorCode.RESPONSE_MODE_NOT_ALLOWED });

    // Before dialing: no connection ever reached the fake server.
    expect(fake.requests()).toHaveLength(0);
  });

  it("allows a tightening per-invocation override (status_only under a filtered floor)", async () => {
    const fake = await start({ messages: ["m1"] });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      response_mode: "status_only",
    });

    await expect(
      executeWebsocketAction(action, secretBytes(), basePolicy({ response_mode: "filtered" })),
    ).resolves.toMatchObject({ result: { messages: [] } });
  });
});

describe("executeWebsocketAction — non-101 / connection failure", () => {
  it("refuses a generic non-101 handshake response as WEBSOCKET_CONNECT_FAILED", async () => {
    const fake = await start({ respondStatus: 400 });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    await expect(executeWebsocketAction(action, secretBytes(), basePolicy())).rejects.toMatchObject(
      { code: ErrorCode.WEBSOCKET_CONNECT_FAILED },
    );
  });

  it("never follows a 3xx handshake response — refuses as WEBSOCKET_CONNECT_FAILED", async () => {
    const fake = await start({ respondStatus: 302 });
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    await expect(executeWebsocketAction(action, secretBytes(), basePolicy())).rejects.toMatchObject(
      { code: ErrorCode.WEBSOCKET_CONNECT_FAILED },
    );

    // Exactly one request — the redirect target was never dialed.
    expect(fake.requests()).toHaveLength(1);
  });

  it("refuses a refused connection (nothing listening) as WEBSOCKET_CONNECT_FAILED", async () => {
    const action = baseAction({ url: "ws://127.0.0.1:1/" });

    await expect(
      executeWebsocketAction(
        action,
        secretBytes(),
        basePolicy({ url_allowlist: ["ws://127.0.0.1:1/*"] }),
      ),
    ).rejects.toMatchObject({ code: ErrorCode.WEBSOCKET_CONNECT_FAILED });
  });

  // The sibling of the HTTP injector's case: a connect that
  // never completes — a listener that accepts the TCP connection and never
  // answers the TLS ClientHello. `waitForOpen` gives up at `timeout_ms`, but
  // neither it nor `ws.close()` reaches undici's connector, whose own timer
  // defaults to 10 s; a `close()` of the per-call dispatcher waited for it, so
  // the refusal settled ~10.6 s late and the half-open socket was held as long.
  it("a connect that never completes refuses WEBSOCKET_CONNECT_FAILED within timeout_ms and releases the socket at the budget", async () => {
    const sockets = new Set<Socket>();
    let releasedAt: Promise<number> | undefined;
    const blackhole = createTcpServer((socket) => {
      sockets.add(socket);
      // Consumed, never answered: a paused socket holding the unread
      // ClientHello would never emit `end`, so the release could not be seen.
      socket.resume();
      releasedAt ??= new Promise((resolve) =>
        socket.once("close", () => resolve(performance.now())),
      );
      socket.once("close", () => sockets.delete(socket));
    });
    await new Promise<void>((resolve) => blackhole.listen(0, "127.0.0.1", resolve));
    const { port } = blackhole.address() as AddressInfo;
    try {
      const started = performance.now();
      await expectVaultError(
        () =>
          executeWebsocketAction(
            baseAction({ url: `wss://127.0.0.1:${port}/`, timeout_ms: 1_000 }),
            secretBytes(),
            basePolicy({ url_allowlist: [`wss://127.0.0.1:${port}/*`] }),
          ),
        ErrorCode.WEBSOCKET_CONNECT_FAILED,
      );
      expect(performance.now() - started).toBeLessThan(5_000);
      expect(releasedAt).toBeDefined();
      let guard: NodeJS.Timeout | undefined;
      const released = await Promise.race([
        releasedAt as Promise<number>,
        new Promise<number>((resolve) => {
          guard = setTimeout(() => resolve(Number.POSITIVE_INFINITY), 8_000);
        }),
      ]);
      clearTimeout(guard);
      expect(released - started).toBeLessThan(5_000);
    } finally {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve, reject) =>
        blackhole.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });

  it("does not leak the credential in a thrown error's message", async () => {
    const fake = await start({ respondStatus: 400 });
    const action = baseAction({
      url: `ws://127.0.0.1:${fake.port}/`,
      injection: { type: "query", query_param: "token" },
    });

    const err = await expectVaultError(
      () => executeWebsocketAction(action, secretBytes(), basePolicy()),
      ErrorCode.WEBSOCKET_CONNECT_FAILED,
    );
    expectAbsent(err.message, SECRET);
  });
});

describe("buildWsAuditDetails", () => {
  it("projects url, whether a message was sent, and the messages actually received", () => {
    const action = baseAction({ url: "ws://127.0.0.1:9/", message: "hi" });
    const details = buildWsAuditDetails(action, { messages: ["a", "b"], close_code: 1000 });
    expect(details).toEqual({ url: "ws://127.0.0.1:9/", sent: 1, received: 2 });
  });

  it("reports sent: 0 when no message was configured", () => {
    const action = baseAction({ url: "ws://127.0.0.1:9/" });
    const details = buildWsAuditDetails(action, { messages: [], close_code: 1000 });
    expect(details.sent).toBe(0);
  });
});

describe("executeWebsocketAction — URL allowlist (deny-by-default)", () => {
  it("refuses an empty url_allowlist before any socket work", async () => {
    const fake = await start({});
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/` });

    await expect(
      executeWebsocketAction(action, secretBytes(), basePolicy({ url_allowlist: [] })),
    ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
    expect(fake.requests()).toHaveLength(0);
  });

  it("refuses a URL outside the allowlist, naming the URL and nothing else", async () => {
    const fake = await start({});
    const action = baseAction({ url: `ws://127.0.0.1:${fake.port}/feed` });

    await expect(
      executeWebsocketAction(
        action,
        secretBytes(),
        basePolicy({ url_allowlist: ["wss://stream.example.com/*"] }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCode.URL_NOT_ALLOWED,
      message: `URL not in secret allowlist: ws://127.0.0.1:${fake.port}/feed`,
    });
    expect(fake.requests()).toHaveLength(0);
  });
});

describe("executeWebsocketAction — a signal aborted during the lookup", () => {
  it("an aborted signal sends nothing", async () => {
    const fake = await start({});
    const controller = new AbortController();
    const real = await vi.importActual<typeof import("./url-validator.js")>("./url-validator.js");
    vi.mocked(validateUrl).mockImplementationOnce(async (...args) => {
      const answer = await real.validateUrl(...args);
      controller.abort();
      return answer;
    });

    await expectVaultError(
      () =>
        executeWebsocketAction(
          baseAction({ url: `ws://127.0.0.1:${fake.port}/` }),
          secretBytes(),
          basePolicy(),
          controller.signal,
        ),
      ErrorCode.VAULT_LOCKED,
    );

    expect(fake.requests().length).toBe(0);
  });
});

describe("executeWebsocketAction reads the value's text through a view", () => {
  it("a handshake that carries the value: no Buffer.from took it", async () => {
    const fake = await start({});
    const value = secretBytes();
    const from: MockInstance<typeof Buffer.from> = vi.spyOn(Buffer, "from");
    try {
      await executeWebsocketAction(
        baseAction({ url: `ws://127.0.0.1:${fake.port}/` }),
        value,
        basePolicy(),
      );

      expect(fake.requests()[0]?.headers.authorization).toBe(`Bearer ${SECRET}`);
      expect(copiesOf(from, value)).toHaveLength(0);
    } finally {
      from.mockRestore();
    }
  });
});
