import { timingSafeEqual } from "node:crypto";
import { IncomingMessage } from "node:http";
import { Server } from "node:net";
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import type { MockInstance } from "vitest";
import { Client } from "@modelcontextprotocol/client";
import { CLIENT_CAPABILITIES_META_KEY, InMemoryTransport } from "@modelcontextprotocol/server";
import type { McpServer, ServerContext } from "@modelcontextprotocol/server";
import {
  allZero,
  connectModernInMemoryClient,
  expectAbsent,
  silenceTokenlessWarning,
} from "@harpoc/test-utils";
import type { InMemoryMcpClient } from "@harpoc/test-utils";
import type { VaultEngine } from "@harpoc/core";
import type { OAuthManager } from "@harpoc/oauth-proxy";
import { ErrorCode, tokenlessStdioCaller, VaultError } from "@harpoc/shared";
import { createMcpServer } from "../server.js";
import type { CreateMcpServerOptions } from "../server.js";
import { valueRequestState } from "./request-state.js";
import * as ttyPrompt from "./tty-prompt.js";
import * as valueCollector from "./value-collector.js";
import {
  collectValueViaUrlElicitation,
  elicitValueViaInputRequired,
  resumeValueCollection,
  runModernValueRound,
  startValueCollector,
} from "./value-collector.js";
import type { ValueCollector } from "./value-collector.js";

silenceTokenlessWarning();

// The collector's token compare, observed —
// node:crypto's timingSafeEqual wrapped as a pass-through spy for the file.
vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, timingSafeEqual: vi.fn(actual.timingSafeEqual) };
});

const FORM_HEADERS = { "content-type": "application/x-www-form-urlencoded" };
const FORM_CREATE_VALUE = "browser-entered-value";
const FORM_ROTATE_VALUE = "rotated-value";
const PROMPT_CREATE_VALUE = "typed-at-the-terminal";
const PROMPT_CLIENT_SECRET = "client-secret-at-the-terminal";
const PROMPT_ROTATE_VALUE = "rotated-at-the-terminal";

function postBody(value: string): string {
  return `value=${encodeURIComponent(value)}`;
}

describe("startValueCollector", () => {
  it("serves the one-time form and collects the posted value", async () => {
    const collector = await startValueCollector({ subject: "my-api-key", operation: "create" });
    try {
      const form = await fetch(collector.url);
      expect(form.status).toBe(200);
      expect(await form.text()).toContain("my-api-key");

      const post = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("v@l+ue 1"),
      });
      expect(post.status).toBe(200);

      const value = await collector.waitForValue();
      expect(Buffer.from(value).toString("utf8")).toBe("v@l+ue 1");
    } finally {
      await collector.close();
    }
  });

  it("is single-use: the second submission gets 410", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      await fetch(collector.url, { method: "POST", headers: FORM_HEADERS, body: postBody("x") });
      await collector.waitForValue();

      const again = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("y"),
      });
      expect(again.status).toBe(410);
      const form = await fetch(collector.url);
      expect(form.status).toBe(410);
    } finally {
      await collector.close();
    }
  });

  it("rejects wrong tokens with 404 without settling the wait", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const base = new URL(collector.url);
      const wrong = `${base.origin}/collect/${"A".repeat(43)}`;
      const res = await fetch(wrong, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("x"),
      });
      expect(res.status).toBe(404);

      const ok = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("real"),
      });
      expect(ok.status).toBe(200);
      expect(Buffer.from(await collector.waitForValue()).toString("utf8")).toBe("real");
    } finally {
      await collector.close();
    }
  });

  it("rejects empty values with 400 and stays open", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "rotate" });
    try {
      const empty = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: "value=",
      });
      expect(empty.status).toBe(400);

      await fetch(collector.url, { method: "POST", headers: FORM_HEADERS, body: postBody("v2") });
      expect(Buffer.from(await collector.waitForValue()).toString("utf8")).toBe("v2");
    } finally {
      await collector.close();
    }
  });

  it("rejects oversized bodies with 413", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const res = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("x".repeat(200 * 1024)),
      });
      expect(res.status).toBe(413);
    } finally {
      await collector.close();
    }
  });

  it("times out the wait", async () => {
    const collector = await startValueCollector({
      subject: "k",
      operation: "create",
      timeoutMs: 50,
    });
    await expect(collector.waitForValue()).rejects.toThrow("timed out");
  });

  it("close() rejects a pending wait and stops the listener", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    const wait = collector.waitForValue();
    await collector.close();
    await expect(wait).rejects.toThrow("closed");
    await expect(fetch(collector.url)).rejects.toThrow();
  });
});

describe("startValueCollector — the form's chunks and the value's buffer", () => {
  let read: MockInstance<IncomingMessage["read"]>;
  let from: MockInstance<typeof Buffer.from>;

  beforeEach(() => {
    read = vi.spyOn(IncomingMessage.prototype, "read");
    from = vi.spyOn(Buffer, "from");
  });

  afterEach(() => {
    read.mockRestore();
    from.mockRestore();
  });

  /** Every chunk of a request body the collector's server read, as node handed it. */
  function chunksRead(): Buffer[] {
    return read.mock.results
      .map((result) => result.value as unknown)
      .filter((value): value is Buffer => Buffer.isBuffer(value) && value.length > 0);
  }

  it("a posted value: every chunk of the form's body is zero once the value resolves, and the value is encoded into a buffer of its own that no Buffer.from took", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const post = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody(FORM_CREATE_VALUE),
      });
      expect(post.status).toBe(200);
      const value = await collector.waitForValue();

      expect(Array.from(value)).toEqual(Array.from(new TextEncoder().encode(FORM_CREATE_VALUE)));
      expect([value.byteOffset, value.buffer.byteLength]).toEqual([0, value.byteLength]);
      const chunks = chunksRead();
      expect(chunks.reduce((total, chunk) => total + chunk.length, 0)).toBe(
        postBody(FORM_CREATE_VALUE).length,
      );
      expect(chunks.every(allZero)).toBe(true);
      expect(from.mock.calls.filter((args) => args[0] === FORM_CREATE_VALUE)).toHaveLength(0);
    } finally {
      await collector.close();
    }
  });

  it("an empty value: every chunk of the form's body is zero once the 400 is answered", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const empty = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: "value=",
      });
      expect(empty.status).toBe(400);

      const chunks = chunksRead();
      expect(chunks.map((chunk) => chunk.length)).toEqual(["value=".length]);
      expect(chunks.every(allZero)).toBe(true);
    } finally {
      await collector.close();
    }
  });

  it("an oversized body: every chunk the collector read, the one past the cap included, is zero once the 413 is answered", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const res = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("x".repeat(200 * 1024)),
      });
      expect(res.status).toBe(413);

      const chunks = chunksRead();
      expect(chunks.reduce((total, chunk) => total + chunk.length, 0)).toBeGreaterThan(128 * 1024);
      expect(chunks.every(allZero)).toBe(true);
    } finally {
      await collector.close();
    }
  });
});

/**
 * (a) `timingSafeEqual` throws ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH on
 * unequal lengths, and the length guard in matchesToken was the only thing
 * standing between a short URL token and an unhandled throw out of a
 * synchronous node:http handler — which takes the whole vault process down.
 * (b) Nothing bounded how many collectors could be live at once, each pinning
 * a loopback listener and a five-minute timer.
 */
describe("startValueCollector — request-handler robustness", () => {
  const tokenLengths = [0, 1, 20, 42, 44, 200];

  it("answers 404 for every wrong token length and stays serving", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const base = new URL(collector.url).origin;
      for (const len of tokenLengths) {
        const res = await fetch(`${base}/collect/${"A".repeat(len)}`);
        expect(res.status).toBe(404);
      }

      // Still healthy: neither the process nor the listener went down.
      const ok = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("still-working"),
      });
      expect(ok.status).toBe(200);
      expect(Buffer.from(await collector.waitForValue()).toString("utf8")).toBe("still-working");
    } finally {
      await collector.close();
    }
  });

  it("answers 404 for a path outside the collect prefix", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const base = new URL(collector.url).origin;
      expect((await fetch(`${base}/`)).status).toBe(404);
      expect((await fetch(`${base}/collect`)).status).toBe(404);
    } finally {
      await collector.close();
    }
  });
});

describe("startValueCollector — concurrency ceiling", () => {
  it("refuses to open more collectors than the ceiling, and recovers as they close", async () => {
    const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
    try {
      for (let i = 0; i < 8; i++) {
        open.push(await startValueCollector({ subject: `k${String(i)}`, operation: "create" }));
      }

      await expect(
        startValueCollector({ subject: "overflow", operation: "create" }),
      ).rejects.toThrow(/concurrent value collectors/);

      // Closing one frees exactly one slot.
      await (open.pop() as Awaited<ReturnType<typeof startValueCollector>>).close();
      const refilled = await startValueCollector({ subject: "refill", operation: "create" });
      open.push(refilled);
    } finally {
      for (const collector of open) await collector.close();
    }
  }, 20_000);

  it("a collector closed before it listens rejects and gives its principal's place back", async () => {
    const options = { subject: "k", operation: "create", principal: "agent:closed" } as const;
    const listen = vi.spyOn(Server.prototype, "listen");
    const open: ValueCollector[] = [];
    try {
      listen.mockImplementationOnce(function (this: Server) {
        return this.close();
      });
      await expect(startValueCollector(options)).rejects.toThrow("Value collector closed");

      open.push(await startValueCollector(options), await startValueCollector(options));
      await expect(startValueCollector(options)).rejects.toThrow("for this caller");
    } finally {
      listen.mockRestore();
      await Promise.all(open.map((collector) => collector.close()));
    }
  });

  it("a caller degrades gracefully when the ceiling is reached", async () => {
    const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
    try {
      for (let i = 0; i < 8; i++) {
        open.push(await startValueCollector({ subject: `k${String(i)}`, operation: "create" }));
      }

      // The elicitation caller must fall through to the next channel rather
      // than surfacing an error to the agent.
      const mcp = {
        server: {
          getClientCapabilities: () => ({ elicitation: { url: true } }),
          elicitInput: vi.fn(),
        },
      } as unknown as McpServer;

      await expect(
        collectValueViaUrlElicitation(mcp, { subject: "x", operation: "create" }),
      ).resolves.toBeNull();
    } finally {
      for (const collector of open) await collector.close();
    }
  }, 20_000);

  it("holds one principal to two live collectors while another principal still opens one", async () => {
    const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
    try {
      open.push(await startValueCollector({ subject: "a", operation: "create", principal: "p" }));
      open.push(await startValueCollector({ subject: "b", operation: "rotate", principal: "p" }));

      await expect(
        startValueCollector({ subject: "c", operation: "create", principal: "p" }),
      ).rejects.toThrow(/value collectors for this caller/);
      open.push(await startValueCollector({ subject: "d", operation: "create", principal: "q" }));

      // Closing one of p's frees exactly one slot for p.
      await (open.shift() as Awaited<ReturnType<typeof startValueCollector>>).close();
      open.push(await startValueCollector({ subject: "e", operation: "create", principal: "p" }));
    } finally {
      for (const collector of open) await collector.close();
    }
  }, 20_000);

  it("a modern round 1 degrades to null at the per-principal ceiling, and the process ceiling still holds", async () => {
    const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
    try {
      open.push(await startValueCollector({ subject: "a", operation: "create", principal: "p" }));
      open.push(await startValueCollector({ subject: "b", operation: "create", principal: "p" }));
      const ctx = {
        mcpReq: {
          envelope: { [CLIENT_CAPABILITIES_META_KEY]: { elicitation: { url: {} } } },
          requestState: () => undefined,
        },
      } as unknown as ServerContext;
      await expect(
        elicitValueViaInputRequired(
          { subject: "c", operation: "create", principal: "p", target: "/c" },
          ctx,
        ),
      ).resolves.toBeNull();

      for (let i = 1; i <= 6; i++) {
        const other = `q${String(i)}`;
        open.push(
          await startValueCollector({ subject: other, operation: "create", principal: other }),
        );
      }
      let refused: unknown;
      try {
        await startValueCollector({ subject: "ninth", operation: "create", principal: "r" });
      } catch (err) {
        refused = err;
      }
      expect((refused as Error).message).toMatch(/concurrent value collectors/);
      expect((refused as Error).message).not.toMatch(/for this caller/);
    } finally {
      for (const collector of open) await collector.close();
    }
  }, 20_000);

  it("keeps a simultaneous burst for one principal at the ceiling of two", async () => {
    const start = (subject: string) =>
      startValueCollector({ subject, operation: "create", principal: "burst" });
    const results = await Promise.allSettled([start("a"), start("b"), start("c")]);
    const open = results.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
    try {
      expect(open).toHaveLength(2);
      const reasons = results.flatMap((r) =>
        r.status === "rejected" ? [(r.reason as Error).message] : [],
      );
      expect(reasons).toHaveLength(1);
      expect(reasons[0]).toMatch(/value collectors for this caller/);
    } finally {
      for (const collector of open) await collector.close();
    }
  }, 20_000);
});

/**
 * The collector's stated values — it expires five minutes after it opens,
 * every answer carries `Cache-Control: no-store`, and the URL token is
 * compared in constant time (the docblock above `startValueCollector`: "a
 * 256-bit single-use token (timing-safe compared)").
 */
describe("startValueCollector — the stated values", () => {
  it("expires five minutes after it opens, not before", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let collector: ValueCollector | undefined;
    try {
      collector = await startValueCollector({ subject: "k", operation: "create" });
      let outcome: string | undefined;
      collector.waitForValue().then(
        () => (outcome = "value"),
        (err: unknown) => (outcome = (err as Error).message),
      );

      await vi.advanceTimersByTimeAsync(5 * 60_000 - 1);
      expect(outcome).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(outcome).toBe("Value collection timed out");
    } finally {
      vi.useRealTimers();
      await collector?.close();
    }
  });

  it("answers the form and the submission with Cache-Control: no-store", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const form = await fetch(collector.url);
      expect(form.status).toBe(200);
      expect(form.headers.get("cache-control")).toBe("no-store");
      await form.text();

      const post = await fetch(collector.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("no-store-value"),
      });
      expect(post.status).toBe(200);
      expect(post.headers.get("cache-control")).toBe("no-store");
      await post.text();
      await collector.waitForValue();
    } finally {
      await collector.close();
    }
  });

  it("compares the URL token with timingSafeEqual", async () => {
    const collector = await startValueCollector({ subject: "k", operation: "create" });
    try {
      const token = Buffer.from(new URL(collector.url).pathname.slice("/collect/".length), "utf8");
      expect(token).toHaveLength(43);
      vi.mocked(timingSafeEqual).mockClear();

      const form = await fetch(collector.url);
      expect(form.status).toBe(200);
      await form.text();
      expect(timingSafeEqual).toHaveBeenCalledWith(token, token);
    } finally {
      await collector.close();
    }
  });
});

describe("collectValueViaUrlElicitation", () => {
  interface FakeServerParts {
    caps: Record<string, unknown> | undefined;
    elicitInput?: ReturnType<typeof vi.fn>;
    notify?: ReturnType<typeof vi.fn>;
  }

  function fakeMcp(parts: FakeServerParts): McpServer {
    const notify = parts.notify ?? vi.fn().mockResolvedValue(undefined);
    return {
      server: {
        getClientCapabilities: () => parts.caps,
        elicitInput: parts.elicitInput ?? vi.fn(),
        createElicitationCompletionNotifier: () => notify,
      },
    } as unknown as McpServer;
  }

  it("returns null when the client declares no elicitation capability", async () => {
    const elicitInput = vi.fn();
    const mcp = fakeMcp({ caps: undefined, elicitInput });
    expect(await collectValueViaUrlElicitation(mcp, { subject: "k", operation: "create" })).toBe(
      null,
    );
    expect(elicitInput).toHaveBeenCalledTimes(0);
  });

  it("returns null for form-only elicitation capability", async () => {
    const elicitInput = vi.fn();
    const mcp = fakeMcp({ caps: { elicitation: { form: {} } }, elicitInput });
    expect(await collectValueViaUrlElicitation(mcp, { subject: "k", operation: "create" })).toBe(
      null,
    );
    expect(elicitInput).toHaveBeenCalledTimes(0);
  });

  it("collects the value when the client accepts and the browser posts", async () => {
    const notify = vi.fn().mockResolvedValue(undefined);
    const elicitInput = vi.fn(async (params: { url: string; message: string }) => {
      expect(params.message).toContain('"my-key"');
      const form = await fetch(params.url);
      expect(form.status).toBe(200);
      const post = await fetch(params.url, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("collected-secret"),
      });
      expect(post.status).toBe(200);
      return { action: "accept" };
    });
    const mcp = fakeMcp({ caps: { elicitation: { url: {} } }, elicitInput, notify });

    const value = await collectValueViaUrlElicitation(mcp, {
      subject: "my-key",
      operation: "create",
    });
    expect(value).not.toBeNull();
    expect(Buffer.from(value as Uint8Array).toString("utf8")).toBe("collected-secret");
    expect(notify).toHaveBeenCalled();
  });

  it("returns null and closes the collector when the user declines", async () => {
    let seenUrl = "";
    const elicitInput = vi.fn((params: { url: string }) => {
      seenUrl = params.url;
      return Promise.resolve({ action: "decline" });
    });
    const mcp = fakeMcp({ caps: { elicitation: { url: {} } }, elicitInput });

    const value = await collectValueViaUrlElicitation(mcp, { subject: "k", operation: "rotate" });
    expect(value).toBe(null);
    await expect(fetch(seenUrl)).rejects.toThrow();
  });

  it("returns null when the elicitation request itself fails", async () => {
    const elicitInput = vi.fn().mockRejectedValue(new Error("client gone"));
    const mcp = fakeMcp({ caps: { elicitation: { url: {} } }, elicitInput });
    expect(await collectValueViaUrlElicitation(mcp, { subject: "k", operation: "create" })).toBe(
      null,
    );
  });
});

describe("URL-mode elicitation end-to-end (InMemory transport)", () => {
  function mockEngine(overrides: Record<string, unknown> = {}): VaultEngine {
    return {
      createSecret: vi
        .fn()
        .mockResolvedValue({ handle: "secret://api-key", status: "pending", message: "" }),
      rotateSecret: vi.fn().mockResolvedValue(undefined),
      getState: vi.fn().mockReturnValue("unlocked"),
      queryAudit: vi.fn().mockReturnValue([]),
      listSecrets: vi.fn().mockReturnValue([]),
      resolveSecretId: vi.fn().mockResolvedValue("uuid-123"),
      auditServerStart: vi.fn(),
      secretNameTaken: vi.fn().mockResolvedValue(false),
      assertRotateAllowed: vi.fn().mockResolvedValue(undefined),
      ...overrides,
    } as unknown as VaultEngine;
  }

  async function connect(
    engine: VaultEngine,
    clientOptions: ConstructorParameters<typeof Client>[1],
    serverOptions: Omit<CreateMcpServerOptions, "engine"> = {},
  ): Promise<{ client: Client; close: () => Promise<void> }> {
    const mcpServer = createMcpServer({ engine, allowTokenless: true, ...serverOptions });
    const client = new Client({ name: "e2e-client", version: "1.0.0" }, clientOptions);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await mcpServer.connect(serverTransport);
    await client.connect(clientTransport);
    return {
      client,
      close: async () => {
        await client.close();
        await mcpServer.close();
      },
    };
  }

  it("create_secret collects the value through the one-time form", async () => {
    const engine = mockEngine();
    let captured = "";
    vi.mocked(engine.createSecret).mockImplementation((input) => {
      captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
      return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
    });

    const { client, close } = await connect(engine, {
      capabilities: { elicitation: { url: {} } },
    });
    client.setRequestHandler("elicitation/create", async (request) => {
      const params = request.params as { mode?: string; url?: string };
      expect(params.mode).toBe("url");
      await fetch(params.url as string);
      await fetch(params.url as string, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("browser-entered-value"),
      });
      return { action: "accept" };
    });

    try {
      const result = (await client.callTool({
        name: "create_secret",
        arguments: { name: "api-key", type: "api_key" },
      })) as { content: Array<{ text: string }> };

      expectAbsent(result.content[0]?.text, FORM_CREATE_VALUE);
      const payload = JSON.parse(result.content[0]?.text ?? "{}") as {
        status: string;
        message: string;
      };
      expect(payload.status).toBe("created");
      expect(engine.createSecret).toHaveBeenCalledTimes(1);
      expect(engine.createSecret).toHaveBeenCalledWith(
        expect.objectContaining({ name: "api-key", type: "api_key", value: expect.anything() }),
        expect.objectContaining({
          principal_type: "user",
          principal_id: "tokenless-stdio",
          admin_scope: true,
        }),
      );
      expect(captured).toBe(FORM_CREATE_VALUE);
    } finally {
      await close();
    }
  });

  it("rotate_secret collects the new value through the one-time form", async () => {
    const engine = mockEngine();
    let captured = "";
    vi.mocked(engine.rotateSecret).mockImplementation((_handle: string, value: Uint8Array) => {
      captured = Buffer.from(value).toString("utf8");
      return Promise.resolve();
    });

    const { client, close } = await connect(engine, {
      capabilities: { elicitation: { url: {} } },
    });
    client.setRequestHandler("elicitation/create", async (request) => {
      const params = request.params as { url?: string };
      await fetch(params.url as string, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("rotated-value"),
      });
      return { action: "accept" };
    });

    try {
      const result = (await client.callTool({
        name: "rotate_secret",
        arguments: { handle: "secret://api-key" },
      })) as { content: Array<{ text: string }> };

      expectAbsent(result.content[0]?.text, FORM_ROTATE_VALUE);
      const payload = JSON.parse(result.content[0]?.text ?? "{}") as { status: string };
      expect(payload.status).toBe("rotated");
      expect(captured).toBe(FORM_ROTATE_VALUE);
    } finally {
      await close();
    }
  });

  it("falls back to deferred/pending for clients without elicitation.url", async () => {
    const engine = mockEngine();
    const { client, close } = await connect(engine, { capabilities: {} });

    try {
      const created = (await client.callTool({
        name: "create_secret",
        arguments: { name: "api-key", type: "api_key" },
      })) as { content: Array<{ text: string }> };
      const createdPayload = JSON.parse(created.content[0]?.text ?? "{}") as {
        status: string;
        message: string;
      };
      expect(createdPayload.status).toBe("pending");
      expect(createdPayload.message).toContain("harpoc secret set");
      expect(engine.createSecret).toHaveBeenCalledTimes(1);
      expect("value" in (vi.mocked(engine.createSecret).mock.calls[0]?.[0] as object)).toBe(false);

      const rotated = (await client.callTool({
        name: "rotate_secret",
        arguments: { handle: "secret://api-key" },
      })) as { content: Array<{ text: string }> };
      const rotatedPayload = JSON.parse(rotated.content[0]?.text ?? "{}") as { status: string };
      expect(rotatedPayload.status).toBe("pending_rotation");
      expect(engine.rotateSecret).toHaveBeenCalledTimes(0);
    } finally {
      await close();
    }
  });

  // The priority "URL-mode > CLI stdin > deferred" (thesis 04) as an ordering — a
  // URL-capable client on a server with the terminal prompt enabled collects
  // through the form, and the terminal prompt is never consulted.
  it("a URL-capable client collects through the form while the enabled terminal prompt is never consulted", async () => {
    const engine = mockEngine();
    const tty = vi
      .spyOn(ttyPrompt, "collectValueFromTty")
      .mockResolvedValue(new Uint8Array(Buffer.from("typed-at-the-terminal", "utf8")));
    let captured = "";
    vi.mocked(engine.createSecret).mockImplementation((input) => {
      captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
      return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
    });

    const { client, close } = await connect(
      engine,
      { capabilities: { elicitation: { url: {} } } },
      { enableTtyPrompt: true },
    );
    client.setRequestHandler("elicitation/create", async (request) => {
      const params = request.params as { url?: string };
      await fetch(params.url as string, {
        method: "POST",
        headers: FORM_HEADERS,
        body: postBody("browser-entered-value"),
      });
      return { action: "accept" };
    });

    try {
      const result = (await client.callTool({
        name: "create_secret",
        arguments: { name: "api-key", type: "api_key" },
      })) as { content: Array<{ text: string }> };
      expectAbsent(result.content[0]?.text, FORM_CREATE_VALUE);
      const payload = JSON.parse(result.content[0]?.text ?? "{}") as {
        status: string;
        message: string;
      };
      expect(payload.status).toBe("created");
      expect(payload.message).toContain("URL-mode elicitation");
      expect(captured).toBe("browser-entered-value");
      expect(tty).toHaveBeenCalledTimes(0);
    } finally {
      tty.mockRestore();
      await close();
    }
  });

  // The terminal-prompt fallback entered on the legacy (2025-11-25) leg — a
  // client without elicitation.url, a server with the prompt enabled — for
  // create_secret and start_oauth_flow; the value reaches the engine (or the
  // OAuth manager) and never the tool result.
  it("create_secret's legacy leg falls to the terminal prompt for a client without elicitation.url", async () => {
    const engine = mockEngine();
    const tty = vi
      .spyOn(ttyPrompt, "collectValueFromTty")
      .mockResolvedValue(new Uint8Array(Buffer.from("typed-at-the-terminal", "utf8")));
    let captured = "";
    vi.mocked(engine.createSecret).mockImplementation((input) => {
      captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
      return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
    });

    const { client, close } = await connect(
      engine,
      { capabilities: {} },
      { enableTtyPrompt: true },
    );
    try {
      const result = (await client.callTool({
        name: "create_secret",
        arguments: { name: "api-key", type: "api_key" },
      })) as { content: Array<{ text: string }> };
      expectAbsent(result.content[0]?.text, PROMPT_CREATE_VALUE);
      const payload = JSON.parse(result.content[0]?.text ?? "{}") as {
        status: string;
        message: string;
      };
      expect(payload.status).toBe("created");
      expect(payload.message).toContain("a terminal prompt");
      expect(tty).toHaveBeenCalledTimes(1);
      expect(tty).toHaveBeenCalledWith({ subject: "api-key", operation: "create" });
      expect(captured).toBe(PROMPT_CREATE_VALUE);
    } finally {
      tty.mockRestore();
      await close();
    }
  });

  it("create_secret's legacy leg zeroes the terminal-typed value when the engine refuses the create", async () => {
    const engine = mockEngine();
    vi.mocked(engine.createSecret).mockRejectedValue(VaultError.duplicateSecret("api-key"));
    const typed = new Uint8Array(Buffer.from("typed-at-the-terminal", "utf8"));
    const tty = vi.spyOn(ttyPrompt, "collectValueFromTty").mockResolvedValue(typed);

    const wire = await connect(engine, { capabilities: {} }, { enableTtyPrompt: true });
    try {
      const result = (await wire.client.callTool({
        name: "create_secret",
        arguments: { name: "api-key", type: "api_key" },
      })) as { isError?: boolean; content: Array<{ text: string }> };
      expect(result.isError).toBe(true);
      expect((result.content[0]?.text ?? "").includes("Secret already exists: api-key")).toBe(true);
      expect(tty).toHaveBeenCalledTimes(1);
      expect(vi.mocked(engine.createSecret).mock.calls[0]?.[0].value === typed).toBe(true);
      expect(typed.length).toBe("typed-at-the-terminal".length);
      expect(allZero(typed)).toBe(true);
    } finally {
      tty.mockRestore();
      await wire.close();
    }
  });

  it("start_oauth_flow's client-credentials leg falls to the terminal prompt for a client without elicitation.url", async () => {
    const engine = mockEngine({
      createOAuthSecret: vi
        .fn()
        .mockResolvedValue({ handle: "secret://m2m", secretId: "uuid-1", flowMark: "mark-1" }),
    });
    const tty = vi
      .spyOn(ttyPrompt, "collectValueFromTty")
      .mockResolvedValue(new Uint8Array(Buffer.from("client-secret-at-the-terminal", "utf8")));
    const startClientCredentials = vi
      .fn()
      .mockResolvedValue({ handle: "secret://m2m", status: "active", message: "authorized" });
    const oauthManager = {
      startDeviceCode: vi.fn(),
      startClientCredentials,
    } as unknown as OAuthManager;

    const { client, close } = await connect(
      engine,
      { capabilities: {} },
      { enableTtyPrompt: true, oauthManager },
    );
    try {
      const result = (await client.callTool({
        name: "start_oauth_flow",
        arguments: {
          name: "m2m",
          provider: "custom",
          grant_type: "client_credentials",
          client_id: "client-123",
          token_endpoint: "https://127.0.0.1:8443/oauth/token",
        },
      })) as { content: Array<{ text: string }> };
      expectAbsent(result.content[0]?.text, PROMPT_CLIENT_SECRET);
      const payload = JSON.parse(result.content[0]?.text ?? "{}") as Record<string, unknown>;
      expect(payload).toEqual({ handle: "secret://m2m", status: "active", message: "authorized" });
      expect(tty).toHaveBeenCalledTimes(1);
      expect(tty).toHaveBeenCalledWith({
        subject: "m2m (OAuth client secret)",
        operation: "create",
      });
      expect(startClientCredentials).toHaveBeenCalledWith(
        "m2m",
        expect.objectContaining({ client_secret: "client-secret-at-the-terminal" }),
        undefined,
        expect.objectContaining({ principal_id: "tokenless-stdio" }),
      );
    } finally {
      tty.mockRestore();
      await close();
    }
  });

  describe("the modern (2026-07-28) leg", () => {
    async function connectModern(
      engine: VaultEngine,
      enableTtyPrompt = false,
    ): Promise<InMemoryMcpClient> {
      return connectModernInMemoryClient(
        () => createMcpServer({ engine, allowTokenless: true, enableTtyPrompt }),
        { name: "e2e-client", version: "1.0.0" },
        { capabilities: { elicitation: { url: {} } } },
      );
    }

    async function connectModernWithToken(
      engine: VaultEngine,
      launchToken: string,
    ): Promise<InMemoryMcpClient> {
      return connectModernInMemoryClient(
        () => createMcpServer({ engine, launchToken }),
        { name: "e2e-client", version: "1.0.0" },
        { capabilities: { elicitation: { url: {} } } },
      );
    }

    function modernCtx(): ServerContext {
      return {
        mcpReq: {
          envelope: { [CLIENT_CAPABILITIES_META_KEY]: { elicitation: { url: {} } } },
        },
      } as unknown as ServerContext;
    }

    /**
     * Awaits the collector's end through the resume path. Either the resume reaches the collector first and
     * awaits its own `waitForValue()` rejection (its timeout) — `null` — or the collector's timer has already
     * closed it and the resume refuses the state as naming no live collection; both prove the collector is gone.
     */
    async function collectorTimedOut(requestState: string | undefined): Promise<void> {
      const state = await valueRequestState.verify(requestState as string, modernCtx());
      const outcome = await resumeValueCollection(state, state, {
        value: { action: "accept" },
      }).then(
        (value) => ({ value }),
        (thrown: unknown) => ({ thrown }),
      );
      if ("thrown" in outcome) {
        expect(outcome.thrown).toBeInstanceOf(VaultError);
        expect(outcome.thrown).toMatchObject({ code: ErrorCode.SCHEMA_VALIDATION_ERROR });
        expect((outcome.thrown as VaultError).message).toContain(
          "requestState names no live value collection for this caller",
        );
      } else {
        expect(outcome.value).toBeNull();
      }
    }

    async function retryRaw(
      modern: InMemoryMcpClient,
      requestState: unknown,
      action: "accept" | "decline",
      args: Record<string, unknown> = { name: "api-key", type: "api_key" },
    ): Promise<{ isError?: boolean; content: Array<{ text?: string }> }> {
      return (await modern.client.request({
        method: "tools/call",
        params: {
          name: "create_secret",
          arguments: args,
          requestState,
          inputResponses: { value: { action } },
        },
      })) as unknown as { isError?: boolean; content: Array<{ text?: string }> };
    }

    it("create_secret round-trips the value through the one-time form", async () => {
      const engine = mockEngine();
      let captured = "";
      vi.mocked(engine.createSecret).mockImplementation((input) => {
        captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
        return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
      });

      const modern = await connectModern(engine);
      modern.client.setRequestHandler("elicitation/create", async (request) => {
        const params = request.params as { mode?: string; url?: string };
        expect(params.mode).toBe("url");
        await fetch(params.url as string);
        await fetch(params.url as string, {
          method: "POST",
          headers: FORM_HEADERS,
          body: postBody("browser-entered-value"),
        });
        return { action: "accept" };
      });

      try {
        const result = await modern.callTool("create_secret", {
          name: "api-key",
          type: "api_key",
        });
        expectAbsent(result.content[0]?.text, FORM_CREATE_VALUE);
        const payload = JSON.parse(result.content[0]?.text ?? "{}") as { status: string };
        expect(payload.status).toBe("created");
        expect(engine.createSecret).toHaveBeenCalledTimes(1);
        expect(engine.createSecret).toHaveBeenCalledWith(
          expect.objectContaining({ name: "api-key", type: "api_key", value: expect.anything() }),
          expect.objectContaining({ principal_id: "tokenless-stdio" }),
        );
        expect(captured).toBe(FORM_CREATE_VALUE);
      } finally {
        await modern.close();
      }
    });

    it("create_secret stays pending when the client declines", async () => {
      const engine = mockEngine();
      const modern = await connectModern(engine);
      modern.client.setRequestHandler("elicitation/create", () =>
        Promise.resolve({ action: "decline" as const }),
      );

      try {
        const result = await modern.callTool("create_secret", {
          name: "api-key",
          type: "api_key",
        });
        const payload = JSON.parse(result.content[0]?.text ?? "{}") as {
          status: string;
          message: string;
        };
        expect(payload.status).toBe("pending");
        expect(payload.message).toContain("harpoc secret set");
        expect(engine.createSecret).toHaveBeenCalledTimes(1);
        expect("value" in (vi.mocked(engine.createSecret).mock.calls[0]?.[0] as object)).toBe(
          false,
        );
      } finally {
        await modern.close();
      }
    });

    it("refuses a tampered requestState before the tool runs", async () => {
      const engine = mockEngine();
      const verify = vi.spyOn(valueRequestState, "verify").mockRejectedValue(new Error("mac"));
      const modern = await connectModern(engine);
      modern.client.setRequestHandler("elicitation/create", () =>
        Promise.resolve({ action: "accept" as const }),
      );

      try {
        let thrown: unknown;
        try {
          await modern.callTool("create_secret", { name: "api-key", type: "api_key" });
        } catch (err) {
          thrown = err;
        }
        expect((thrown as { code?: number }).code).toBe(-32602);
        expect(String((thrown as { message?: string }).message)).toContain(
          "Invalid or expired requestState",
        );
        expect(engine.createSecret).toHaveBeenCalledTimes(0);

        const genuine = verify.mock.calls[0]?.[0];
        verify.mockRestore();
        const drained = await retryRaw(modern, genuine, "decline");
        expect(drained.isError).toBeUndefined();
      } finally {
        verify.mockRestore();
        await modern.close();
      }
    });

    it("refuses a genuine requestState with one character flipped", async () => {
      const engine = mockEngine();
      let captured = "";
      vi.mocked(engine.createSecret).mockImplementation((input) => {
        captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
        return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
      });

      const modern = await connectModern(engine);
      try {
        const round1 = (await modern.client.request(
          {
            method: "tools/call",
            params: { name: "create_secret", arguments: { name: "api-key", type: "api_key" } },
          },
          { allowInputRequired: true },
        )) as unknown as {
          resultType?: string;
          requestState?: string;
          inputRequests?: { value?: { params?: { url?: string } } };
        };
        expect(round1.resultType).toBe("input_required");
        const genuine = round1.requestState ?? "";
        await fetch(round1.inputRequests?.value?.params?.url ?? "", {
          method: "POST",
          headers: FORM_HEADERS,
          body: postBody("value-behind-the-mac"),
        });

        const middle = Math.floor(genuine.length / 2);
        const at = genuine.slice(middle, middle + 1);
        expect(at).toMatch(/[A-Za-z0-9_-]/);
        const flipped =
          genuine.slice(0, middle) + (at === "a" ? "b" : "a") + genuine.slice(middle + 1);
        expect(flipped.length).toBe(genuine.length);
        expect(Object.is(flipped, genuine)).toBe(false);

        let thrown: unknown;
        try {
          await retryRaw(modern, flipped, "accept");
        } catch (err) {
          thrown = err;
        }
        expect((thrown as { code?: number }).code).toBe(-32602);
        expect(String((thrown as { message?: string }).message)).toContain(
          "Invalid or expired requestState",
        );
        expect(engine.createSecret).toHaveBeenCalledTimes(0);

        const genuineRetry = await retryRaw(modern, genuine, "accept");
        expect(genuineRetry.isError).toBeUndefined();
        expect(captured).toBe("value-behind-the-mac");
      } finally {
        await modern.close();
      }
    });

    it("refuses a requestState whose collector has already closed", async () => {
      const engine = mockEngine();
      const pending = await elicitValueViaInputRequired(
        {
          subject: "api-key",
          operation: "create",
          principal: "tokenless-stdio",
          target: "/api-key",
          timeoutMs: 50,
        },
        modernCtx(),
      );
      const requestState = pending?.requestState;
      expect(typeof requestState).toBe("string");
      await collectorTimedOut(requestState);

      const modern = await connectModern(engine);
      try {
        const result = await retryRaw(modern, requestState, "accept");
        expect(result.isError).toBe(true);
        expect(result.content[0]?.text).toContain(
          "requestState names no live value collection for this caller",
        );
        expect(engine.createSecret).toHaveBeenCalledTimes(0);
      } finally {
        await modern.close();
      }
    });

    it("refuses a requestState minted by a token-bearing caller named local", async () => {
      const engine = mockEngine({
        verifyToken: vi.fn().mockReturnValue({
          sub: "local",
          vault_id: "v",
          scope: ["admin"],
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 3600,
          jti: "01931b7e-0000-7000-8000-00000000cafe",
          principal_type: "agent",
        }),
        isTokenRevoked: vi.fn().mockReturnValue(false),
      });

      const tokenBearing = await connectModernWithToken(engine, "local.jwt.token");
      try {
        const round1 = (await tokenBearing.client.request(
          {
            method: "tools/call",
            params: { name: "create_secret", arguments: { name: "api-key", type: "api_key" } },
          },
          { allowInputRequired: true },
        )) as unknown as {
          resultType?: string;
          requestState?: string;
          inputRequests?: { value?: { params?: { url?: string } } };
        };
        expect(round1.resultType).toBe("input_required");
        const url = round1.inputRequests?.value?.params?.url ?? "";
        await fetch(url, {
          method: "POST",
          headers: FORM_HEADERS,
          body: postBody("typed-into-the-local-token-form"),
        });

        const modern = await connectModern(engine);
        try {
          const result = await retryRaw(modern, round1.requestState, "accept");
          expect(result.isError).toBe(true);
          expect(result.content[0]?.text).toContain(
            "requestState names no live value collection for this caller",
          );
          expect(engine.createSecret).toHaveBeenCalledTimes(0);
        } finally {
          await modern.close();
        }
      } finally {
        await tokenBearing.close();
      }
    });

    it("rotate_secret round-trips the new value through the one-time form", async () => {
      const engine = mockEngine();
      let captured = "";
      vi.mocked(engine.rotateSecret).mockImplementation((_handle: string, value: Uint8Array) => {
        captured = Buffer.from(value).toString("utf8");
        return Promise.resolve();
      });

      const modern = await connectModern(engine);
      modern.client.setRequestHandler("elicitation/create", async (request) => {
        const params = request.params as { mode?: string; url?: string };
        expect(params.mode).toBe("url");
        await fetch(params.url as string, {
          method: "POST",
          headers: FORM_HEADERS,
          body: postBody("rotated-value"),
        });
        return { action: "accept" };
      });

      try {
        const result = await modern.callTool("rotate_secret", { handle: "secret://api-key" });
        expectAbsent(result.content[0]?.text, FORM_ROTATE_VALUE);
        const payload = JSON.parse(result.content[0]?.text ?? "{}") as { status: string };
        expect(payload.status).toBe("rotated");
        expect(captured).toBe(FORM_ROTATE_VALUE);
      } finally {
        await modern.close();
      }
    });

    it("rotate_secret stays pending_rotation when the client declines", async () => {
      const engine = mockEngine();
      const modern = await connectModern(engine);
      modern.client.setRequestHandler("elicitation/create", () =>
        Promise.resolve({ action: "decline" as const }),
      );

      try {
        const result = await modern.callTool("rotate_secret", { handle: "secret://api-key" });
        const payload = JSON.parse(result.content[0]?.text ?? "{}") as { status: string };
        expect(payload.status).toBe("pending_rotation");
        expect(engine.rotateSecret).toHaveBeenCalledTimes(0);
      } finally {
        await modern.close();
      }
    });

    it("refuses a requestState replayed into another operation and subject", async () => {
      const engine = mockEngine();
      const pending = await elicitValueViaInputRequired(
        {
          subject: "db-password",
          operation: "rotate",
          principal: "tokenless-stdio",
          target: "/db-password",
        },
        modernCtx(),
      );
      const requestState = pending?.requestState;
      const url = (pending?.inputRequests?.value as { params?: { url?: string } } | undefined)
        ?.params?.url;
      expect(typeof requestState).toBe("string");
      expect(typeof url).toBe("string");

      const modern = await connectModern(engine);
      try {
        const replayed = await retryRaw(modern, requestState, "accept");
        expect(replayed.isError).toBe(true);
        expect(replayed.content[0]?.text).toContain(
          "requestState names no live value collection for this caller",
        );
        expect(engine.createSecret).toHaveBeenCalledTimes(0);

        await expect(fetch(url as string)).rejects.toThrow();
        const again = await retryRaw(modern, requestState, "accept");
        expect(again.isError).toBe(true);
      } finally {
        await modern.close();
      }
    });

    it("refuses a requestState replayed into another project", async () => {
      const engine = mockEngine();
      const modern = await connectModern(engine);
      try {
        const round1 = (await modern.client.request(
          {
            method: "tools/call",
            params: {
              name: "create_secret",
              arguments: { name: "api-key", type: "api_key", project: "prod" },
            },
          },
          { allowInputRequired: true },
        )) as unknown as { resultType?: string; requestState?: string };
        expect(round1.resultType).toBe("input_required");

        const replayed = await retryRaw(modern, round1.requestState, "accept", {
          name: "api-key",
          type: "api_key",
          project: "staging",
        });
        expect(replayed.isError).toBe(true);
        expect(replayed.content[0]?.text).toContain(
          "requestState names no live value collection for this caller",
        );
        expect(engine.createSecret).toHaveBeenCalledTimes(0);
      } finally {
        await modern.close();
      }
    });

    it("zeroes the collected value when the engine refuses the create on the retry", async () => {
      const engine = mockEngine();
      vi.mocked(engine.createSecret).mockRejectedValue(VaultError.duplicateSecret("api-key"));
      const realRound = valueCollector.runModernValueRound;
      const seen: Array<Uint8Array | null> = [];
      const rounds = vi
        .spyOn(valueCollector, "runModernValueRound")
        .mockImplementation((ctx, round, finish) =>
          realRound(ctx, round, (value) => {
            seen.push(value);
            return finish(value);
          }),
        );

      const modern = await connectModern(engine);
      modern.client.setRequestHandler("elicitation/create", async (request) => {
        const params = request.params as { url?: string };
        await fetch(params.url as string, {
          method: "POST",
          headers: FORM_HEADERS,
          body: postBody("value-the-engine-refuses"),
        });
        return { action: "accept" };
      });

      try {
        const result = await modern.callTool("create_secret", {
          name: "api-key",
          type: "api_key",
        });
        expect(result.isError).toBe(true);
        expect(result.content[0]?.text).toContain("Secret already exists");

        const collected = seen[0] as Uint8Array;
        expect(collected.length).toBe("value-the-engine-refuses".length);
        expect(allZero(collected)).toBe(true);
      } finally {
        rounds.mockRestore();
        await modern.close();
      }
    });

    it("hands the client a URL-mode request and a value-free request state", async () => {
      const pending = await elicitValueViaInputRequired(
        {
          subject: "api-key",
          operation: "create",
          principal: "tokenless-stdio",
          target: "prod/api-key",
          timeoutMs: 50,
        },
        modernCtx(),
      );

      const request = pending?.inputRequests?.value as
        { params?: { mode?: string; url?: string; message?: string } } | undefined;
      expect(request?.params?.mode).toBe("url");
      const url = request?.params?.url ?? "";
      expect(url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/collect\/[A-Za-z0-9_-]{43}$/);
      expect(request?.params?.message).toBe(
        'Enter the value for secret "api-key" in the one-time local form. The value is posted directly to the vault and never enters the model context.',
      );

      const segments = (pending?.requestState ?? "").split(".");
      expectAbsent(pending?.requestState, url.slice(url.lastIndexOf("/") + 1));
      expect(segments[0]).toBe("v1");
      const envelope = JSON.parse(Buffer.from(segments[1] ?? "", "base64url").toString("utf8")) as {
        p: Record<string, unknown>;
      };
      expect(Object.keys(envelope.p).sort()).toEqual([
        "collector",
        "operation",
        "principal",
        "target",
      ]);
      expect(envelope.p).toMatchObject({
        principal: "tokenless-stdio",
        operation: "create",
        target: "prod/api-key",
      });

      await collectorTimedOut(pending?.requestState);
    });

    it("falls to the terminal prompt when a modern retry declines", async () => {
      const engine = mockEngine();
      const tty = vi
        .spyOn(ttyPrompt, "collectValueFromTty")
        .mockResolvedValue(new Uint8Array(Buffer.from("typed-at-the-terminal", "utf8")));
      let captured = "";
      vi.mocked(engine.createSecret).mockImplementation((input) => {
        captured = Buffer.from(input.value ?? new Uint8Array(0)).toString("utf8");
        return Promise.resolve({ handle: "secret://api-key", status: "created", message: "" });
      });

      const modern = await connectModern(engine, true);
      modern.client.setRequestHandler("elicitation/create", () =>
        Promise.resolve({ action: "decline" as const }),
      );

      try {
        const result = await modern.callTool("create_secret", {
          name: "api-key",
          type: "api_key",
        });
        expectAbsent(result.content[0]?.text, PROMPT_CREATE_VALUE);
        const payload = JSON.parse(result.content[0]?.text ?? "{}") as {
          status: string;
          message: string;
        };
        expect(payload.status).toBe("created");
        expect(payload.message).toContain("a terminal prompt");
        expect(tty).toHaveBeenCalledWith({ subject: "api-key", operation: "create" });
        expect(captured).toBe("typed-at-the-terminal");
      } finally {
        tty.mockRestore();
        await modern.close();
      }
    });

    // The same fallback for rotate_secret.
    it("rotate_secret falls to the terminal prompt when a modern retry declines", async () => {
      const engine = mockEngine();
      const tty = vi
        .spyOn(ttyPrompt, "collectValueFromTty")
        .mockResolvedValue(new Uint8Array(Buffer.from("rotated-at-the-terminal", "utf8")));
      let captured = "";
      vi.mocked(engine.rotateSecret).mockImplementation((_handle: string, value: Uint8Array) => {
        captured = Buffer.from(value).toString("utf8");
        return Promise.resolve();
      });

      const modern = await connectModern(engine, true);
      modern.client.setRequestHandler("elicitation/create", () =>
        Promise.resolve({ action: "decline" as const }),
      );

      try {
        const result = await modern.callTool("rotate_secret", { handle: "secret://api-key" });
        expectAbsent(result.content[0]?.text, PROMPT_ROTATE_VALUE);
        const payload = JSON.parse(result.content[0]?.text ?? "{}") as {
          status: string;
          message: string;
        };
        expect(payload.status).toBe("rotated");
        expect(payload.message).toContain("a terminal prompt");
        expect(tty).toHaveBeenCalledTimes(1);
        expect(tty).toHaveBeenCalledWith({ subject: "api-key", operation: "rotate" });
        expect(captured).toBe(PROMPT_ROTATE_VALUE);
      } finally {
        tty.mockRestore();
        await modern.close();
      }
    });

    it("runModernValueRound falls through when the client lacks the URL channel", async () => {
      const ctx = {
        mcpReq: { envelope: {}, requestState: () => undefined },
      } as unknown as ServerContext;
      const finish = vi.fn();
      await expect(
        runModernValueRound(
          ctx,
          { subject: "k", operation: "create", principal: "p", target: "/k" },
          finish,
        ),
      ).resolves.toEqual({ kind: "fallthrough" });
      expect(finish).toHaveBeenCalledTimes(0);
    });

    it("runModernValueRound runs the preflight before round 1 and lets its refusal through", async () => {
      const ctx = {
        ...modernCtx(),
        mcpReq: { ...modernCtx().mcpReq, requestState: () => undefined },
      } as unknown as ServerContext;
      const preflight = vi.fn().mockRejectedValue(VaultError.duplicateSecret("k"));
      await expect(
        runModernValueRound(
          ctx,
          { subject: "k", operation: "create", principal: "p", target: "/k", preflight },
          vi.fn(),
        ),
      ).rejects.toMatchObject({ code: ErrorCode.DUPLICATE_SECRET });
      expect(preflight).toHaveBeenCalledTimes(1);

      const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
      try {
        open.push(
          await startValueCollector({ subject: "probe-1", operation: "create", principal: "p" }),
        );
        open.push(
          await startValueCollector({ subject: "probe-2", operation: "create", principal: "p" }),
        );
      } finally {
        for (const collector of open) await collector.close();
      }
    }, 20_000);

    it("runModernValueRound never runs the preflight on the retry", async () => {
      const ctx = {
        ...modernCtx(),
        mcpReq: {
          ...modernCtx().mcpReq,
          requestState: () => ({ bogus: true }),
          inputResponses: {},
        },
      } as unknown as ServerContext;
      const preflight = vi.fn();
      const finish = vi.fn();
      await expect(
        runModernValueRound(
          ctx,
          { subject: "k", operation: "create", principal: "p", target: "/k", preflight },
          finish,
        ),
      ).rejects.toMatchObject({
        code: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: "requestState names no live value collection for this caller",
      });
      expect(preflight).toHaveBeenCalledTimes(0);
      expect(finish).toHaveBeenCalledTimes(0);
    });

    it("create_secret refuses a taken name at round 1, before any form opens", async () => {
      const engine = mockEngine({
        refuseTakenSecretName: vi.fn().mockRejectedValue(VaultError.duplicateSecret("api-key")),
      });
      vi.mocked(engine.secretNameTaken).mockResolvedValue(true);
      const modern = await connectModern(engine);
      const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
      try {
        const result = await modern.callTool("create_secret", { name: "api-key", type: "api_key" });
        expect(result.isError).toBe(true);
        expect(result.content[0]?.text).toContain("Secret already exists: api-key");
        expect(engine.secretNameTaken).toHaveBeenCalledWith(
          "api-key",
          undefined,
          tokenlessStdioCaller("mcp"),
        );
        expect(engine.refuseTakenSecretName).toHaveBeenCalledWith(
          "api-key",
          tokenlessStdioCaller("mcp"),
        );
        open.push(
          await startValueCollector({
            subject: "probe-1",
            operation: "create",
            principal: "tokenless-stdio",
          }),
        );
        open.push(
          await startValueCollector({
            subject: "probe-2",
            operation: "create",
            principal: "tokenless-stdio",
          }),
        );
        expect(engine.createSecret).toHaveBeenCalledTimes(0);
      } finally {
        for (const collector of open) await collector.close();
        await modern.close();
      }
    }, 20_000);

    it("rotate_secret refuses a missing or ungranted handle at round 1, before any form opens", async () => {
      const engine = mockEngine();
      vi.mocked(engine.assertRotateAllowed).mockRejectedValue(
        VaultError.secretNotFound("secret://gone"),
      );
      const modern = await connectModern(engine);
      const open: Awaited<ReturnType<typeof startValueCollector>>[] = [];
      try {
        const result = await modern.callTool("rotate_secret", { handle: "secret://gone" });
        expect(result.isError).toBe(true);
        expect(engine.assertRotateAllowed).toHaveBeenCalledWith(
          "secret://gone",
          expect.objectContaining({ principal_id: "tokenless-stdio" }),
        );
        open.push(
          await startValueCollector({
            subject: "probe-1",
            operation: "rotate",
            principal: "tokenless-stdio",
          }),
        );
        open.push(
          await startValueCollector({
            subject: "probe-2",
            operation: "rotate",
            principal: "tokenless-stdio",
          }),
        );
      } finally {
        for (const collector of open) await collector.close();
        await modern.close();
      }
    }, 20_000);
  });
});
