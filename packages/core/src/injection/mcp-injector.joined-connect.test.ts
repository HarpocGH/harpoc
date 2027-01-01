import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicy, McpResult, McpServerConfig } from "@harpoc/shared";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { deferred, quiet } from "../__fixtures__/render-suite.js";
import type { AuditLogOptions } from "../audit/audit-logger.js";
import {
  POLICY,
  SECRET,
  STDIO_CONFIG,
  TEST_SERVER,
  fakeEntry,
  mcpAction,
  monitorWrap,
  notingCalls,
  payloadPidOf,
  recordingLogger,
} from "./__fixtures__/mcp-downstream.js";
import { untilGone } from "./__fixtures__/spawn-children.js";
import { McpInjector } from "./mcp-injector.js";
import type { McpConnectionEntry } from "./mcp-registry.js";
import { McpConnectionRegistry } from "./mcp-registry.js";

// The postures are read from the launch, so a stand-in for each wrapper serves every platform.
vi.mock("./isolation.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./isolation.js")>()),
  requireIsolation: vi.fn(monitorWrap),
}));
vi.mock("./win32-job-wrapper.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./win32-job-wrapper.js")>()),
  wrapInJob: vi.fn((command: string, args: readonly string[]) =>
    Promise.resolve({ mechanism: "job", command, args: [...args] }),
  ),
}));

interface State {
  policy?: Partial<InjectionPolicy>;
  config?: Partial<McpServerConfig>;
  secret?: string;
}

const NEWER_SECRET = "sk-mcp-rotated-0123456789";

let dir: string;
let registry: McpConnectionRegistry;
let rows: AuditLogOptions[];
let injector: McpInjector;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-joined-"));
  const recording = recordingLogger();
  rows = recording.rows;
  registry = new McpConnectionRegistry(recording.logger);
  injector = new McpInjector(recording.logger, registry);
});

afterEach(async () => {
  await registry.closeAll("test_cleanup");
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** One call of `tool`; the server notes its pid for each tool call that reaches it. */
const callUnder = (
  { policy, config, secret = SECRET }: State = {},
  tool = "pid",
): Promise<McpResult> =>
  injector.executeWithSecret(
    mcpAction(tool),
    new Uint8Array(Buffer.from(secret, "utf8")),
    { ...POLICY, ...policy },
    { ...STDIO_CONFIG, args: ["-e", notingCalls(TEST_SERVER, join(dir, "calls"))], ...config },
    "secret-1",
  );

/** The pid behind each tool call that reached a server, in order. */
function reached(): number[] {
  const calls = join(dir, "calls");
  if (!existsSync(calls)) return [];
  return readFileSync(calls, "utf8").trim().split("\n").map(Number);
}

const rowsOf = (eventType: string): AuditLogOptions[] =>
  rows.filter((row) => row.eventType === eventType);
const reasons = (): unknown[] =>
  rowsOf(AuditEventType.MCP_TERMINATE).map((row) => row.detail?.["reason"]);
const failures = (): unknown[] =>
  rowsOf(AuditEventType.SECRET_USE)
    .filter((row) => !row.success)
    .map((row) => row.detail?.["error"]);

/** Keeps the next connect pending once its child runs: `connected` answers its entry, `release` publishes it. */
function holdNextConnect() {
  const acquire = registry.acquire.bind(registry);
  const connected = deferred<McpConnectionEntry>();
  const gate = deferred<undefined>();
  const spy = vi.spyOn(registry, "acquire").mockImplementationOnce((secretId, factory) =>
    acquire(secretId, async () => {
      const entry = await factory();
      connected.resolve(entry);
      await gate.promise;
      return entry;
    }),
  );
  return { spy, connected: connected.promise, release: () => gate.resolve(undefined) };
}

/**
 * A call under `newer` joins the pending connect of one under the plain state: the connect is ended
 * once, for `reason`, and made anew, and the call that began it is refused with nothing sent.
 */
async function expectEndedByJoin(newer: State, reason: string): Promise<void> {
  const { spy, connected, release } = holdNextConnect();
  const began = quiet(expectVaultError(() => callUnder(), ErrorCode.MCP_PROTOCOL_ERROR));
  const pid = (await connected).stdioTransport?.pid as number;
  const joined = callUnder(newer);
  await vi.waitFor(() => expect(spy).toHaveBeenCalledTimes(2));

  release();
  const servedBy = payloadPidOf(await joined);

  expect(servedBy).not.toBe(pid);
  expect(reasons()).toEqual([reason]);
  expect(rowsOf(AuditEventType.MCP_SPAWN)).toHaveLength(2);
  await began;
  expect(failures()).toEqual(["MCP_PROTOCOL_ERROR"]);
  expect(await untilGone(pid)).toBe(true);
  expect(reached()).toEqual([servedBy]);
}

/** While each of the next `times` connections is ended, a call under the newer credential seats and uses another. */
function reseatWhileEnding(times: number): void {
  const terminate = registry.terminate.bind(registry);
  const spy = vi.spyOn(registry, "terminate");
  for (let i = 0; i < times; i += 1) {
    spy.mockImplementationOnce(async (...args) => {
      await terminate(...args);
      await callUnder({ secret: NEWER_SECRET });
    });
  }
}

describe("McpInjector — a call that joins a connect another call began", () => {
  it.each<{ reason: string; newer: State }>([
    { reason: "credential_rotated", newer: { secret: NEWER_SECRET } },
    { reason: "config_changed", newer: { config: { env_var: "OTHER_TOKEN" } } },
    { reason: "network_isolation_enabled", newer: { policy: { network_isolation: true } } },
    { reason: "fs_isolation_enabled", newer: { policy: { fs_isolation: true } } },
    { reason: "strict_tree_exit_enabled", newer: { policy: { strict_tree_exit: true } } },
  ])(
    "a call that joins a connect begun under an older state ends it and connects anew: $reason",
    async ({ reason, newer }) => {
      await expectEndedByJoin(newer, reason);
    },
  );

  it("one that is older in every respect is ended once, for the first", async () => {
    const newer: State = {
      secret: NEWER_SECRET,
      config: { env_var: "OTHER_TOKEN" },
      policy: { network_isolation: true, fs_isolation: true, strict_tree_exit: true },
    };
    await expectEndedByJoin(newer, "credential_rotated");
  });

  it("one under the same state is shared", async () => {
    const { spy, connected, release } = holdNextConnect();
    const calls = [callUnder()];
    const pid = (await connected).stdioTransport?.pid as number;
    calls.push(callUnder());
    await vi.waitFor(() => expect(spy).toHaveBeenCalledTimes(2));

    release();

    expect((await Promise.all(calls)).map(payloadPidOf)).toEqual([pid, pid]);
    expect(rows.map((row) => row.eventType)).toEqual(["mcp.spawn", "secret.use", "secret.use"]);
  });
});

describe("McpInjector — a use that keeps meeting connections of another state", () => {
  it("the ending of a connection of another state names it: a successor seated while another ending still holds that one is left alone, and serves", async () => {
    await callUnder();
    const older = registry.get("secret-1") as McpConnectionEntry;
    const fingerprint = older.credentialFingerprint;
    const close = vi.fn().mockResolvedValue(undefined);
    const callTool = vi.fn().mockResolvedValue({ content: [{ type: "text", text: "successor" }] });
    const successor: McpConnectionEntry = {
      ...fakeEntry("test-mcp", "secret-1", close),
      client: { close, callTool } as never,
      credentialFingerprint: createHash("sha256").update(NEWER_SECRET).digest("hex"),
      configFingerprint: older.configFingerprint,
    };
    // Read right ahead of the ending, where another one and its successor land.
    Object.defineProperty(older, "credentialFingerprint", {
      get: () => {
        void registry.terminate("secret-1", "config_changed");
        void registry.acquire("secret-1", () => Promise.resolve(successor));
        return fingerprint;
      },
    });

    const result = await callUnder({ secret: NEWER_SECRET });

    expect(result.content).toEqual([{ type: "text", text: "successor" }]);
    expect(close).toHaveBeenCalledTimes(0);
    expect(registry.get("secret-1")).toBe(successor);
    expect(reasons()).toEqual(["config_changed"]);
  });

  it.each([1, 2])("one that ends %i on its way is served by its own", async (ended) => {
    await callUnder({ secret: NEWER_SECRET });
    reseatWhileEnding(ended - 1);

    const servedBy = payloadPidOf(await callUnder());

    expect(reasons()).toEqual(Array(ended).fill("credential_rotated"));
    expect(registry.get("secret-1")?.stdioTransport?.pid).toBe(servedBy);
    expect(failures()).toEqual([]);
  });

  it("a use that is handed a third stale connection is refused, and that connection serves the others", async () => {
    await callUnder({ secret: NEWER_SECRET });
    reseatWhileEnding(2);

    const refusal = await expectVaultError(
      () => callUnder({}, "crash"),
      ErrorCode.MCP_CONNECT_FAILED,
    );

    expect(refusal.message).toBe("Failed to connect to MCP server 'test-mcp': connection closed");
    expect(failures()).toEqual(["MCP_CONNECT_FAILED"]);
    expect(reasons()).toEqual(["credential_rotated", "credential_rotated"]);
    const third = registry.get("secret-1")?.stdioTransport?.pid;
    expect(payloadPidOf(await callUnder({ secret: NEWER_SECRET }))).toBe(third);
    expect(rowsOf(AuditEventType.MCP_SPAWN)).toHaveLength(3);
    expect(reached()).toHaveLength(4);
  });
});
