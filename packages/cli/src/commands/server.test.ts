import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { open, readFile } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Command } from "commander";
import type { Option } from "commander";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { DEFAULT_HTTP_TIMEOUT_MS, ErrorCode, VaultError, assertBindAllowed } from "@harpoc/shared";
import type { ProxyTrustedBy } from "@harpoc/shared";
import type { ProxyReported, ProxyServed } from "@harpoc/egress-proxy";

const MARKER = "zq-foreign-text-marker";

// ── Hoisted mocks (available inside vi.mock factories) ─────────────

const {
  mockEngine,
  mockMcpServer,
  mockMcpHttpServer,
  mockHandle,
  mockRestServer,
  mockRestOAuthManager,
  mockScheduler,
  schedulerCtorCalls,
  mockCertManager,
  certManagerCtorCalls,
  mockRenewalScheduler,
  renewalSchedulerCtorCalls,
  mockEgressProxy,
  mockAgentSocketServer,
  mockUnlockKeySource,
  mockRotationScheduler,
  rotationSchedulerCtorCalls,
  mockBackupScheduler,
  backupSchedulerCtorCalls,
} = vi.hoisted(() => ({
  mockEngine: {
    destroy: vi.fn().mockResolvedValue(undefined),
    createToken: vi.fn().mockReturnValue("mock-launch-jwt"),
    auditServerStop: vi.fn(),
    loadProxyCa: vi.fn().mockResolvedValue(null),
    declareDaemon: vi.fn(),
  },
  mockMcpServer: {
    connect: vi.fn().mockResolvedValue(undefined),
    close: vi.fn().mockResolvedValue(undefined),
  },
  mockMcpHttpServer: {
    port: 3001,
    endpoint: "/mcp",
    close: vi.fn().mockResolvedValue(undefined),
  },
  mockHandle: {
    close: vi.fn().mockResolvedValue(undefined),
  },
  mockRestServer: {
    address: vi.fn(),
    close: vi.fn(),
  },
  mockRestOAuthManager: {
    cancelPendingFlows: vi.fn(),
  },
  mockScheduler: {
    start: vi.fn(),
    stop: vi.fn(),
  },
  schedulerCtorCalls: [] as { engine: unknown; options: Record<string, unknown> }[],
  mockCertManager: {
    renewCertificate: vi.fn().mockResolvedValue(undefined),
  },
  certManagerCtorCalls: [] as { engine: unknown }[],
  mockRenewalScheduler: {
    start: vi.fn(),
    stop: vi.fn(),
  },
  renewalSchedulerCtorCalls: [] as {
    engine: unknown;
    renewer: unknown;
    options: Record<string, unknown>;
  }[],
  mockEgressProxy: {
    listenTcp: vi.fn(async (port: number) => ({ port })),
    listenSocket: vi.fn().mockResolvedValue(undefined),
    listenTrustedSocket: vi.fn().mockResolvedValue(undefined),
    trustPeerUid: vi.fn(),
    close: vi.fn().mockResolvedValue(undefined),
  },
  mockAgentSocketServer: {
    start: vi.fn(),
    /** Every server start() resolved, in order. */
    started: [] as { socketPath: string; consumer: string; stop: Mock<() => Promise<void>> }[],
  },
  mockUnlockKeySource: {
    readUnlockKeyFile: vi.fn(),
    readUnlockCredential: vi.fn(),
    readUnlockKeyDpapi: vi.fn(),
  },
  mockRotationScheduler: {
    /** Every spec's first file written, each reported to the last scheduler's onRotate. */
    start: vi.fn(async (): Promise<void> => {
      const built = rotationSchedulerCtorCalls.at(-1);
      const onRotate = built?.options.onRotate as
        ((spec: unknown, jti: string) => void) | undefined;
      for (const spec of (built?.specs ?? []) as unknown[]) onRotate?.(spec, "jti");
    }),
    stop: vi.fn().mockResolvedValue(undefined),
  },
  rotationSchedulerCtorCalls: [] as {
    engine: unknown;
    specs: unknown;
    options: Record<string, unknown>;
  }[],
  mockBackupScheduler: {
    start: vi.fn(),
    stop: vi.fn().mockResolvedValue(undefined),
  },
  backupSchedulerCtorCalls: [] as { engine: unknown; options: Record<string, unknown> }[],
}));

// ── Module mocks ───────────────────────────────────────────────────

const { BUILD_NAME } = vi.hoisted(() => ({ BUILD_NAME: "1.5.0+0123456789ab.modified" }));

vi.mock("../utils/build-stamp.js", () => ({
  buildName: vi.fn(() => BUILD_NAME),
}));

vi.mock("../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  unlockEngineWithKey: vi.fn().mockResolvedValue(mockEngine),
}));

vi.mock("@harpoc/mcp-server", () => ({
  createStdioServerFactory: vi.fn().mockReturnValue(() => mockMcpServer),
  startMcpHttpServer: vi.fn().mockResolvedValue(mockMcpHttpServer),
  readLaunchTokenFile: vi.fn().mockReturnValue({ ok: true, token: "file.jwt.token" }),
}));

vi.mock("@modelcontextprotocol/server/stdio", () => ({
  serveStdio: vi.fn().mockReturnValue(mockHandle),
}));

vi.mock("@harpoc/rest-api", () => ({
  startServer: vi.fn().mockResolvedValue(mockRestServer),
  createDefaultOAuthManager: vi.fn().mockReturnValue(mockRestOAuthManager),
}));

vi.mock("@harpoc/oauth-proxy", () => ({
  TokenRefreshScheduler: vi.fn().mockImplementation(function (engine: unknown, options: unknown) {
    schedulerCtorCalls.push({ engine, options: options as Record<string, unknown> });
    return mockScheduler;
  }),
}));

vi.mock("@harpoc/cert-manager", () => ({
  CertManager: vi.fn().mockImplementation(function (engine: unknown) {
    certManagerCtorCalls.push({ engine });
    return mockCertManager;
  }),
  RenewalScheduler: vi.fn().mockImplementation(function (
    engine: unknown,
    renewer: unknown,
    options: unknown,
  ) {
    renewalSchedulerCtorCalls.push({
      engine,
      renewer,
      options: options as Record<string, unknown>,
    });
    return mockRenewalScheduler;
  }),
}));

// --proxy-pass-connect's entries are judged by the proxy's own grammar.
vi.mock("@harpoc/egress-proxy", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/egress-proxy")>();
  return {
    createEgressProxy: vi.fn().mockReturnValue(mockEgressProxy),
    parsePassConnectEntry: actual.parsePassConnectEntry,
    parsePassConnectDenyEntry: actual.parsePassConnectDenyEntry,
    passConnectDeniedWhole: actual.passConnectDeniedWhole,
  };
});

// server.ts's reads of the host for --proxy-trust-uid (the overflow uid, /etc/subuid, the TCP
// table), so a row hands each its own answer; no other source of the CLI reads through this module.
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, readFile: vi.fn(actual.readFile), open: vi.fn(actual.open) };
});

vi.mock("@harpoc/shared", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/shared")>();
  return { ...actual, assertBindAllowed: vi.fn(actual.assertBindAllowed) };
});

// server.ts reaches core only for AgentSocketServer, the unlock key's three readers, the link
// probe, the token rotation's scheduler, the backup directory's judgement and the backup scheduler
// (vault-loader.js, the engine's one other path, is mocked above).
vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  const { vaultText } = await import("@harpoc/shared");
  return {
    AgentSocketServer: mockAgentSocketServer,
    readUnlockKeyFile: mockUnlockKeySource.readUnlockKeyFile,
    readUnlockCredential: mockUnlockKeySource.readUnlockCredential,
    readUnlockKeyDpapi: mockUnlockKeySource.readUnlockKeyDpapi,
    isLinkPath: actual.isLinkPath,
    // runtime-dir.ts's win32 access-list read: a listing that fails, so the real ladder on
    // win32 refuses fail-closed unless a row stubs the ladder.
    listWindowsAclSync: vi.fn(() => {
      throw new actual.AclFailure(vaultText`ACL listing failed (exit 1)`);
    }),
    aclFailureText: actual.aclFailureText,
    TokenRotationScheduler: vi.fn().mockImplementation(function (
      engine: unknown,
      specs: unknown,
      options: unknown,
    ) {
      rotationSchedulerCtorCalls.push({
        engine,
        specs,
        options: options as Record<string, unknown>,
      });
      return mockRotationScheduler;
    }),
    assertUnlinkedDir: vi.fn(),
    assertOwnerOnlyDir: vi.fn(),
    assertHeldDir: vi.fn(async (path: string) => path),
    BackupScheduler: vi.fn().mockImplementation(function (engine: unknown, options: unknown) {
      backupSchedulerCtorCalls.push({ engine, options: options as Record<string, unknown> });
      return mockBackupScheduler;
    }),
  };
});

// Spy wrapper around the real implementation: the assertion's argument and its
// order against loadUnlockedEngine are observable.
vi.mock("../utils/runtime-dir.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../utils/runtime-dir.js")>();
  return {
    ...actual,
    assertRuntimeDir: vi.fn(actual.assertRuntimeDir),
    consumerSocketPaths: vi.fn(actual.consumerSocketPaths),
    consumerDirs: vi.fn(actual.consumerDirs),
    trustedProxySockets: vi.fn(actual.trustedProxySockets),
  };
});

// ── Helpers ────────────────────────────────────────────────────────

import {
  assertHeldDir,
  assertOwnerOnlyDir,
  assertUnlinkedDir,
  BackupScheduler,
  listWindowsAclSync,
} from "@harpoc/core";
import { registerServerCommand } from "./server.js";
import { buildCli, spyCli, type CliSpies } from "../__fixtures__/cli-harness.js";
import { icacls } from "../__fixtures__/icacls.js";
import {
  assertRuntimeDir,
  consumerDirs,
  consumerSocketPaths,
  trustedProxySockets,
} from "../utils/runtime-dir.js";
import { allZero, expectAbsent, watchUnhandled } from "@harpoc/test-utils";

const run = buildCli(registerServerCommand, ["server", "start"]);

const REAL_PLATFORM = process.platform;

/**
 * The platform server.ts and runtime-dir.ts read, stubbed so that every row runs on every leg:
 * Linux by default, win32 in the Windows rows.
 */
function stubPlatform(value: NodeJS.Platform): void {
  Object.defineProperty(process, "platform", { value, configurable: true });
}

function startOption(flag: string): Option | undefined {
  const program = new Command();
  registerServerCommand(program);
  return program.commands
    .find((command) => command.name() === "server")
    ?.commands.find((command) => command.name() === "start")
    ?.options.find((option) => option.long === flag);
}

/** The build's line, the first a start prints, once its options have passed and before the vault opens. */
const BUILD_LINE = `[harpoc] harpoc ${BUILD_NAME}`;
/** The memory session's line, printed once the engine opens. */
const MEMORY_SESSION =
  "[harpoc] memory session: the vault stays unlocked in this process alone (no session file of its own, no idle seal; an expired session file in the vault directory is erased every 30 seconds) until POST /api/v1/vault/lock or SIGTERM";
const CA_KEY_BODY = "fixturecaKEYbody";

// ── Tests ──────────────────────────────────────────────────────────

describe("server start", () => {
  let spies: CliSpies;
  let originalLog: typeof console.log;
  let priorSigintListeners: ((signal: "SIGINT") => void)[];
  let priorSigtermListeners: ((signal: "SIGTERM") => void)[];
  let priorSigbreakListeners: ((signal: "SIGBREAK") => void)[];
  let priorStdinEndListeners: ((...args: unknown[]) => void)[];

  beforeEach(() => {
    originalLog = console.log;
    vi.clearAllMocks();
    schedulerCtorCalls.length = 0;
    certManagerCtorCalls.length = 0;
    renewalSchedulerCtorCalls.length = 0;
    rotationSchedulerCtorCalls.length = 0;
    backupSchedulerCtorCalls.length = 0;
    priorSigintListeners = process.listeners("SIGINT");
    priorSigtermListeners = process.listeners("SIGTERM");
    priorSigbreakListeners = process.listeners("SIGBREAK");
    priorStdinEndListeners = process.stdin.listeners("end") as ((...args: unknown[]) => void)[];
    spies = spyCli();
    stubPlatform("linux");
  });

  afterEach(() => {
    // Each run() registers shutdown handlers on the real process; drop only
    // the ones this test added so they don't accumulate across the suite.
    for (const listener of process.listeners("SIGINT")) {
      if (!priorSigintListeners.includes(listener)) process.removeListener("SIGINT", listener);
    }
    for (const listener of process.listeners("SIGTERM")) {
      if (!priorSigtermListeners.includes(listener)) process.removeListener("SIGTERM", listener);
    }
    for (const listener of process.listeners("SIGBREAK")) {
      if (!priorSigbreakListeners.includes(listener)) process.removeListener("SIGBREAK", listener);
    }
    for (const listener of process.stdin.listeners("end") as ((...args: unknown[]) => void)[]) {
      if (!priorStdinEndListeners.includes(listener)) process.stdin.removeListener("end", listener);
    }
    spies.restore();
    stubPlatform(REAL_PLATFORM);
    console.log = originalLog;
  });

  // ── Validation errors ───────────────────────────────────────────

  it("exits with error when no server flag is provided", async () => {
    await expect(run([])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "Error: At least one of --mcp, --mcp-http, --rest, --oauth-refresh or --cert-renew is required.",
    );
  });

  it("exits with error for non-numeric port", async () => {
    await expect(run(["--rest", "--port", "abc"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid port"));
  });

  it("exits with error for port out of range", async () => {
    await expect(run(["--rest", "--port", "99999"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid port"));
  });

  it("exits with error for port 0", async () => {
    await expect(run(["--rest", "--port", "0"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid port"));
  });

  it("exits with error when --token-file is used without --mcp", async () => {
    await expect(run(["--rest", "--token-file", "/tmp/launch-token"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--token-file requires --mcp"),
    );
  });

  it("exits with error when --token-file is used with --mcp-http only", async () => {
    await expect(run(["--mcp-http", "--token-file", "/tmp/launch-token"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--token-file requires --mcp"),
    );
  });

  it("refuses a non-loopback --host without --allowed-host before the vault opens", async () => {
    const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
    await expect(run(["--rest", "--host", "0.0.0.0"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("requires --allowed-host"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a bind check that throws a plain Error prints fixed words, never its text, before the vault opens", async () => {
    const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
    vi.mocked(assertBindAllowed).mockImplementationOnce(() => {
      throw Object.assign(new Error(MARKER), { code: "EINVAL" });
    });

    await expect(run(["--rest"])).rejects.toThrow("process.exit");
    expectAbsent(spies.stderr(), MARKER, "stderr");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy.mock.calls[0]).toEqual([
      "Error: the bind check failed unexpectedly (EINVAL)",
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("hands every --allowed-host to startServer with the bind address", async () => {
    const { startServer } = await import("@harpoc/rest-api");
    await run([
      "--rest",
      "--host",
      "0.0.0.0",
      "--allowed-host",
      "vault.example",
      "--allowed-host",
      "api.example",
    ]);
    expect(startServer).toHaveBeenCalledWith(
      expect.objectContaining({
        hostname: "0.0.0.0",
        allowedHosts: ["vault.example", "api.example"],
      }),
    );
  });

  it("--allowed-host on a loopback bind is accepted and additive", async () => {
    const { startServer } = await import("@harpoc/rest-api");
    await run(["--rest", "--allowed-host", "vault.example"]);
    expect(startServer).toHaveBeenCalledWith(
      expect.objectContaining({
        hostname: "127.0.0.1",
        allowedHosts: ["vault.example"],
      }),
    );
  });

  it("--allowed-host requires --rest, and an entry with a port is refused", async () => {
    await expect(run(["--mcp", "--allowed-host", "vault.example"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--allowed-host requires --rest"),
    );
    spies.errorSpy.mockClear();
    await expect(run(["--rest", "--allowed-host", "vault.example:3000"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid allowed host "vault.example:3000"'),
    );
  });

  it("refuses the removed --token flag with the pointer to the two channels", async () => {
    const { createStdioServerFactory } = await import("@harpoc/mcp-server");

    await expect(run(["--mcp", "--token", "jwt"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--token was removed"));
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--token-file <path>"));
    expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
  });

  it("exits with error when --allow-tokenless is used without --mcp", async () => {
    await expect(run(["--rest", "--allow-tokenless"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--allow-tokenless requires --mcp"),
    );
  });

  it("exits with error when --allow-tokenless is combined with --token-file", async () => {
    const { createStdioServerFactory, readLaunchTokenFile } = await import("@harpoc/mcp-server");

    await expect(
      run(["--mcp", "--allow-tokenless", "--token-file", "/tmp/launch-token"]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--allow-tokenless conflicts with a launch token"),
    );
    expect(readLaunchTokenFile).toHaveBeenCalledTimes(0);
    expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
  });

  it("exits with error for an invalid --mcp-http-port", async () => {
    await expect(run(["--mcp-http", "--mcp-http-port", "abc"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid MCP HTTP port"));
  });

  it("exits with error when REST and MCP HTTP ports collide", async () => {
    await expect(
      run(["--rest", "--mcp-http", "--port", "4000", "--mcp-http-port", "4000"]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("must differ"));
  });

  it("exits with error when the REST port and the cert-renewal port collide", async () => {
    await expect(
      run(["--rest", "--port", "3000", "--cert-renew", "--cert-renew-port", "3000"]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--cert-renew-port must differ"),
    );
  });

  it("exits with error when the MCP HTTP port and the cert-renewal port collide", async () => {
    await expect(
      run(["--mcp-http", "--mcp-http-port", "3001", "--cert-renew", "--cert-renew-port", "3001"]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--cert-renew-port must differ"),
    );
  });

  // ── MCP mode ────────────────────────────────────────────────────

  it("starts MCP server with --mcp", async () => {
    const { createStdioServerFactory } = await import("@harpoc/mcp-server");
    const { serveStdio } = await import("@modelcontextprotocol/server/stdio");

    await run(["--mcp"]);

    expect(createStdioServerFactory).toHaveBeenCalledWith({
      engine: mockEngine,
      launchToken: undefined,
      allowTokenless: undefined,
      enableTtyPrompt: true,
    });
    expect(serveStdio).toHaveBeenCalledTimes(1);
    const factory = vi.mocked(serveStdio).mock.calls[0]?.[0];
    expect(factory?.({} as never)).toBe(mockMcpServer);
    expect(typeof vi.mocked(serveStdio).mock.calls[0]?.[1]?.onerror).toBe("function");
  });

  it("the stdio transport's error line holds fixed words for a plain Error and a VaultError's own message", async () => {
    const { serveStdio } = await import("@modelcontextprotocol/server/stdio");
    await run(["--mcp"]);
    const onerror = vi.mocked(serveStdio).mock.calls[0]?.[1]?.onerror as (error: Error) => void;

    const write = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    try {
      onerror(new Error(MARKER));
      onerror(Object.assign(new Error(MARKER), { code: "EPIPE" }));
      onerror(VaultError.invalidInput("the vault's own words"));
      const lines = write.mock.calls.map(([chunk]) => String(chunk));
      for (const line of lines) expectAbsent(line, MARKER, "the stderr line");
      expect(lines).toEqual([
        "[harpoc] MCP stdio error: unexpected failure\n",
        "[harpoc] MCP stdio error: unexpected failure (EPIPE)\n",
        "[harpoc] MCP stdio error: the vault's own words\n",
      ]);
    } finally {
      write.mockRestore();
    }
  });

  it("passes allowTokenless with --mcp --allow-tokenless", async () => {
    const { createStdioServerFactory } = await import("@harpoc/mcp-server");

    await run(["--mcp", "--allow-tokenless"]);

    expect(createStdioServerFactory).toHaveBeenCalledWith({
      engine: mockEngine,
      launchToken: undefined,
      allowTokenless: true,
      enableTtyPrompt: true,
    });
  });

  it("a TOKEN_REQUIRED throw from createStdioServerFactory exits 1 with the guidance", async () => {
    const { createStdioServerFactory } = await import("@harpoc/mcp-server");
    const { VaultError } = await import("@harpoc/shared");
    (createStdioServerFactory as ReturnType<typeof vi.fn>).mockImplementationOnce(() => {
      throw VaultError.tokenRequired();
    });

    await expect(run(["--mcp"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--allow-tokenless"));
    expect(mockEngine.destroy).toHaveBeenCalled();
  });

  it("passes the file's token to the MCP server with --mcp --token-file", async () => {
    const { createStdioServerFactory, readLaunchTokenFile } = await import("@harpoc/mcp-server");

    await run(["--mcp", "--token-file", "/tmp/launch-token"]);

    expect(readLaunchTokenFile).toHaveBeenCalledWith("/tmp/launch-token");
    expect(createStdioServerFactory).toHaveBeenCalledWith({
      engine: mockEngine,
      launchToken: "file.jwt.token",
      enableTtyPrompt: true,
    });
  });

  it("a --token-file refusal exits 1 before the vault is loaded", async () => {
    const { createStdioServerFactory, readLaunchTokenFile } = await import("@harpoc/mcp-server");
    const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
    (readLaunchTokenFile as ReturnType<typeof vi.fn>).mockReturnValueOnce({
      ok: false,
      message: "Error: Cannot read --token-file /tmp/launch-token (ENOENT)\n",
    });

    await expect(run(["--mcp", "--token-file", "/tmp/launch-token"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "Error: Cannot read --token-file /tmp/launch-token (ENOENT)",
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
  });

  it.each(["--allow-tokenless", "-"])(
    "refuses a flag Commander took as the --token-file path (%j) before the file is read",
    async (value) => {
      const { createStdioServerFactory, readLaunchTokenFile } = await import("@harpoc/mcp-server");
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(run(["--mcp", "--token-file", value])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        "Error: [INVALID_INPUT] --token-file: a flag, not a path (give a path that starts with a dash as ./-name)",
      );
      expect(readLaunchTokenFile).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
    },
  );

  it("refuses `--token-file --mcp` with the dash-led message, not the transport refusal", async () => {
    const { createStdioServerFactory, readLaunchTokenFile } = await import("@harpoc/mcp-server");
    const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

    await expect(run(["--token-file", "--mcp"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy.mock.calls[0]).toEqual([
      "Error: [INVALID_INPUT] --token-file: a flag, not a path (give a path that starts with a dash as ./-name)",
    ]);
    expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("At least one of"));
    expect(readLaunchTokenFile).toHaveBeenCalledTimes(0);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
  });

  it.each(["", "  "])(
    "refuses an empty --token-file (%j) before the file is read or the vault opens",
    async (value) => {
      const { createStdioServerFactory, readLaunchTokenFile } = await import("@harpoc/mcp-server");
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(run(["--mcp", "--token-file", value])).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        ["Error: [INVALID_INPUT] --token-file: empty path"],
      ]);
      expect(readLaunchTokenFile).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
    },
  );

  it("reads a dash-led --token-file written as ./-name", async () => {
    const { readLaunchTokenFile } = await import("@harpoc/mcp-server");

    await run(["--mcp", "--token-file", "./-launch-token"]);

    expect(readLaunchTokenFile).toHaveBeenCalledWith("./-launch-token");
  });

  // ── The build's line ───────────────────────────────────────────

  describe("the build's line", () => {
    afterEach(() => {
      mockUnlockKeySource.readUnlockKeyFile.mockReset();
    });

    it("is the first line, printed once the options have passed and before the vault opens", async () => {
      const { buildName } = await import("../utils/build-stamp.js");
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await run(["--session", "memory", "--rest"]);

      expect(vi.mocked(buildName).mock.calls).toEqual([[]]);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
      const [named] = spies.errorSpy.mock.invocationCallOrder;
      const [opened] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
      expect(named as number).toBeLessThan(opened as number);
    });

    it.each<[string, string[], () => void, string]>([
      ["an option's refusal", ["--rest", "--port", "0"], () => {}, "Invalid port"],
      [
        "the unlock key file's refusal",
        ["--session", "memory", "--rest", "--unlock-key-file", "/etc/harpoc/missing.key"],
        () => {
          mockUnlockKeySource.readUnlockKeyFile.mockRejectedValue(
            VaultError.invalidInput("--unlock-key-file: /etc/harpoc/missing.key cannot be read"),
          );
        },
        "Error: [INVALID_INPUT] --unlock-key-file: /etc/harpoc/missing.key cannot be read",
      ],
    ])("is not printed where %s ends the start", async (_label, argv, arrange, refusal) => {
      const { buildName } = await import("../utils/build-stamp.js");
      arrange();

      await expect(run(argv)).rejects.toThrow("process.exit");

      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[expect.stringContaining(refusal)]]);
      expect(buildName).toHaveBeenCalledTimes(0);
    });
  });

  // ── HARPOC_TOKEN environment variable ───────────────────────────

  describe("HARPOC_TOKEN environment variable", () => {
    it("resolves the launch token from HARPOC_TOKEN with --mcp", async () => {
      const { createStdioServerFactory } = await import("@harpoc/mcp-server");
      process.env.HARPOC_TOKEN = "env.jwt.token";

      await run(["--mcp"]);

      expect(createStdioServerFactory).toHaveBeenCalledWith({
        engine: mockEngine,
        launchToken: "env.jwt.token",
        enableTtyPrompt: true,
      });
    });

    it("an explicit --token-file wins over HARPOC_TOKEN", async () => {
      const { createStdioServerFactory } = await import("@harpoc/mcp-server");
      process.env.HARPOC_TOKEN = "env.jwt.token";

      await run(["--mcp", "--token-file", "/tmp/launch-token"]);

      expect(createStdioServerFactory).toHaveBeenCalledWith({
        engine: mockEngine,
        launchToken: "file.jwt.token",
        enableTtyPrompt: true,
      });
    });

    it("exits with error when --allow-tokenless meets an ambient HARPOC_TOKEN", async () => {
      const { createStdioServerFactory } = await import("@harpoc/mcp-server");
      process.env.HARPOC_TOKEN = "env.jwt.token";

      await expect(run(["--mcp", "--allow-tokenless"])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        expect.stringContaining("--allow-tokenless conflicts with a launch token"),
      );
      expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
    });

    it("an ambient HARPOC_TOKEN without --mcp is ignored, not an error", async () => {
      const { createStdioServerFactory } = await import("@harpoc/mcp-server");
      const { startServer } = await import("@harpoc/rest-api");
      process.env.HARPOC_TOKEN = "env.jwt.token";

      await run(["--rest"]);

      expect(startServer).toHaveBeenCalled();
      expect(createStdioServerFactory).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });
  });

  // ── --runtime-dir ───────────────────────────────────────────────

  describe("--runtime-dir", () => {
    const FLAG_AS_PATH =
      "Error: [INVALID_INPUT] --runtime-dir: a flag, not a path (give a path that starts with a dash as ./-name)";
    let dir: string;

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-runtime-dir-"));
    });

    afterEach(() => {
      vi.unstubAllEnvs();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    it.each([[["--runtime-dir", "--rest"]], [["--rest", "--runtime-dir=-x"]]])(
      "refuses a flag taken as the --runtime-dir path first (%j), before the vault opens",
      async (argv) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy).toHaveBeenCalledWith(1);
        expect(spies.errorSpy.mock.calls[0]).toEqual([FLAG_AS_PATH]);
        expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("At least one of"));
        expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    it.each(["", "  "])(
      "refuses an empty --runtime-dir (%j) before the vault opens",
      async (value) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(run(["--rest", "--runtime-dir", value])).rejects.toThrow("process.exit");
        expect(spies.exitSpy).toHaveBeenCalledWith(1);
        expect(spies.errorSpy.mock.calls[0]).toEqual([
          "Error: [INVALID_INPUT] --runtime-dir: empty path",
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    it("refuses a missing --runtime-dir before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const { startServer } = await import("@harpoc/rest-api");
      const missing = join(dir, "missing");

      await expect(run(["--rest", "--runtime-dir", missing])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        `Error: [INVALID_INPUT] --runtime-dir: no such directory: ${missing}`,
      ]);
      expect(assertRuntimeDir).toHaveBeenCalledWith({ path: missing, source: "--runtime-dir" });
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(startServer).toHaveBeenCalledTimes(0);
    });

    it("checks the directory after the option parses: a port typo reports the port", async () => {
      await expect(
        run(["--rest", "--port", "abc", "--runtime-dir", join(dir, "missing")]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        'Error: [INVALID_INPUT] Invalid port "abc". Must be 1-65535.',
      ]);
      expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
    });

    // mkdtemp creates the directory 0700, owned by this user (mkdtemp(3)); a win32 host cannot
    // check that owner and mode, and on win32 the directory is judged by its access list (the
    // Windows row below).
    it.skipIf(process.platform === "win32")(
      "asserts --runtime-dir before the vault opens, then starts the daemon (POSIX)",
      async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const { startServer } = await import("@harpoc/rest-api");

        await run(["--rest", "--runtime-dir", dir]);

        expect(assertRuntimeDir).toHaveBeenCalledWith({ path: dir, source: "--runtime-dir" });
        const [asserted] = vi.mocked(assertRuntimeDir).mock.invocationCallOrder;
        const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
        expect(asserted).toBeDefined();
        expect(asserted as number).toBeLessThan(loaded as number);
        expect(startServer).toHaveBeenCalledWith({
          engine: mockEngine,
          port: 3000,
          hostname: "127.0.0.1",
          allowedHosts: [],
          oauthManager: mockRestOAuthManager,
          onListenerError: expect.any(Function),
        });
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      },
    );

    it.skipIf(process.platform === "win32")(
      "refuses a 0755 --runtime-dir before the vault opens (chmod; POSIX)",
      async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        chmodSync(dir, 0o755);

        await expect(run(["--rest", "--runtime-dir", dir])).rejects.toThrow("process.exit");
        expect(spies.exitSpy).toHaveBeenCalledWith(1);
        expect(spies.errorSpy.mock.calls[0]).toEqual([
          `Error: [INVALID_INPUT] --runtime-dir: mode 0755 is not 0750 or stricter (group-writable or world-accessible): ${dir}`,
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    // On win32 the directory is judged by its access list; a listing that
    // cannot be read refuses fail-closed (core's listing is mocked to fail in this suite).
    it("on Windows --runtime-dir is judged by its access list before the vault opens; an unreadable list refuses naming the listing's words", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      stubPlatform("win32");

      await expect(run(["--rest", "--runtime-dir", dir])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        `Error: [INVALID_INPUT] --runtime-dir: the access list cannot be read (ACL listing failed (exit 1)): ${dir}`,
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    it("on Windows a listing that fails with an error of no access-list step refuses naming its errno code, else unknown error, never its text", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      stubPlatform("win32");
      vi.mocked(listWindowsAclSync)
        .mockImplementationOnce(() => {
          throw Object.assign(new Error(MARKER), { code: "EACCES" });
        })
        .mockImplementationOnce(() => {
          throw new Error(MARKER);
        });

      await expect(run(["--rest", "--runtime-dir", dir])).rejects.toThrow("process.exit");
      await expect(run(["--rest", "--runtime-dir", dir])).rejects.toThrow("process.exit");

      expectAbsent(spies.stderr(), MARKER, "stderr");
      expect(spies.errorSpy.mock.calls).toEqual([
        [`Error: [INVALID_INPUT] --runtime-dir: the access list cannot be read (EACCES): ${dir}`],
        [
          `Error: [INVALID_INPUT] --runtime-dir: the access list cannot be read (unknown error): ${dir}`,
        ],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    // Model A untouched: a unit's RuntimeDirectory= (0755 by default) sets the
    // variable for a daemon that asked for no runtime directory.
    it("an ambient RUNTIME_DIRECTORY without --runtime-dir is not read: --rest starts", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      vi.stubEnv("RUNTIME_DIRECTORY", join(dir, "missing"));

      await run(["--rest"]);

      expect(startServer).toHaveBeenCalled();
      expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });
  });

  // ── --proxy (the egress credential proxy) ──────────────────────

  describe("--proxy", () => {
    let dir: string;

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-proxy-"));
    });

    afterEach(() => {
      vi.unstubAllEnvs();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    /** A consumer directory as the recipe leaves it: this user's own, 0750 whatever the umask. */
    function consumer(name: string): string {
      const path = join(dir, name);
      mkdirSync(path);
      chmodSync(path, 0o750);
      return path;
    }

    it("--proxy alone is a valid start: the proxy on the engine, TCP on 127.0.0.1:3128, no socket", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");

      await run(["--session", "memory", "--proxy"]);

      expect(createEgressProxy).toHaveBeenCalledWith({
        engine: mockEngine,
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
      });
      expect("onServed" in (vi.mocked(createEgressProxy).mock.calls[0]?.[0] as object)).toBe(false);
      expect(mockEgressProxy.listenTcp.mock.calls).toEqual([[3128, "127.0.0.1"]]);
      expect(mockEgressProxy.listenSocket).toHaveBeenCalledTimes(0);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)",
      );
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("the proxy's onError prints the code alone, nothing for a 407 INVALID_TOKEN, nothing once shutdown began", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);

      await run(["--session", "memory", "--proxy"]);
      const onError = vi.mocked(createEgressProxy).mock.calls[0]?.[0].onError as (
        err: VaultError,
        status: number,
      ) => void;
      spies.errorSpy.mockClear();
      onError(new VaultError(ErrorCode.URL_NOT_ALLOWED, "a message that names a value"), 403);
      onError(new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"), 407);
      onError(new VaultError(ErrorCode.INVALID_TOKEN, "Malformed Proxy-Authorization header"), 401);
      onError(new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, "Proxy refusal budget exceeded"), 429);
      expect(spies.errorSpy.mock.calls).toEqual([
        ["[harpoc] egress proxy: URL_NOT_ALLOWED"],
        ["[harpoc] egress proxy: INVALID_TOKEN"],
        ["[harpoc] egress proxy: RATE_LIMIT_EXCEEDED"],
      ]);

      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
      spies.errorSpy.mockClear();
      onError(new VaultError(ErrorCode.VAULT_LOCKED, "Vault is locked"), 503);
      expect(spies.errorSpy).toHaveBeenCalledTimes(0);

      onSpy.mockRestore();
    });

    it("the proxy's onError names a denied CONNECT's operation whole, its principal and its reason after its code; a 407 TOKEN_EXPIRED prints its code, a 407 INVALID_TOKEN without a uid nothing", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");

      await run(["--session", "memory", "--proxy"]);
      const onError = vi.mocked(createEgressProxy).mock.calls[0]?.[0].onError as (
        err: VaultError,
        status: number,
        reported?: ProxyReported,
      ) => void;
      spies.errorSpy.mockClear();
      onError(
        new VaultError(
          ErrorCode.PROXY_CONNECT_DENIED,
          "CONNECT to evil.example:443 is not permitted",
        ),
        403,
        {
          operation: "CONNECT evil.example:443",
          principal: "agent1",
          tokenless: false,
          reason: "ca",
        },
      );
      onError(new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"), 407);
      onError(VaultError.tokenExpired(), 407);

      expect(spies.errorSpy.mock.calls).toEqual([
        [
          "[harpoc] egress proxy: PROXY_CONNECT_DENIED CONNECT evil.example:443 principal=agent1 reason=ca",
        ],
        ["[harpoc] egress proxy: TOKEN_EXPIRED"],
      ]);
    });

    describe("the refusal line", () => {
      type RefusalHook = (err: VaultError, status: number, reported?: ProxyReported) => void;

      /** The proxy's onError of a start with `argv` beside `--session memory --proxy`, stderr cleared. */
      async function refusalHook(...argv: string[]): Promise<RefusalHook> {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        await run(["--session", "memory", "--proxy", ...argv]);
        spies.errorSpy.mockClear();
        return vi.mocked(createEgressProxy).mock.calls[0]?.[0].onError as RefusalHook;
      }

      const BROKERED: ProxyReported = {
        operation: "GET https://api.example.com",
        principal: "a",
        tokenless: true,
        handle: "secret://k",
      };

      it.each<{
        label: string;
        code: ErrorCode;
        status: number;
        reported: ProxyReported | undefined;
        line: string;
      }>([
        {
          label: "a code alone",
          code: ErrorCode.URL_NOT_ALLOWED,
          status: 403,
          reported: undefined,
          line: "URL_NOT_ALLOWED",
        },
        {
          label:
            "the operation, the principal and the tokenless mark, the handle not without --proxy-log",
          code: ErrorCode.ACCESS_DENIED,
          status: 403,
          reported: BROKERED,
          line: "ACCESS_DENIED GET https://api.example.com principal=a tokenless",
        },
        {
          label: "a principal whose id is no agent name as -",
          code: ErrorCode.ACCESS_DENIED,
          status: 403,
          reported: { operation: "GET https://api.example.com", principal: null, tokenless: false },
          line: "ACCESS_DENIED GET https://api.example.com principal=-",
        },
        {
          label: "the limit a 429 met",
          code: ErrorCode.RATE_LIMIT_EXCEEDED,
          status: 429,
          reported: {
            operation: "CONNECT r.example:443",
            principal: "a",
            tokenless: false,
            limit: "tunnels",
          },
          line: "RATE_LIMIT_EXCEEDED CONNECT r.example:443 principal=a limit=tunnels",
        },
        {
          label: "the budget's trip: the principal and its limit, no operation",
          code: ErrorCode.RATE_LIMIT_EXCEEDED,
          status: 429,
          reported: { principal: "a", tokenless: false, limit: "refusals" },
          line: "RATE_LIMIT_EXCEEDED principal=a limit=refusals",
        },
        {
          label: "a denied CONNECT's reason before the tokenless mark",
          code: ErrorCode.PROXY_CONNECT_DENIED,
          status: 403,
          reported: {
            operation: "CONNECT a.example:443",
            principal: "a",
            tokenless: true,
            reason: "brokered",
          },
          line: "PROXY_CONNECT_DENIED CONNECT a.example:443 principal=a reason=brokered tokenless",
        },
        {
          label: "a caller admitted without a token on its trusted socket as tokenless=socket",
          code: ErrorCode.AGENT_INACTIVE,
          status: 403,
          reported: { principal: "a", tokenless: true, trustedBy: "socket" },
          line: "AGENT_INACTIVE principal=a tokenless=socket",
        },
        {
          label: "a caller admitted without a token by its uid as tokenless=uid",
          code: ErrorCode.AGENT_INACTIVE,
          status: 403,
          reported: { principal: "a", tokenless: true, trustedBy: "uid" },
          line: "AGENT_INACTIVE principal=a tokenless=uid",
        },
        {
          label:
            "a way outside the two as the bare tokenless (a hook's object is no proof of its type)",
          code: ErrorCode.AGENT_INACTIVE,
          status: 403,
          reported: {
            principal: "a",
            tokenless: true,
            trustedBy: "tcp" as unknown as ProxyTrustedBy,
          },
          line: "AGENT_INACTIVE principal=a tokenless",
        },
        {
          label: "a request the caller's spec denies: its operation, its principal, reason=deny",
          code: ErrorCode.PROXY_PASS_DENIED,
          status: 403,
          reported: {
            operation: "GET https://a.example",
            principal: "a",
            tokenless: false,
            reason: "deny",
          },
          line: "PROXY_PASS_DENIED GET https://a.example principal=a reason=deny",
        },
        {
          label: "a CONNECT the caller's spec denies: reason=deny",
          code: ErrorCode.PROXY_CONNECT_DENIED,
          status: 403,
          reported: {
            operation: "CONNECT a.example:443",
            principal: "a",
            tokenless: false,
            reason: "deny",
          },
          line: "PROXY_CONNECT_DENIED CONNECT a.example:443 principal=a reason=deny",
        },
        {
          label: "a 407 INVALID_TOKEN whose report carries the kernel's uid",
          code: ErrorCode.INVALID_TOKEN,
          status: 407,
          reported: { operation: "CONNECT a.example:443", uid: 1001 },
          line: "INVALID_TOKEN CONNECT a.example:443 uid=1001",
        },
        {
          label: "a 407 INVALID_TOKEN whose lookup named no uid as -",
          code: ErrorCode.INVALID_TOKEN,
          status: 407,
          reported: { operation: "CONNECT a.example:443", uid: null },
          line: "INVALID_TOKEN CONNECT a.example:443 uid=-",
        },
        {
          label: "a 407 INVALID_TOKEN whose target did not parse: the uid alone",
          code: ErrorCode.INVALID_TOKEN,
          status: 407,
          reported: { uid: 1001 },
          line: "INVALID_TOKEN uid=1001",
        },
        {
          label: "a malformed credential's 401 INVALID_TOKEN: its code",
          code: ErrorCode.INVALID_TOKEN,
          status: 401,
          reported: undefined,
          line: "INVALID_TOKEN",
        },
        {
          label: "the count of refused credentials a minute kept out right after the code",
          code: ErrorCode.INVALID_TOKEN,
          status: 401,
          reported: { unreported: 41 },
          line: "INVALID_TOKEN (+41 since the last line)",
        },
        {
          label: "a 407 TOKEN_EXPIRED's count",
          code: ErrorCode.TOKEN_EXPIRED,
          status: 407,
          reported: { unreported: 2 },
          line: "TOKEN_EXPIRED (+2 since the last line)",
        },
        {
          label: "the count between the code and the operation, the principal after them",
          code: ErrorCode.TOKEN_REVOKED,
          status: 401,
          reported: {
            operation: "GET https://a.example",
            principal: "a",
            tokenless: false,
            unreported: 3,
          },
          line: "TOKEN_REVOKED (+3 since the last line) GET https://a.example principal=a",
        },
      ])("prints $label", async ({ code, status, reported, line }) => {
        const onError = await refusalHook();

        onError(new VaultError(code, "a message that names a value"), status, reported);

        expect(spies.errorSpy.mock.calls).toEqual([[`[harpoc] egress proxy: ${line}`]]);
      });

      it("with --proxy-log prints the refused handle as secret= before the tokenless mark", async () => {
        const onError = await refusalHook("--proxy-log");

        onError(new VaultError(ErrorCode.ACCESS_DENIED, "a message"), 403, BROKERED);

        expect(spies.errorSpy.mock.calls).toEqual([
          [
            "[harpoc] egress proxy: ACCESS_DENIED GET https://api.example.com principal=a secret=secret://k tokenless",
          ],
        ]);
      });

      it("a 407 INVALID_TOKEN whose report carries no uid prints nothing, an operation beside it or not", async () => {
        const onError = await refusalHook();

        onError(
          new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"),
          407,
          {
            operation: "CONNECT a.example:443",
          },
        );
        onError(new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"), 407);

        expect(spies.errorSpy).toHaveBeenCalledTimes(0);
      });

      it("prints nothing once the stop began, whatever the report carries", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        const onError = await refusalHook("--proxy-log");

        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
        spies.errorSpy.mockClear();
        onError(
          new VaultError(ErrorCode.INVALID_TOKEN, "Missing Proxy-Authorization header"),
          407,
          {
            operation: "CONNECT a.example:443",
            uid: 1001,
          },
        );
        onError(new VaultError(ErrorCode.ACCESS_DENIED, "a message"), 403, BROKERED);
        onError(new VaultError(ErrorCode.RATE_LIMIT_EXCEEDED, "a message"), 429, {
          principal: "a",
          tokenless: false,
          limit: "refusals",
        });

        expect(spies.errorSpy).toHaveBeenCalledTimes(0);
        onSpy.mockRestore();
      });
    });

    describe("--proxy-log", () => {
      async function servedHook(): Promise<(served: ProxyServed) => void> {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        await run(["--session", "memory", "--proxy", "--proxy-log"]);
        expect(createEgressProxy).toHaveBeenCalledWith({
          engine: mockEngine,
          onListenerError: expect.any(Function),
          onError: expect.any(Function),
          onServed: expect.any(Function),
        });
        spies.errorSpy.mockClear();
        return vi.mocked(createEgressProxy).mock.calls[0]?.[0].onServed as (
          served: ProxyServed,
        ) => void;
      }

      it("prints one [audit] proxy line per request served: a brokered request with its secret, a pass-through without, a blind tunnel's CONNECT; ` tokenless=<way>` last", async () => {
        const onServed = await servedHook();

        onServed({
          method: "GET",
          target: "https://api.github.com",
          status: 200,
          principal: "agent1",
          handle: "secret://gh-pat",
          tokenless: false,
        });
        onServed({
          method: "POST",
          target: "https://api.github.com:8443",
          status: 404,
          principal: "agent1",
          tokenless: false,
        });
        onServed({
          method: "CONNECT",
          target: "upstream.example:443",
          status: 200,
          principal: "agent1",
          tokenless: true,
          trustedBy: "uid",
        });
        onServed({
          method: "GET",
          target: "https://api.github.com",
          status: 201,
          principal: "agent1",
          handle: "secret://team/api-key",
          tokenless: true,
          trustedBy: "socket",
        });

        expect(spies.errorSpy.mock.calls).toEqual([
          [
            "[audit] proxy GET https://api.github.com → 200 principal=agent1 secret=secret://gh-pat",
          ],
          ["[audit] proxy POST https://api.github.com:8443 → 404 principal=agent1"],
          ["[audit] proxy CONNECT upstream.example:443 → 200 principal=agent1 tokenless=uid"],
          [
            "[audit] proxy GET https://api.github.com → 201 principal=agent1 secret=secret://team/api-key tokenless=socket",
          ],
        ]);
      });

      it("prints the bare ` tokenless` for a request served without a token whose object gives no way, or a way outside the two (a hook's object is no proof of its type)", async () => {
        const onServed = await servedHook();

        onServed({
          method: "CONNECT",
          target: "upstream.example:443",
          status: 200,
          principal: "agent1",
          tokenless: true,
        });
        onServed({
          method: "GET",
          target: "https://api.github.com",
          status: 201,
          principal: "agent1",
          handle: "secret://team/api-key",
          tokenless: true,
          trustedBy: "tcp" as unknown as ProxyTrustedBy,
        });

        expect(spies.errorSpy.mock.calls).toEqual([
          ["[audit] proxy CONNECT upstream.example:443 → 200 principal=agent1 tokenless"],
          [
            "[audit] proxy GET https://api.github.com → 201 principal=agent1 secret=secret://team/api-key tokenless",
          ],
        ]);
      });

      it("prints a principal of undefined as -", async () => {
        const onServed = await servedHook();

        onServed({
          method: "GET",
          target: "https://api.github.com",
          status: 200,
          principal: undefined,
          tokenless: false,
        });

        expect(spies.errorSpy.mock.calls).toEqual([
          ["[audit] proxy GET https://api.github.com → 200 principal=-"],
        ]);
      });

      it("prints nothing once the stop began, as onError", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        const onServed = await servedHook();

        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
        spies.errorSpy.mockClear();
        onServed({
          method: "CONNECT",
          target: "upstream.example:443",
          status: 200,
          principal: "agent1",
          tokenless: false,
        });

        expect(spies.errorSpy).toHaveBeenCalledTimes(0);
        onSpy.mockRestore();
      });

      it("--proxy-log without --proxy is refused INVALID_INPUT before the vault opens", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await expect(run(["--rest", "--proxy-log"])).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          ["Error: [INVALID_INPUT] --proxy-log requires --proxy"],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(createEgressProxy).toHaveBeenCalledTimes(0);
      });

      it("the option's help names what a line holds, the way a caller served without a token came in among it", () => {
        expect(startOption("--proxy-log")?.description).toBe(
          "Egress proxy: print one [audit] proxy line per request served — its method, origin (a blind tunnel's host and port), status, principal, secret handle and, for a caller served without a token, the way it came in (tokenless=socket or tokenless=uid), never a path, a query, a header or a body (requires --proxy)",
        );
      });
    });

    it("--proxy-port moves the TCP listener", async () => {
      await run(["--session", "memory", "--proxy", "--proxy-port", "4000"]);

      expect(mockEgressProxy.listenTcp.mock.calls).toEqual([[4000, "127.0.0.1"]]);
    });

    it("--proxy-port refuses a hex form INVALID_INPUT before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(run(["--session", "memory", "--proxy", "--proxy-port", "0x10"])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        'Error: [INVALID_INPUT] Invalid proxy port "0x10". Must be 1-65535.',
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    it("--proxy-port requires --proxy", async () => {
      await expect(run(["--rest", "--proxy-port", "4000"])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy).toHaveBeenCalledWith("Error: --proxy-port requires --proxy.");
    });

    it.each([
      {
        argv: ["--rest", "--port", "4000", "--proxy-port", "4000"],
        line: "Error: --port and --proxy-port must differ (both are 4000).",
      },
      {
        argv: ["--mcp-http", "--mcp-http-port", "3128"],
        line: "Error: --mcp-http-port and --proxy-port must differ (both are 3128).",
      },
      {
        argv: ["--cert-renew", "--cert-renew-port", "3128"],
        line: "Error: --cert-renew-port and --proxy-port must differ (both are 3128).",
      },
    ])("refuses a port the proxy shares before the vault opens: $line", async ({ argv, line }) => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(run(["--session", "memory", "--proxy", ...argv])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.errorSpy.mock.calls[0]).toEqual([line]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    // Model A untouched: without --proxy nothing creates the proxy.
    it("--rest alone creates no proxy (negative control)", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");

      await run(["--rest"]);

      expect(createEgressProxy).toHaveBeenCalledTimes(0);
    });

    // --proxy is the first per-consumer feature, so systemd's variable is its default.
    // A drive-less absolute path: on win32 a drive letter's colon would read as a list of
    // several directories.
    it("under --proxy the ambient RUNTIME_DIRECTORY is read and asserted before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const missing = "/harpoc-no-such-runtime-dir";
      vi.stubEnv("RUNTIME_DIRECTORY", missing);

      await expect(run(["--session", "memory", "--proxy"])).rejects.toThrow("process.exit");
      expect(assertRuntimeDir).toHaveBeenCalledWith({
        path: missing,
        source: "$RUNTIME_DIRECTORY",
      });
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        `Error: [INVALID_INPUT] $RUNTIME_DIRECTORY: no such directory: ${missing}`,
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    // The socket half is POSIX-only: on win32 the proxy serves no socket and a runtime directory
    // is judged by its access list; and a win32 host cannot check the real ladder's owner and mode.
    it.skipIf(process.platform === "win32")(
      "opens one proxy.sock per consumer directory, by name, after the TCP listener (POSIX)",
      async () => {
        consumer("bob");
        consumer("alice");
        writeFileSync(join(dir, "not-a-consumer"), "");

        await run(["--session", "memory", "--proxy", "--runtime-dir", dir]);

        expect(mockEgressProxy.listenSocket.mock.calls).toEqual([
          [join(dir, "alice", "proxy.sock")],
          [join(dir, "bob", "proxy.sock")],
        ]);
        const [tcp] = mockEgressProxy.listenTcp.mock.invocationCallOrder;
        const [firstSocket] = mockEgressProxy.listenSocket.mock.invocationCallOrder;
        expect(tcp as number).toBeLessThan(firstSocket as number);
        expect(spies.errorSpy).toHaveBeenCalledWith(
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 2 consumer sockets (<consumer>/proxy.sock)",
        );
      },
    );

    it.skipIf(process.platform === "win32")(
      "a runtime directory without consumer directories starts the TCP listener alone (POSIX)",
      async () => {
        await run(["--session", "memory", "--proxy", "--runtime-dir", dir]);

        expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1);
        expect(mockEgressProxy.listenSocket).toHaveBeenCalledTimes(0);
        expect(spies.errorSpy).toHaveBeenCalledWith(
          `[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no consumer directory under ${dir})`,
        );
      },
    );

    it.skipIf(process.platform === "win32")(
      "a misconfigured consumer directory refuses the start before the vault opens (POSIX)",
      async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        chmodSync(consumer("alice"), 0o770);

        await expect(run(["--session", "memory", "--proxy", "--runtime-dir", dir])).rejects.toThrow(
          "process.exit",
        );
        expect(spies.errorSpy.mock.calls[0]).toEqual([
          `Error: [INVALID_INPUT] consumer directory: mode 0770 is not 0750 or stricter (group-writable or world-accessible): ${join(dir, "alice")}`,
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    // A --rest --runtime-dir start reads no consumer directory.
    it.skipIf(process.platform === "win32")(
      "without --proxy no consumer directory is read: --rest --runtime-dir starts (POSIX)",
      async () => {
        const { startServer } = await import("@harpoc/rest-api");
        chmodSync(consumer("alice"), 0o770);

        await run(["--rest", "--runtime-dir", dir]);

        expect(startServer).toHaveBeenCalled();
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      },
    );

    it("a rejected proxy bind reaches the fatal path: the error on stderr, exit 1, engine destroyed", async () => {
      mockEgressProxy.listenTcp.mockRejectedValueOnce(
        new VaultError(
          ErrorCode.INVALID_INPUT,
          "Egress proxy: another process is listening on 127.0.0.1:3128 (EADDRINUSE)",
          { errno: "EADDRINUSE" },
        ),
      );

      await expect(run(["--session", "memory", "--proxy"])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        "Error: [INVALID_INPUT] Egress proxy: another process is listening on 127.0.0.1:3128 (EADDRINUSE)",
      );
      expect(mockEngine.destroy).toHaveBeenCalled();
    });

    it("redirects console.log to stderr beside the stdio server (--mcp --proxy)", async () => {
      await run(["--session", "memory", "--mcp", "--proxy"]);

      expect(console.log).toBe(console.error);
    });

    it("SIGTERM: one server.stop per listener in start order, each before its close, all before destroy", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);

      await run(["--session", "memory", "--rest", "--proxy", "--proxy-port", "4000"]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          expect.objectContaining({
            transport: "rest",
            tokenless: false,
            port: 3000,
            trigger: "SIGTERM",
          }),
        ],
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 4000,
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      const [, proxyRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
      const restClose = mockRestServer.close.mock.invocationCallOrder[0] as number;
      const proxyClose = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(restClose).toBeLessThan(proxyRow as number);
      expect(proxyRow as number).toBeLessThan(proxyClose);
      expect(proxyClose).toBeLessThan(destroy);

      onSpy.mockRestore();
    });

    it("SIGTERM while the proxy's bind is pending waits for it: no row, no close and no exit before the bind, then the proxy's SIGTERM row, its one close, destroy, exit 0, no start line", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseBind: (bound: { port: number }) => void = () => undefined;
      const bind = new Promise<{ port: number }>((resolve) => {
        releaseBind = resolve;
      });
      mockEgressProxy.listenTcp.mockReturnValueOnce(bind);

      const started = run(["--session", "memory", "--proxy"]);
      await vi.waitFor(() => expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);

      releaseBind({ port: 3128 });
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 3128,
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
      const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(row).toBeLessThan(close);
      expect(close).toBeLessThan(destroy);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);

      onSpy.mockRestore();
    });

    it("a second signal while the stop waits for the proxy's bind is ignored: every stop row the first signal's, one close, one destroy, one exit 0", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseBind: (bound: { port: number }) => void = () => undefined;
      mockEgressProxy.listenTcp.mockReturnValueOnce(
        new Promise<{ port: number }>((resolve) => {
          releaseBind = resolve;
        }),
      );

      const started = run(["--session", "memory", "--rest", "--proxy"]);
      await vi.waitFor(() => expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1));
      const handlerOf = (signal: string): (() => void) =>
        onSpy.mock.calls.find((call) => call[0] === signal)?.[1] as () => void;
      handlerOf("SIGTERM")();
      handlerOf("SIGINT")();
      handlerOf("SIGTERM")();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);

      releaseBind({ port: 3128 });
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "rest", port: 3000, trigger: "SIGTERM" })],
        [expect.objectContaining({ transport: "proxy", port: 3128, trigger: "SIGTERM" })],
      ]);
      expect(mockRestServer.close).toHaveBeenCalledTimes(1);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it.each([
      ["--rest", "rest", 3000],
      ["--mcp-http", "http", 3001],
    ])(
      "SIGTERM while %s's start is pending with --proxy behind it: its start row, then its SIGTERM stop row, its close, destroy, exit 0; createEgressProxy never called",
      async (flag, transport, port) => {
        const { startServer } = await import("@harpoc/rest-api");
        const { startMcpHttpServer } = await import("@harpoc/mcp-server");
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        const [starts, listener] =
          flag === "--rest"
            ? [startServer as unknown as Mock, mockRestServer]
            : [startMcpHttpServer as unknown as Mock, mockMcpHttpServer];
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        const startRow = vi.fn();
        let release: () => void = () => undefined;
        starts.mockReturnValueOnce(
          new Promise((resolveStart) => {
            release = () => {
              startRow();
              resolveStart(listener);
            };
          }),
        );

        const started = run(["--session", "memory", flag, "--proxy"]);
        await vi.waitFor(() => expect(starts).toHaveBeenCalledTimes(1));
        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);

        release();
        await started;
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

        expect(spies.exitSpy.mock.calls).toEqual([[0]]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport,
              tokenless: false,
              port,
              uptimeMs: expect.any(Number),
              trigger: "SIGTERM",
            },
          ],
        ]);
        expect(listener.close).toHaveBeenCalledTimes(1);
        const [begun] = startRow.mock.invocationCallOrder;
        const [ended] = mockEngine.auditServerStop.mock.invocationCallOrder;
        const [close] = listener.close.mock.invocationCallOrder;
        const [destroy] = mockEngine.destroy.mock.invocationCallOrder;
        expect(begun as number).toBeLessThan(ended as number);
        expect(ended as number).toBeLessThan(close as number);
        expect(close as number).toBeLessThan(destroy as number);
        expect(createEgressProxy).toHaveBeenCalledTimes(0);
        expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);

        onSpy.mockRestore();
      },
    );

    describe("the cap on the stop's wait for the pending start", () => {
      const CAP_MS = 20_000;
      let onSpy: MockInstance<(event: string, listener: () => void) => unknown>;

      /** SIGTERM under fake timers installed only now, with the start already pending: `vi.waitFor` would advance them. */
      function stopUnderFakeTimers(): void {
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        onSpy.mock.calls.find((call) => call[0] === "SIGTERM")?.[1]();
      }

      function failUnderFakeTimers(starts: Mock, failure: VaultError): void {
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        starts.mock.calls[0]?.[0].onListenerError(failure);
      }

      /** `startServer`'s next call, held until the row settles it. */
      async function holdRest(): Promise<{
        starts: Mock;
        release: () => void;
        refuse: () => void;
      }> {
        const { startServer } = await import("@harpoc/rest-api");
        const starts = startServer as unknown as Mock;
        let release: () => void = () => undefined;
        let refuse: () => void = () => undefined;
        starts.mockReturnValueOnce(
          new Promise((resolveStart, rejectStart) => {
            release = () => resolveStart(mockRestServer);
            refuse = () => rejectStart(VaultError.vaultLocked());
          }),
        );
        return { starts, release, refuse };
      }

      beforeEach(() => {
        onSpy = vi.spyOn(process, "on") as unknown as typeof onSpy;
        spies.exitSpy.mockImplementation(() => undefined as never);
      });

      afterEach(() => {
        vi.useRealTimers();
        onSpy.mockRestore();
      });

      it("REST's start never ends beside a serving --mcp-http: nothing at 19 999 ms, and at 20 000 ms MCP HTTP's SIGTERM row, its close, the OAuth flows cancelled, destroy, one exit 0; no REST row, no further line", async () => {
        const { starts } = await holdRest();
        void run(["--session", "memory", "--mcp-http", "--rest"]);
        await vi.waitFor(() => expect(starts).toHaveBeenCalledTimes(1));
        stopUnderFakeTimers();

        await vi.advanceTimersByTimeAsync(CAP_MS - 1);
        expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
        expect(mockMcpHttpServer.close).toHaveBeenCalledTimes(0);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(0);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);

        await vi.advanceTimersByTimeAsync(1);
        expect(spies.exitSpy.mock.calls).toEqual([[0]]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "http",
              tokenless: false,
              port: 3001,
              uptimeMs: expect.any(Number),
              trigger: "SIGTERM",
            },
          ],
        ]);
        expect(mockMcpHttpServer.close).toHaveBeenCalledTimes(1);
        expect(mockRestServer.close).toHaveBeenCalledTimes(0);
        expect(mockRestOAuthManager.cancelPendingFlows).toHaveBeenCalledTimes(1);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
        const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
        const close = mockMcpHttpServer.close.mock.invocationCallOrder[0] as number;
        const cancel = mockRestOAuthManager.cancelPendingFlows.mock
          .invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(row).toBeLessThan(close);
        expect(close).toBeLessThan(cancel);
        expect(cancel).toBeLessThan(destroy);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
        ]);
      });

      it("a start that ends inside the cap gets its row, its close, destroy and exit 0, and leaves no timer", async () => {
        const { starts, release } = await holdRest();
        const started = run(["--session", "memory", "--rest"]);
        await vi.waitFor(() => expect(starts).toHaveBeenCalledTimes(1));
        stopUnderFakeTimers();
        await vi.advanceTimersByTimeAsync(CAP_MS / 2);
        expect(vi.getTimerCount()).toBe(1);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);

        release();
        await started;
        await new Promise<void>((resolve) => setImmediate(resolve));

        expect(spies.exitSpy.mock.calls).toEqual([[0]]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [expect.objectContaining({ transport: "rest", port: 3000, trigger: "SIGTERM" })],
        ]);
        const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
        const close = mockRestServer.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(row).toBeLessThan(close);
        expect(close).toBeLessThan(destroy);
        expect(vi.getTimerCount()).toBe(0);
      });

      it.each(["released", "refused"] as const)(
        "REST's start %s after the cap, --ui given and --proxy behind it, changes nothing: createEgressProxy never called, no launch token, no line, no row, one destroy, one exit 0",
        async (outcome) => {
          const { createEgressProxy } = await import("@harpoc/egress-proxy");
          const { starts, release, refuse } = await holdRest();
          const started = run(["--session", "memory", "--rest", "--ui", "--proxy"]);
          await vi.waitFor(() => expect(starts).toHaveBeenCalledTimes(1));
          stopUnderFakeTimers();
          await vi.advanceTimersByTimeAsync(CAP_MS);
          expect(spies.exitSpy.mock.calls).toEqual([[0]]);

          if (outcome === "released") release();
          else refuse();
          await started;
          await new Promise<void>((resolve) => setImmediate(resolve));

          expect(createEgressProxy).toHaveBeenCalledTimes(0);
          expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
          expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
          expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
          expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
          expect(spies.exitSpy.mock.calls).toEqual([[0]]);
        },
      );

      it("REST's onListenerError beside a proxy whose start never ends: nothing at 19 999 ms, and at 20 000 ms REST's listener_failed row, its close, destroy, the listener's line, one exit 1; no proxy row, no further line", async () => {
        const starts = (await import("@harpoc/rest-api")).startServer as unknown as Mock;
        mockEgressProxy.listenTcp.mockReturnValueOnce(new Promise(() => undefined));
        void run(["--session", "memory", "--rest", "--proxy"]);
        await vi.waitFor(() => expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1));
        failUnderFakeTimers(
          starts,
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );

        await vi.advanceTimersByTimeAsync(CAP_MS - 1);
        expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
        expect(mockRestServer.close).toHaveBeenCalledTimes(0);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(0);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);

        await vi.advanceTimersByTimeAsync(1);
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "rest",
              tokenless: false,
              port: 3000,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
        ]);
        expect(mockRestServer.close).toHaveBeenCalledTimes(1);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(0);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)"],
        ]);
        const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
        const close = mockRestServer.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        const line = spies.errorSpy.mock.invocationCallOrder[2] as number;
        const exit = spies.exitSpy.mock.invocationCallOrder[0] as number;
        expect(row).toBeLessThan(close);
        expect(close).toBeLessThan(destroy);
        expect(destroy).toBeLessThan(line);
        expect(line).toBeLessThan(exit);
      });

      it("SIGTERM while a failure's stop waits for a start that never ends is ignored: at 20 000 ms from the failure the rest row listener_failed alone, one destroy, exit 1 alone", async () => {
        const starts = (await import("@harpoc/rest-api")).startServer as unknown as Mock;
        mockEgressProxy.listenTcp.mockReturnValueOnce(new Promise(() => undefined));
        void run(["--session", "memory", "--rest", "--proxy"]);
        await vi.waitFor(() => expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1));
        failUnderFakeTimers(
          starts,
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        await vi.advanceTimersByTimeAsync(CAP_MS / 2);
        const onSigterm = onSpy.mock.calls.find((call) => call[0] === "SIGTERM")?.[1];
        expect(onSigterm).toBeTypeOf("function");
        onSigterm?.();
        await vi.advanceTimersByTimeAsync(CAP_MS / 2);

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [expect.objectContaining({ transport: "rest", port: 3000, trigger: "listener_failed" })],
        ]);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      });

      it.each(["released", "refused"] as const)(
        "REST's start %s after the cap of the MCP listener's failure, --ui given and --proxy behind it, changes nothing: createEgressProxy never called, no launch token, no line behind the failure's, the http row alone, one destroy, one exit 1",
        async (outcome) => {
          const { createEgressProxy } = await import("@harpoc/egress-proxy");
          const mcpStarts = (await import("@harpoc/mcp-server"))
            .startMcpHttpServer as unknown as Mock;
          const { starts, release, refuse } = await holdRest();
          const started = run(["--session", "memory", "--mcp-http", "--rest", "--ui", "--proxy"]);
          await vi.waitFor(() => expect(starts).toHaveBeenCalledTimes(1));
          failUnderFakeTimers(
            mcpStarts,
            new VaultError(
              ErrorCode.INTERNAL_ERROR,
              "MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
              { errno: "ENOBUFS" },
            ),
          );
          await vi.advanceTimersByTimeAsync(CAP_MS);
          expect(spies.exitSpy.mock.calls).toEqual([[1]]);

          if (outcome === "released") release();
          else refuse();
          await started;
          await new Promise<void>((resolve) => setImmediate(resolve));

          expect(createEgressProxy).toHaveBeenCalledTimes(0);
          expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
          expect(spies.errorSpy.mock.calls).toEqual([
            [BUILD_LINE],
            [MEMORY_SESSION],
            ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
            [
              "Error: [INTERNAL_ERROR] MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
            ],
          ]);
          expect(mockEngine.auditServerStop.mock.calls).toEqual([
            [expect.objectContaining({ transport: "http", trigger: "listener_failed" })],
          ]);
          expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
          expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        },
      );
    });

    it("SIGTERM before the first listener, while the Harpoc CA loads, starts none: neither startServer nor createEgressProxy called, no stop row, one destroy, exit 0", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseCa: (ca: null) => void = () => undefined;
      mockEngine.loadProxyCa.mockReturnValueOnce(
        new Promise<null>((resolve) => {
          releaseCa = resolve;
        }),
      );

      const started = run(["--session", "memory", "--rest", "--proxy"]);
      await vi.waitFor(() => expect(mockEngine.loadProxyCa).toHaveBeenCalledTimes(1));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
      releaseCa(null);
      await started;

      expect(startServer).toHaveBeenCalledTimes(0);
      expect(createEgressProxy).toHaveBeenCalledTimes(0);
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy.mock.calls).toEqual([[0]]);

      onSpy.mockRestore();
    });

    it("stdin EOF beside --proxy: only the stdio server stops, the proxy keeps serving", async () => {
      const onceSpy = vi.spyOn(process.stdin, "once");
      spies.exitSpy.mockImplementation(() => undefined as never);

      await run(["--session", "memory", "--mcp", "--allow-tokenless", "--proxy"]);
      const endCall = onceSpy.mock.calls.find((call) => (call[0] as string) === "end");
      (endCall?.[1] as () => void)();
      await vi.waitFor(() => expect(mockHandle.close).toHaveBeenCalledTimes(1));
      // A shutdown would be chained on the close's settlement: let it run before the negative.
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "stdio", trigger: "transport_closed" })],
      ]);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);

      onceSpy.mockRestore();
    });

    it("the REST listener's onListenerError after the start stops the daemon: the three stop rows listener_failed in the shutdown's order, each before its close, destroy last, the listener's line alone, exit 1 from the teardown", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const watched = watchUnhandled();
      try {
        await run(["--session", "memory", "--mcp-http", "--rest", "--proxy"]);
        const onListenerError = vi.mocked(startServer).mock.calls[0]?.[0].onListenerError;
        expect(onListenerError).toBeTypeOf("function");
        onListenerError?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
        await new Promise<void>((resolve) => setImmediate(resolve));

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(watched.rejections).toEqual([new Error("process.exit")]);
        expect(watched.exceptions.length).toBe(0);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
          ["[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)"],
          ["Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)"],
        ]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "http",
              tokenless: false,
              port: 3001,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
          [
            {
              transport: "rest",
              tokenless: false,
              port: 3000,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
          [
            {
              transport: "proxy",
              tokenless: false,
              port: 3128,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
        ]);
        expect(mockMcpHttpServer.close).toHaveBeenCalledTimes(1);
        expect(mockRestServer.close).toHaveBeenCalledTimes(1);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
        const [httpRow, restRow, proxyRow] = mockEngine.auditServerStop.mock
          .invocationCallOrder as number[];
        const httpClose = mockMcpHttpServer.close.mock.invocationCallOrder[0] as number;
        const restClose = mockRestServer.close.mock.invocationCallOrder[0] as number;
        const proxyClose = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(httpRow as number).toBeLessThan(httpClose);
        expect(httpClose).toBeLessThan(restRow as number);
        expect(restRow as number).toBeLessThan(restClose);
        expect(restClose).toBeLessThan(proxyRow as number);
        expect(proxyRow as number).toBeLessThan(proxyClose);
        expect(proxyClose).toBeLessThan(destroy);
      } finally {
        watched.stop();
      }
    });

    it("the REST listener's onListenerError with a destroy that fails in the teardown hides that failure: nothing of it on stderr, the listener's line alone, exit 1 from the teardown, the three stop rows listener_failed, the failing destroy run once", async () => {
      const marker = "teardown-destroy-failure-marker";
      const { startServer } = await import("@harpoc/rest-api");
      const watched = watchUnhandled();
      try {
        await run(["--session", "memory", "--mcp-http", "--rest", "--proxy"]);
        const onListenerError = vi.mocked(startServer).mock.calls[0]?.[0].onListenerError;
        expect(onListenerError).toBeTypeOf("function");
        mockEngine.destroy.mockRejectedValueOnce(new Error(marker));
        onListenerError?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
        await new Promise<void>((resolve) => setImmediate(resolve));

        expectAbsent(spies.stderr(), marker);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
          ["[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)"],
          ["Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)"],
        ]);
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(watched.rejections).toEqual([new Error("process.exit")]);
        expect(watched.exceptions.length).toBe(0);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [expect.objectContaining({ transport: "http", trigger: "listener_failed" })],
          [expect.objectContaining({ transport: "rest", trigger: "listener_failed" })],
          [expect.objectContaining({ transport: "proxy", trigger: "listener_failed" })],
        ]);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      } finally {
        watched.stop();
      }
    });

    it("the REST listener's onListenerError during a running SIGTERM shutdown is ignored: every stop row SIGTERM, no error line, one destroy, exit 0", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseClose: () => void = () => undefined;
      mockMcpHttpServer.close.mockReturnValueOnce(
        new Promise<void>((resolve) => {
          releaseClose = resolve;
        }),
      );

      await run(["--session", "memory", "--mcp-http", "--rest", "--proxy"]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(mockMcpHttpServer.close).toHaveBeenCalledTimes(1));
      const onListenerError = vi.mocked(startServer).mock.calls[0]?.[0].onListenerError;
      expect(onListenerError).toBeTypeOf("function");
      onListenerError?.(
        new VaultError(
          ErrorCode.INTERNAL_ERROR,
          "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
          { errno: "ENOBUFS" },
        ),
      );
      releaseClose();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
        ["[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)"],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "http", port: 3001, trigger: "SIGTERM" })],
        [expect.objectContaining({ transport: "rest", port: 3000, trigger: "SIGTERM" })],
        [expect.objectContaining({ transport: "proxy", port: 3128, trigger: "SIGTERM" })],
      ]);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it("the REST listener's onListenerError while the proxy's bind is pending stops the daemon once that bind ends: the proxy's start line never printed, the rest and proxy rows listener_failed, the proxy closed before destroy, the listener's line alone, exit 1", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseBind: (bound: { port: number }) => void = () => undefined;
      mockEgressProxy.listenTcp.mockReturnValueOnce(
        new Promise<{ port: number }>((resolve) => {
          releaseBind = resolve;
        }),
      );

      const started = run(["--session", "memory", "--rest", "--proxy"]);
      await vi.waitFor(() => expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1));
      const onListenerError = vi.mocked(startServer).mock.calls[0]?.[0].onListenerError;
      expect(onListenerError).toBeTypeOf("function");
      onListenerError?.(
        new VaultError(
          ErrorCode.INTERNAL_ERROR,
          "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
          { errno: "ENOBUFS" },
        ),
      );
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      releaseBind({ port: 3128 });
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)"],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "rest",
            tokenless: false,
            port: 3000,
            uptimeMs: expect.any(Number),
            trigger: "listener_failed",
          },
        ],
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 3128,
            uptimeMs: expect.any(Number),
            trigger: "listener_failed",
          },
        ],
      ]);
      expect(mockRestServer.close).toHaveBeenCalledTimes(1);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      const proxyClose = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(proxyClose).toBeLessThan(destroy);
    });

    it("the MCP listener's onListenerError while REST's start is pending opens no further listener once that start ends: createEgressProxy never called, no start line of the CLI's own behind the failure (REST's is startServer's, a mock here), the http and rest rows listener_failed, each listener closed once, one destroy, exit 1", async () => {
      const { startMcpHttpServer } = await import("@harpoc/mcp-server");
      const { startServer } = await import("@harpoc/rest-api");
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseListen: (server: typeof mockRestServer) => void = () => undefined;
      (startServer as unknown as Mock).mockReturnValueOnce(
        new Promise<typeof mockRestServer>((resolve) => {
          releaseListen = resolve;
        }),
      );

      const started = run(["--session", "memory", "--mcp-http", "--rest", "--proxy"]);
      await vi.waitFor(() => expect(startServer).toHaveBeenCalledTimes(1));
      const onListenerError = vi.mocked(startMcpHttpServer).mock.calls[0]?.[0].onListenerError;
      expect(onListenerError).toBeTypeOf("function");
      onListenerError?.(
        new VaultError(
          ErrorCode.INTERNAL_ERROR,
          "MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
          { errno: "ENOBUFS" },
        ),
      );
      releaseListen(mockRestServer);
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(createEgressProxy).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
        [
          "Error: [INTERNAL_ERROR] MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
        ],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "http", port: 3001, trigger: "listener_failed" })],
        [expect.objectContaining({ transport: "rest", port: 3000, trigger: "listener_failed" })],
      ]);
      expect(mockMcpHttpServer.close).toHaveBeenCalledTimes(1);
      expect(mockRestServer.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    });

    it("the MCP listener's onListenerError during the REST listener's teardown, after its first stop row, is ignored: the first failure's line alone, each stop row once, one destroy, exit 1 from the teardown", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const { startMcpHttpServer } = await import("@harpoc/mcp-server");
      const watched = watchUnhandled();
      try {
        await run(["--session", "memory", "--mcp-http", "--rest", "--proxy"]);
        const restCallback = vi.mocked(startServer).mock.calls[0]?.[0].onListenerError;
        const mcpCallback = vi.mocked(startMcpHttpServer).mock.calls[0]?.[0].onListenerError;
        expect(restCallback).toBeTypeOf("function");
        expect(mcpCallback).toBeTypeOf("function");
        restCallback?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(1);
        mcpCallback?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (EMFILE)",
            { errno: "EMFILE" },
          ),
        );
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
        await new Promise<void>((resolve) => setImmediate(resolve));

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(watched.rejections).toEqual([new Error("process.exit")]);
        expect(watched.exceptions.length).toBe(0);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
          ["[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)"],
          ["Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)"],
        ]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [expect.objectContaining({ transport: "http", trigger: "listener_failed" })],
          [expect.objectContaining({ transport: "rest", trigger: "listener_failed" })],
          [expect.objectContaining({ transport: "proxy", trigger: "listener_failed" })],
        ]);
        expect(mockMcpHttpServer.close).toHaveBeenCalledTimes(1);
        expect(mockRestServer.close).toHaveBeenCalledTimes(1);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      } finally {
        watched.stop();
      }
    });

    it("SIGTERM during the teardown of the proxy listener's onListenerError, after its first stop row, is ignored: the rest and proxy rows listener_failed, the proxy's line alone, one destroy, exit 1 only", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      const onSpy = vi.spyOn(process, "on");
      const watched = watchUnhandled();
      try {
        await run(["--session", "memory", "--rest", "--proxy"]);
        const onListenerError = vi.mocked(createEgressProxy).mock.calls[0]?.[0].onListenerError;
        expect(onListenerError).toBeTypeOf("function");
        onListenerError?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "Egress proxy: the listener on 127.0.0.1:3128 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(1);
        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
        await new Promise<void>((resolve) => setImmediate(resolve));

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(watched.rejections).toEqual([new Error("process.exit")]);
        expect(watched.exceptions.length).toBe(0);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)"],
          ["Error: [INTERNAL_ERROR] Egress proxy: the listener on 127.0.0.1:3128 failed (ENOBUFS)"],
        ]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [expect.objectContaining({ transport: "rest", port: 3000, trigger: "listener_failed" })],
          [expect.objectContaining({ transport: "proxy", port: 3128, trigger: "listener_failed" })],
        ]);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      } finally {
        watched.stop();
        onSpy.mockRestore();
      }
    });

    describe("--proxy-trust-socket", () => {
      const SPEC = "agent=agent1,secrets=api-key";
      const PROXY_LINE =
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 2 consumer sockets (<consumer>/proxy.sock)";

      afterEach(() => {
        vi.mocked(assertRuntimeDir).mockReset();
        vi.mocked(consumerSocketPaths).mockReset();
      });

      /**
       * The ladder of the runtime and consumer directories stubbed for one start, so a row runs on
       * every platform (the real ladder's rows are the POSIX rows above and runtime-dir.test.ts's):
       * the runtime directory passes and `proxy.sock` is listed for each consumer, by name.
       */
      function stubConsumers(...names: string[]): void {
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        vi.mocked(consumerSocketPaths).mockImplementation((_runtimeDir, socketName) =>
          names.map((name) => join(dir, name, socketName)),
        );
      }

      function start(...specs: string[]): Promise<void> {
        return run([
          "--session",
          "memory",
          "--proxy",
          "--runtime-dir",
          dir,
          ...specs.flatMap((spec) => ["--proxy-trust-socket", spec]),
        ]);
      }

      it("serves <consumer>/proxy-trusted.sock for its spec after every proxy.sock: listenTrustedSocket once with the path, the consumer and the patterns, matched before the vault opens; the start line counts it", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        stubConsumers("agent1", "agent2");

        await start(SPEC);

        expect(vi.mocked(trustedProxySockets).mock.calls).toEqual([
          [
            { path: dir, source: "--runtime-dir" },
            [join(dir, "agent1", "proxy.sock"), join(dir, "agent2", "proxy.sock")],
            [{ agent: "agent1", secrets: ["api-key"] }],
          ],
        ]);
        const [matched] = vi.mocked(trustedProxySockets).mock.invocationCallOrder;
        const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
        expect(matched as number).toBeLessThan(loaded as number);
        expect(mockEgressProxy.listenTrustedSocket.mock.calls).toEqual([
          [join(dir, "agent1", "proxy-trusted.sock"), "agent1", ["api-key"]],
        ]);
        const sockets = mockEgressProxy.listenSocket.mock.invocationCallOrder;
        const [trusted] = mockEgressProxy.listenTrustedSocket.mock.invocationCallOrder;
        expect(sockets).toHaveLength(2);
        expect(sockets[1] as number).toBeLessThan(trusted as number);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [`${PROXY_LINE} and 1 trusted socket (<consumer>/proxy-trusted.sock)`],
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("two specs serve two trusted sockets in the specs' order; the plural line", async () => {
        stubConsumers("agent1", "agent2");

        await start("agent=agent2,secrets=db-*+api-*", SPEC);

        expect(mockEgressProxy.listenTrustedSocket.mock.calls).toEqual([
          [join(dir, "agent2", "proxy-trusted.sock"), "agent2", ["db-*", "api-*"]],
          [join(dir, "agent1", "proxy-trusted.sock"), "agent1", ["api-key"]],
        ]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [`${PROXY_LINE} and 2 trusted sockets (<consumer>/proxy-trusted.sock)`],
        ]);
      });

      // Model B opt-in flag by flag: without the option nothing changes.
      it("without the option no trusted socket: listenTrustedSocket not called, no directory matched, the start line unchanged", async () => {
        stubConsumers("agent1", "agent2");

        await start();

        expect(mockEgressProxy.listenSocket).toHaveBeenCalledTimes(2);
        expect(mockEgressProxy.listenTrustedSocket).toHaveBeenCalledTimes(0);
        expect(trustedProxySockets).toHaveBeenCalledTimes(0);
        expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION], [PROXY_LINE]]);
      });

      it.each([
        {
          label: "without --proxy",
          platform: "linux" as const,
          argv: (): string[] => ["--session", "memory", "--rest", "--proxy-trust-socket", SPEC],
          line: "Error: [INVALID_INPUT] --proxy-trust-socket requires --proxy",
        },
        {
          label: "without a runtime directory",
          platform: "linux" as const,
          argv: (): string[] => ["--session", "memory", "--proxy", "--proxy-trust-socket", SPEC],
          line: "Error: [INVALID_INPUT] --proxy-trust-socket requires --runtime-dir (or systemd's $RUNTIME_DIRECTORY): the trusted socket is <consumer>/proxy-trusted.sock",
        },
        {
          label: "on Windows (the platform stubbed), a runtime directory given",
          platform: "win32" as const,
          argv: (): string[] => [
            "--session",
            "memory",
            "--proxy",
            "--runtime-dir",
            dir,
            "--proxy-trust-socket",
            SPEC,
          ],
          line: "Error: [INVALID_INPUT] --proxy-trust-socket: not supported on Windows (the egress proxy serves no Unix socket there)",
        },
      ])(
        "refuses the option $label INVALID_INPUT before the directory is read and the vault opens",
        async ({ platform, argv, line }) => {
          const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
          const { createEgressProxy } = await import("@harpoc/egress-proxy");
          vi.stubEnv("RUNTIME_DIRECTORY", undefined);
          stubPlatform(platform);

          await expect(run(argv())).rejects.toThrow("process.exit");
          expect(spies.exitSpy).toHaveBeenCalledWith(1);
          expect(spies.errorSpy.mock.calls).toEqual([[line]]);
          expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
          expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
          expect(createEgressProxy).toHaveBeenCalledTimes(0);
        },
      );

      it("a spec the parser refuses is reported before the directory is read and the vault opens", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(start("agent=agent1,secrets=")).rejects.toThrow("process.exit");
        expect(spies.exitSpy).toHaveBeenCalledWith(1);
        expect(spies.errorSpy.mock.calls).toEqual([
          ["Error: [INVALID_INPUT] --proxy-trust-socket: secrets is empty"],
        ]);
        expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      });

      it.each(["Agent1", "agent3"])(
        "refuses agent %s, no consumer directory of that exact name beside agent1, before the vault opens",
        async (agent) => {
          const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
          const { createEgressProxy } = await import("@harpoc/egress-proxy");
          stubConsumers("agent1");

          await expect(start(`agent=${agent},secrets=api-key`)).rejects.toThrow("process.exit");
          expect(spies.exitSpy).toHaveBeenCalledWith(1);
          expect(spies.errorSpy.mock.calls).toEqual([
            [
              `Error: [INVALID_INPUT] --proxy-trust-socket: agent "${agent}" has no consumer directory under ${dir}`,
            ],
          ]);
          expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
          expect(createEgressProxy).toHaveBeenCalledTimes(0);
        },
      );

      it("SIGTERM: the proxy's row, then one tokenless server.stop row naming the consumer of each trusted socket, before the proxy's close(); destroy last", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        stubConsumers("agent1", "agent2");

        await start(SPEC);
        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "proxy",
              tokenless: false,
              port: 3128,
              uptimeMs: expect.any(Number),
              trigger: "SIGTERM",
            },
          ],
          [
            {
              transport: "proxy",
              tokenless: true,
              consumer: "agent1",
              uptimeMs: expect.any(Number),
              trigger: "SIGTERM",
            },
          ],
        ]);
        const [, trustedRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
        const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(trustedRow as number).toBeLessThan(close);
        expect(close).toBeLessThan(destroy);

        onSpy.mockRestore();
      });

      it("a trusted socket refused after the first: the proxy's and the first trusted socket's start_failed rows before the close, none for the refused one; the refusal alone, exit 1", async () => {
        stubConsumers("agent1", "agent2");
        const refused = join(dir, "agent2", "proxy-trusted.sock");
        mockEgressProxy.listenTrustedSocket
          .mockResolvedValueOnce(undefined)
          .mockRejectedValueOnce(
            VaultError.invalidInput(`Egress proxy socket: ${refused} exists and is not a socket`),
          );

        await expect(start(SPEC, "agent=agent2,secrets=db-*")).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [`Error: [INVALID_INPUT] Egress proxy socket: ${refused} exists and is not a socket`],
        ]);
        expect(mockEgressProxy.listenTrustedSocket).toHaveBeenCalledTimes(2);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "proxy",
              tokenless: false,
              port: 3128,
              uptimeMs: expect.any(Number),
              trigger: "start_failed",
            },
          ],
          [
            {
              transport: "proxy",
              tokenless: true,
              consumer: "agent1",
              uptimeMs: expect.any(Number),
              trigger: "start_failed",
            },
          ],
        ]);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
        const [, trustedRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
        const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(trustedRow as number).toBeLessThan(close);
        expect(close).toBeLessThan(destroy);
      });

      it("a trusted socket's start still pending at the stop's cap gets no row: at 20 000 ms the proxy's row alone, its one close, destroy, exit 0", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        stubConsumers("agent1");
        mockEgressProxy.listenTrustedSocket.mockReturnValueOnce(new Promise<void>(() => undefined));

        void start(SPEC);
        await vi.waitFor(() =>
          expect(mockEgressProxy.listenTrustedSocket).toHaveBeenCalledTimes(1),
        );
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        try {
          const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
          (sigtermCall?.[1] as () => void)();
          await vi.advanceTimersByTimeAsync(19_999);
          expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
          await vi.advanceTimersByTimeAsync(1);

          expect(spies.exitSpy.mock.calls).toEqual([[0]]);
          expect(mockEngine.auditServerStop.mock.calls).toEqual([
            [
              {
                transport: "proxy",
                tokenless: false,
                port: 3128,
                uptimeMs: expect.any(Number),
                trigger: "SIGTERM",
              },
            ],
          ]);
          expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
          const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
          const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
          const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
          expect(row).toBeLessThan(close);
          expect(close).toBeLessThan(destroy);
        } finally {
          vi.useRealTimers();
          onSpy.mockRestore();
        }
      });

      it("SIGTERM while a trusted socket's start is pending waits for it: the proxy's row, then its tokenless row naming the consumer, both before the proxy's one close; destroy last, exit 0", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        stubConsumers("agent1");
        let release: () => void = () => undefined;
        mockEgressProxy.listenTrustedSocket.mockReturnValueOnce(
          new Promise<void>((resolve) => {
            release = resolve;
          }),
        );

        const started = start(SPEC);
        await vi.waitFor(() =>
          expect(mockEgressProxy.listenTrustedSocket).toHaveBeenCalledTimes(1),
        );
        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(0);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);

        release();
        await started;
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

        expect(spies.exitSpy.mock.calls).toEqual([[0]]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "proxy",
              tokenless: false,
              port: 3128,
              uptimeMs: expect.any(Number),
              trigger: "SIGTERM",
            },
          ],
          [
            {
              transport: "proxy",
              tokenless: true,
              consumer: "agent1",
              uptimeMs: expect.any(Number),
              trigger: "SIGTERM",
            },
          ],
        ]);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
        const [, trustedRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
        const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(trustedRow as number).toBeLessThan(close);
        expect(close).toBeLessThan(destroy);

        onSpy.mockRestore();
      });
    });

    describe("--proxy-trust-uid", () => {
      const SPEC = "agent=agent1,uid=1001,secrets=api-key";
      const SECOND = "agent=agent2,uid=1002,secrets=db-*";
      const PROXY_LINE =
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)";
      const EUID = Object.getOwnPropertyDescriptor(process, "geteuid");

      /**
       * What the host says of a uid, as server.ts reads it, so a row runs on every platform: the
       * daemon's effective uid (999 unless named), `/proc/sys/kernel/overflowuid` and `/etc/subuid`
       * (missing where no text is given), `/proc/net/tcp` and `/proc/net/tcp6`, readable unless
       * `table` and `table6` name the errno code their open fails with.
       */
      function stubHost(
        host: {
          euid?: number;
          overflow?: string;
          subuid?: string;
          table?: string;
          table6?: string;
        } = {},
      ): void {
        Object.defineProperty(process, "geteuid", {
          value: () => host.euid ?? 999,
          configurable: true,
        });
        const files = new Map([
          ["/proc/sys/kernel/overflowuid", host.overflow],
          ["/etc/subuid", host.subuid],
        ]);
        (
          vi.mocked(readFile) as unknown as Mock<(path: unknown) => Promise<string>>
        ).mockImplementation(async (path) => {
          const text = files.get(path as string);
          if (text === undefined) throw Object.assign(new Error(MARKER), { code: "ENOENT" });
          return text;
        });
        (
          vi.mocked(open) as unknown as Mock<(path: unknown) => Promise<FileHandle>>
        ).mockImplementation(async (path) => {
          const code = path === "/proc/net/tcp6" ? host.table6 : host.table;
          if (code !== undefined) throw Object.assign(new Error(MARKER), { code });
          return {
            read: async () => ({ bytesRead: 1, buffer: Buffer.alloc(1) }),
            close: async () => undefined,
          } as unknown as FileHandle;
        });
      }

      afterEach(() => {
        vi.mocked(readFile).mockReset();
        vi.mocked(open).mockReset();
        vi.mocked(assertRuntimeDir).mockReset();
        vi.mocked(consumerSocketPaths).mockReset();
        if (EUID === undefined) Reflect.deleteProperty(process, "geteuid");
        else Object.defineProperty(process, "geteuid", EUID);
      });

      function start(...specs: string[]): Promise<void> {
        return run([
          "--session",
          "memory",
          "--proxy",
          ...specs.flatMap((spec) => ["--proxy-trust-uid", spec]),
        ]);
      }

      /** A start refused before the vault opens and the proxy is created: its line alone, exit 1. */
      async function refusedBeforeTheVault(argv: string[], line: string): Promise<void> {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[line]]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(createEgressProxy).toHaveBeenCalledTimes(0);
      }

      it("trusts the spec's uid after listenTcp: trustPeerUid once with the uid, the consumer and the patterns, the host read before the vault opens; the start line names the consumer", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        stubHost();

        await start(SPEC);

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[1001, "agent1", ["api-key"]]]);
        const [listened] = mockEgressProxy.listenTcp.mock.invocationCallOrder;
        const [trusted] = mockEgressProxy.trustPeerUid.mock.invocationCallOrder;
        expect(listened as number).toBeLessThan(trusted as number);
        expect(
          vi
            .mocked(readFile)
            .mock.calls.map(([path]) => path)
            .sort(),
        ).toEqual(["/etc/subuid", "/proc/sys/kernel/overflowuid"]);
        expect(vi.mocked(open).mock.calls.map(([path]) => path)).toEqual([
          "/proc/net/tcp",
          "/proc/net/tcp6",
        ]);
        const opened = vi.mocked(open).mock.invocationCallOrder.at(-1);
        const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
        expect(opened as number).toBeLessThan(loaded as number);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [`${PROXY_LINE} and 1 trusted uid (agent1)`],
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("two specs: trustPeerUid per spec in the specs' order; the plural clause names both consumers, after the trusted sockets' clause", async () => {
        stubHost();
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        vi.mocked(consumerSocketPaths).mockImplementation((_runtimeDir, socketName) => [
          join(dir, "agent1", socketName),
        ]);

        await run([
          "--session",
          "memory",
          "--proxy",
          "--runtime-dir",
          dir,
          "--proxy-trust-socket",
          "agent=agent1,secrets=api-key",
          "--proxy-trust-uid",
          SECOND,
          "--proxy-trust-uid",
          SPEC,
        ]);

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([
          [1002, "agent2", ["db-*"]],
          [1001, "agent1", ["api-key"]],
        ]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [
            "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 1 consumer socket (<consumer>/proxy.sock) and 1 trusted socket (<consumer>/proxy-trusted.sock) and 2 trusted uids (agent2, agent1)",
          ],
        ]);
      });

      it("beside a blind-tunnel spec and the Harpoc CA the start line names the trusted uid, then the blind tunnels, then CONNECT", async () => {
        stubHost();
        mockEngine.loadProxyCa.mockResolvedValue({
          certPem:
            "-----BEGIN CERTIFICATE-----\nMIIBfixtureINTERMEDIATE\n-----END CERTIFICATE-----\n",
          keyPem: Buffer.from("fixture key bytes", "utf8"),
          rootPem: "-----BEGIN CERTIFICATE-----\nMIIBfixtureROOT\n-----END CERTIFICATE-----\n",
          hosts: ["api.github.com"],
          unconstrained: false,
          keyAlgorithm: "ML-DSA-65",
          notAfter: Date.UTC(2036, 10, 6, 10, 33, 14),
          fingerprint256:
            "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
        });
        try {
          await run([
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            SPEC,
            "--proxy-pass-connect",
            "agent=agent2,hosts=*",
          ]);
        } finally {
          mockEngine.loadProxyCa.mockReset();
          mockEngine.loadProxyCa.mockResolvedValue(null);
        }

        expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
          `${PROXY_LINE} and 1 trusted uid (agent1) and blind tunnels for 1 agent (agent2) — CONNECT for 1 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…)`,
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("without --proxy is refused INVALID_INPUT before the host is read and the vault opens", async () => {
        stubHost();

        await refusedBeforeTheVault(
          ["--rest", "--proxy-trust-uid", SPEC],
          "Error: [INVALID_INPUT] --proxy-trust-uid requires --proxy",
        );
        expect(readFile).toHaveBeenCalledTimes(0);
        expect(open).toHaveBeenCalledTimes(0);
      });

      it.each(["darwin", "win32"] as const)(
        "on %s (the platform stubbed) is refused INVALID_INPUT before the host is read and the vault opens",
        async (platform) => {
          stubHost();
          vi.stubEnv("RUNTIME_DIRECTORY", undefined);
          stubPlatform(platform);

          await refusedBeforeTheVault(
            ["--session", "memory", "--proxy", "--proxy-trust-uid", SPEC],
            `Error: [INVALID_INPUT] --proxy-trust-uid: not supported on ${platform} (the peer's uid is read from Linux's /proc/net/tcp)`,
          );
          expect(readFile).toHaveBeenCalledTimes(0);
          expect(open).toHaveBeenCalledTimes(0);
        },
      );

      it.each([
        { code: "EACCES", named: "EACCES" },
        { code: "ENOENT", named: "ENOENT" },
        { code: "EFOREIGN", named: "unknown error" },
      ])(
        "a /proc/net/tcp whose open fails $code is refused INVALID_INPUT naming $named alone, before the vault opens",
        async ({ code, named }) => {
          stubHost({ table: code });

          await refusedBeforeTheVault(
            ["--session", "memory", "--proxy", "--proxy-trust-uid", SPEC],
            `Error: [INVALID_INPUT] --proxy-trust-uid: /proc/net/tcp cannot be read (${named})`,
          );
          expect(vi.mocked(open).mock.calls.map(([path]) => path)).toEqual(["/proc/net/tcp"]);
        },
      );

      it("a /proc/net/tcp6 whose open fails EACCES is refused INVALID_INPUT naming it, before the vault opens; a missing one (ENOENT) starts", async () => {
        stubHost({ table6: "EACCES" });
        await refusedBeforeTheVault(
          ["--session", "memory", "--proxy", "--proxy-trust-uid", SPEC],
          "Error: [INVALID_INPUT] --proxy-trust-uid: /proc/net/tcp6 cannot be read (EACCES)",
        );

        stubHost({ table6: "ENOENT" });
        await start(SPEC);
        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[1001, "agent1", ["api-key"]]]);
      });

      it("refuses the daemon's own uid, as geteuid names it, before the vault opens", async () => {
        stubHost({ euid: 1001 });

        await refusedBeforeTheVault(
          ["--session", "memory", "--proxy", "--proxy-trust-uid", SPEC],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 1001 is the daemon's own",
        );
      });

      it("a missing overflowuid reads as 65534: uid 65534 refused as the kernel's overflow uid", async () => {
        stubHost();

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=65534,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 65534 is the kernel's overflow uid",
        );
      });

      it("the overflow uid the file names is refused", async () => {
        stubHost({ overflow: "65533\n" });

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=65533,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 65533 is the kernel's overflow uid",
        );
      });

      it("beside an overflowuid of 65533, uid 65534 is served", async () => {
        stubHost({ overflow: "65533\n" });

        await start("agent=agent1,uid=65534,secrets=a");

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[65534, "agent1", ["a"]]]);
      });

      it("a missing /etc/subuid is no refusal: a uid of a usual subordinate range is served", async () => {
        stubHost();

        await start("agent=agent1,uid=100000,secrets=a");

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[100000, "agent1", ["a"]]]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it.each([100000, 231071])(
        "refuses uid %i, inside a range /etc/subuid assigns, before the vault opens",
        async (uid) => {
          stubHost({ subuid: "dev:100000:65536\nharpoc:165536:65536\n" });

          await refusedBeforeTheVault(
            [
              "--session",
              "memory",
              "--proxy",
              "--proxy-trust-uid",
              `agent=agent1,uid=${String(uid)},secrets=a`,
            ],
            `Error: [INVALID_INPUT] --proxy-trust-uid: uid ${String(uid)} lies in a subordinate range of /etc/subuid`,
          );
        },
      );

      it("serves the uid one past the last range of /etc/subuid", async () => {
        stubHost({ subuid: "dev:100000:65536\nharpoc:165536:65536\n" });

        await start("agent=agent1,uid=231072,secrets=a");

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[231072, "agent1", ["a"]]]);
      });

      it("an /etc/subuid line that does not read as <name>:<start>:<count> refuses INVALID_INPUT naming its number, never its text, before the vault opens", async () => {
        stubHost({ subuid: "dev:100000:65536\ngarbage\nharpoc:165536:65536\n" });

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=231072,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: /etc/subuid holds a line that cannot be read (line 2)",
        );
      });

      it("a blank line and the last line feed of /etc/subuid are no unreadable line: the uid past both ranges is served", async () => {
        stubHost({ subuid: "dev:100000:65536\n\n  \nharpoc:165536:65536\n" });

        await start("agent=agent1,uid=231072,secrets=a");

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[231072, "agent1", ["a"]]]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it.each([
        {
          line: "# subordinate ids",
          subuid: "dev:100000:65536\n# subordinate ids\nharpoc:165536:65536\n",
        },
        { line: "#text", subuid: "dev:100000:65536\n#text\nharpoc:165536:65536\n" },
        {
          line: "# BEGIN ANSIBLE MANAGED BLOCK",
          subuid: "dev:100000:65536\n# BEGIN ANSIBLE MANAGED BLOCK\nharpoc:165536:65536\n",
        },
        { line: "#a:b", subuid: "dev:100000:65536\n#a:b\nharpoc:165536:65536\n" },
        { line: "#a::c", subuid: "dev:100000:65536\n#a::c\nharpoc:165536:65536\n" },
        { line: "#::", subuid: "dev:100000:65536\n#::\nharpoc:165536:65536\n" },
        { line: "# text after a tab", subuid: "dev:100000:65536\n\t# text\nharpoc:165536:65536\n" },
        {
          line: "# text, a CR at every line end",
          subuid: "dev:100000:65536\r\n# text\r\nharpoc:165536:65536\r\n",
        },
        {
          line: "# text, last, without a line feed",
          subuid: "dev:100000:65536\nharpoc:165536:65536\n# text",
        },
      ])(
        "an /etc/subuid line led by # that holds fewer than three fields or an empty one among its first three is skipped ($line): the uid past both ranges is served",
        async ({ subuid }) => {
          stubHost({ subuid });

          let thrown: unknown;
          try {
            await start("agent=agent1,uid=231072,secrets=a");
          } catch (err) {
            thrown = err;
          }

          expect(spies.errorSpy.mock.calls).toEqual([
            [BUILD_LINE],
            [MEMORY_SESSION],
            [`${PROXY_LINE} and 1 trusted uid (agent1)`],
          ]);
          expect(thrown).toBeUndefined();
          expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[231072, "agent1", ["a"]]]);
        },
      );

      it("the range after a skipped # line of /etc/subuid is read: a uid in it refused", async () => {
        stubHost({ subuid: "dev:100000:65536\n# text\nharpoc:165536:65536\n" });

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=231071,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 231071 lies in a subordinate range of /etc/subuid",
        );
      });

      it("an /etc/subuid line #alice:100000:65536 is a range: uid 100000 refused as one in a range of /etc/subuid", async () => {
        stubHost({ subuid: "dev:165536:65536\n#alice:100000:65536\nharpoc:231072:65536\n" });

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=100000,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 100000 lies in a subordinate range of /etc/subuid",
        );
      });

      it.each(["#x:0x186a0:65536", "#a:b:c", "#alice:100000:65536:x"])(
        "an /etc/subuid line %s, led by # with three fields or more and none of its first three empty, is judged as any line: refused INVALID_INPUT naming line 2, before the vault opens",
        async (line) => {
          stubHost({ subuid: `dev:100000:65536\n${line}\nharpoc:165536:65536\n` });

          await refusedBeforeTheVault(
            [
              "--session",
              "memory",
              "--proxy",
              "--proxy-trust-uid",
              "agent=agent1,uid=231072,secrets=a",
            ],
            "Error: [INVALID_INPUT] --proxy-trust-uid: /etc/subuid holds a line that cannot be read (line 2)",
          );
        },
      );

      it.each([
        "alice:0100000:65536",
        "alice:00:65536",
        "alice:100000:0200000",
        "alice:100000:00",
        "#alice:0100000:65536",
      ])(
        "an /etc/subuid line %s, a start or a count that begins with 0 and has more digits, which shadow reads in octal, refuses INVALID_INPUT naming line 2, before the vault opens",
        async (line) => {
          stubHost({ subuid: `dev:165536:65536\n${line}\nharpoc:231072:65536\n` });

          await refusedBeforeTheVault(
            [
              "--session",
              "memory",
              "--proxy",
              "--proxy-trust-uid",
              "agent=agent1,uid=40000,secrets=a",
            ],
            "Error: [INVALID_INPUT] --proxy-trust-uid: /etc/subuid holds a line that cannot be read (line 2)",
          );
        },
      );

      it("an /etc/subuid start of 0 alone is read as 0: uid 40000 inside alice:0:65536 is refused as one in a subordinate range, before the vault opens", async () => {
        stubHost({ subuid: "dev:165536:65536\nalice:0:65536\nharpoc:231072:65536\n" });

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=40000,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 40000 lies in a subordinate range of /etc/subuid",
        );
      });

      it("an /etc/subuid count of 0 alone is read as 0: alice:100000:0 holds no uid, and uid 100000 is served", async () => {
        stubHost({ subuid: "dev:165536:65536\nalice:100000:0\nharpoc:231072:65536\n" });

        await start("agent=agent1,uid=100000,secrets=a");

        expect(mockEgressProxy.trustPeerUid.mock.calls).toEqual([[100000, "agent1", ["a"]]]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("the range after a blank line of /etc/subuid is read: a uid in it refused", async () => {
        stubHost({ subuid: "dev:100000:65536\n\nharpoc:165536:65536\n" });

        await refusedBeforeTheVault(
          [
            "--session",
            "memory",
            "--proxy",
            "--proxy-trust-uid",
            "agent=agent1,uid=231071,secrets=a",
          ],
          "Error: [INVALID_INPUT] --proxy-trust-uid: uid 231071 lies in a subordinate range of /etc/subuid",
        );
      });

      it.each([
        { code: "EACCES", named: "EACCES" },
        { code: "EFOREIGN", named: "unknown error" },
      ])(
        "an /etc/subuid whose read fails $code is refused INVALID_INPUT naming $named alone, before the vault opens: its ranges are not known",
        async ({ code, named }) => {
          stubHost();
          (
            vi.mocked(readFile) as unknown as Mock<(path: unknown) => Promise<string>>
          ).mockImplementation(async (path) => {
            throw Object.assign(new Error(MARKER), {
              code: path === "/etc/subuid" ? code : "ENOENT",
            });
          });

          await refusedBeforeTheVault(
            ["--session", "memory", "--proxy", "--proxy-trust-uid", SPEC],
            `Error: [INVALID_INPUT] --proxy-trust-uid: /etc/subuid cannot be read (${named})`,
          );
        },
      );

      it.each([
        {
          specs: ["agent=agent1,uid=007,secrets=api-key"],
          text: 'uid "007" is not a uid (a whole number from 1 to 4294967294)',
        },
        { specs: ["agent=agent1,uid=1001,secrets="], text: "secrets is empty" },
        {
          specs: [SPEC, "agent=agent2,uid=1001,secrets=db-*"],
          text: "uid 1001 is named by two specs (one agent per uid)",
        },
        {
          specs: [SPEC, "agent=agent1,uid=1002,secrets=db-*"],
          text: 'agent "agent1" is named by two specs (one trusted uid per agent)',
        },
      ])(
        "a spec the parser refuses is reported before the vault opens: $text",
        async ({ specs, text }) => {
          stubHost();

          await refusedBeforeTheVault(
            [
              "--session",
              "memory",
              "--proxy",
              ...specs.flatMap((spec) => ["--proxy-trust-uid", spec]),
            ],
            `Error: [INVALID_INPUT] --proxy-trust-uid: ${text}`,
          );
        },
      );

      it("SIGTERM: the proxy's row, then one tokenless server.stop row naming the TCP listener's port, the consumer and the uid of each trusted uid, before the proxy's close(); destroy last", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        stubHost();

        await start(SPEC, SECOND);
        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

        const row = (trusted?: { consumer: string; uid: number }) => ({
          transport: "proxy",
          tokenless: trusted !== undefined,
          port: 3128,
          ...trusted,
          uptimeMs: expect.any(Number),
          trigger: "SIGTERM",
        });
        expect(mockEngine.auditServerStop.mock.calls).toStrictEqual([
          [row()],
          [row({ consumer: "agent1", uid: 1001 })],
          [row({ consumer: "agent2", uid: 1002 })],
        ]);
        const rows = mockEngine.auditServerStop.mock.invocationCallOrder;
        const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
        const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
        expect(rows[2] as number).toBeLessThan(close);
        expect(close).toBeLessThan(destroy);

        onSpy.mockRestore();
      });

      it("a uid the proxy refuses after the first: the proxy's and the first uid's start_failed rows before the close, the first naming its uid, none for the refused one; the refusal alone, exit 1", async () => {
        stubHost();
        mockEgressProxy.trustPeerUid
          .mockImplementationOnce(() => undefined)
          .mockImplementationOnce(() => {
            throw VaultError.invalidInput("Egress proxy: the proxy is closed: uid 1002");
          });

        await expect(start(SPEC, SECOND)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["Error: [INVALID_INPUT] Egress proxy: the proxy is closed: uid 1002"],
        ]);
        expect(mockEgressProxy.trustPeerUid).toHaveBeenCalledTimes(2);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "proxy",
              tokenless: false,
              port: 3128,
              uptimeMs: expect.any(Number),
              trigger: "start_failed",
            },
          ],
          [
            {
              transport: "proxy",
              tokenless: true,
              port: 3128,
              consumer: "agent1",
              uid: 1001,
              uptimeMs: expect.any(Number),
              trigger: "start_failed",
            },
          ],
        ]);
        const [, uidRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
        const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
        expect(uidRow as number).toBeLessThan(close);
        expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      });
    });

    describe("--proxy-pass-connect", () => {
      it("hands the proxy every spec's agent, entries and limits as passConnect, in the specs' order; the start line names both agents' blind tunnels", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await run([
          "--session",
          "memory",
          "--proxy",
          "--proxy-pass-connect",
          "agent=agent1,hosts=api.example.com+*.example.org:8443,tunnels=128,rate=600",
          "--proxy-pass-connect",
          "agent=agent2,hosts=*",
        ]);

        expect(vi.mocked(createEgressProxy).mock.calls).toStrictEqual([
          [
            {
              engine: mockEngine,
              onListenerError: expect.any(Function),
              onError: expect.any(Function),
              passConnect: [
                {
                  agent: "agent1",
                  entries: [
                    { host: "api.example.com", port: 443 },
                    { host: "*.example.org", port: 8443 },
                  ],
                  tunnels: 128,
                  rate: 600,
                },
                { agent: "agent2", entries: [{ host: "*", port: 443 }] },
              ],
            },
          ],
        ]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [
            "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir) and blind tunnels for 2 agents (agent1, agent2)",
          ],
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("the option's help gives the spec's grammar with its two limits", () => {
        expect(startOption("--proxy-pass-connect")?.description).toContain(
          "agent=<name>,hosts=<entry>[+<entry>…][,deny=<entry>[+<entry>…]][,tunnels=<n>][,rate=<n>][,pq=require]",
        );
      });

      it("the option's help says what pq=require refuses and that no blind tunnel is judged", () => {
        expect(startOption("--proxy-pass-connect")?.description).toContain(
          "pq=require refuses each of its requests without a placeholder whose host does not agree to a post-quantum key exchange on TLS 1.3; its blind tunnels are not judged",
        );
      });

      it("the option's help says a host one of the agent's proxied secrets is allowed for is never carried blind", () => {
        expect(startOption("--proxy-pass-connect")?.description).toContain(
          "never to a host one of the agent's proxied secrets is allowed for",
        );
      });

      it("hands the proxy a spec's deny as parsed, beside its entries", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await run([
          "--session",
          "memory",
          "--proxy",
          "--proxy-pass-connect",
          "agent=agent1,hosts=*,deny=downloads.claude.ai+*.example.org:8443",
        ]);

        expect(vi.mocked(createEgressProxy).mock.calls).toStrictEqual([
          [
            {
              engine: mockEngine,
              onListenerError: expect.any(Function),
              onError: expect.any(Function),
              passConnect: [
                {
                  agent: "agent1",
                  entries: [{ host: "*", port: 443 }],
                  deny: [{ host: "downloads.claude.ai" }, { host: "*.example.org", port: 8443 }],
                },
              ],
            },
          ],
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("hands the proxy a spec's pq as parsed, and none for a spec without the key", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await run([
          "--session",
          "memory",
          "--proxy",
          "--proxy-pass-connect",
          "agent=agent1,hosts=*,pq=require",
          "--proxy-pass-connect",
          "agent=agent2,hosts=*",
        ]);

        expect(vi.mocked(createEgressProxy).mock.calls).toStrictEqual([
          [
            {
              engine: mockEngine,
              onListenerError: expect.any(Function),
              onError: expect.any(Function),
              passConnect: [
                { agent: "agent1", entries: [{ host: "*", port: 443 }], pq: "require" },
                { agent: "agent2", entries: [{ host: "*", port: 443 }] },
              ],
            },
          ],
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("one spec: the start line names its agent's blind tunnels in the singular", async () => {
        await run([
          "--session",
          "memory",
          "--proxy",
          "--proxy-pass-connect",
          "agent=agent1,hosts=*",
        ]);

        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [
            "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir) and blind tunnels for 1 agent (agent1)",
          ],
        ]);
      });

      it.each([
        {
          label: "without --proxy",
          argv: ["--rest", "--proxy-pass-connect", "agent=agent1,hosts=*"],
          line: "--proxy-pass-connect requires --proxy",
        },
        {
          label: "an entry the proxy's grammar refuses",
          argv: ["--session", "memory", "--proxy", "--proxy-pass-connect", "agent=a,hosts=b:0"],
          line: '--proxy-pass-connect: hosts: "b:0" is not a host entry (a name, an address, *.<suffix> or *, with an optional :<port>)',
        },
        {
          label: "an empty hosts",
          argv: ["--session", "memory", "--proxy", "--proxy-pass-connect", "agent=a,hosts="],
          line: "--proxy-pass-connect: hosts is empty",
        },
        {
          label: "two specs for one agent",
          argv: [
            "--session",
            "memory",
            "--proxy",
            "--proxy-pass-connect",
            "agent=a,hosts=b.example",
            "--proxy-pass-connect",
            "agent=a,hosts=c.example",
          ],
          line: '--proxy-pass-connect: agent "a" is named by two specs (one host list per agent)',
        },
        {
          label: "tunnels past its bound",
          argv: [
            "--session",
            "memory",
            "--proxy",
            "--proxy-pass-connect",
            "agent=a,hosts=*,tunnels=257",
          ],
          line: '--proxy-pass-connect: tunnels "257" is not a number of tunnels (a whole number from 1 to 256)',
        },
        {
          label: "a rate of 0",
          argv: [
            "--session",
            "memory",
            "--proxy",
            "--proxy-pass-connect",
            "agent=a,hosts=*,rate=0",
          ],
          line: '--proxy-pass-connect: rate "0" is not a rate (a whole number from 1 to 1200 a minute)',
        },
        {
          label: "a pq that is not require",
          argv: [
            "--session",
            "memory",
            "--proxy",
            "--proxy-pass-connect",
            "agent=a,hosts=*,pq=yes",
          ],
          line: '--proxy-pass-connect: pq "yes" is not a key-exchange requirement (its one value is require)',
        },
      ])("refuses $label INVALID_INPUT before the vault opens", async ({ argv, line }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${line}`]]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(createEgressProxy).toHaveBeenCalledTimes(0);
      });
    });

    describe("--proxy-head-timeout and --proxy-idle-timeout", () => {
      const HANDED = {
        engine: mockEngine,
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
      };

      it("--proxy-head-timeout 600 --proxy-idle-timeout 300 hand the proxy both limits in milliseconds", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await run([
          "--session",
          "memory",
          "--proxy",
          "--proxy-head-timeout",
          "600",
          "--proxy-idle-timeout",
          "300",
        ]);

        expect(createEgressProxy).toHaveBeenCalledWith({
          ...HANDED,
          timeoutMs: 600_000,
          bodyIdleTimeoutMs: 300_000,
        });
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it.each(["--proxy-head-timeout", "--proxy-idle-timeout"])(
        "%s's help gives its default from DEFAULT_HTTP_TIMEOUT_MS, in seconds",
        (flag) => {
          expect(startOption(flag)?.description).toContain(
            `default ${DEFAULT_HTTP_TIMEOUT_MS / 1_000};`,
          );
        },
      );

      it.each([
        { flag: "--proxy-head-timeout", value: "600", key: "timeoutMs", ms: 600_000 },
        { flag: "--proxy-head-timeout", value: "1", key: "timeoutMs", ms: 1_000 },
        { flag: "--proxy-head-timeout", value: "3600", key: "timeoutMs", ms: 3_600_000 },
        { flag: "--proxy-idle-timeout", value: "300", key: "bodyIdleTimeoutMs", ms: 300_000 },
        { flag: "--proxy-idle-timeout", value: "1", key: "bodyIdleTimeoutMs", ms: 1_000 },
        { flag: "--proxy-idle-timeout", value: "3600", key: "bodyIdleTimeoutMs", ms: 3_600_000 },
      ])(
        "$flag $value alone is accepted: the proxy gets $key $ms and no other limit",
        async ({ flag, value, key, ms }) => {
          const { createEgressProxy } = await import("@harpoc/egress-proxy");

          await run(["--session", "memory", "--proxy", flag, value]);

          expect(createEgressProxy).toHaveBeenCalledWith({ ...HANDED, [key]: ms });
          expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        },
      );

      const BOUNDS = [
        {
          flag: "--proxy-head-timeout",
          value: "0",
          line: 'Invalid proxy head timeout "0". Must be 1-3600.',
        },
        {
          flag: "--proxy-head-timeout",
          value: "3601",
          line: 'Invalid proxy head timeout "3601". Must be 1-3600.',
        },
        {
          flag: "--proxy-head-timeout",
          value: "30s",
          line: 'Invalid proxy head timeout "30s". Must be 1-3600.',
        },
        {
          flag: "--proxy-head-timeout",
          value: "1.5",
          line: 'Invalid proxy head timeout "1.5". Must be 1-3600.',
        },
        {
          flag: "--proxy-head-timeout",
          value: "",
          line: 'Invalid proxy head timeout "". Must be 1-3600.',
        },
        {
          flag: "--proxy-idle-timeout",
          value: "0",
          line: 'Invalid proxy idle timeout "0". Must be 1-3600.',
        },
        {
          flag: "--proxy-idle-timeout",
          value: "3601",
          line: 'Invalid proxy idle timeout "3601". Must be 1-3600.',
        },
        {
          flag: "--proxy-idle-timeout",
          value: "30s",
          line: 'Invalid proxy idle timeout "30s". Must be 1-3600.',
        },
        {
          flag: "--proxy-idle-timeout",
          value: "1.5",
          line: 'Invalid proxy idle timeout "1.5". Must be 1-3600.',
        },
        {
          flag: "--proxy-idle-timeout",
          value: "",
          line: 'Invalid proxy idle timeout "". Must be 1-3600.',
        },
      ];

      it.each(BOUNDS)(
        "$flag $value beside --proxy is refused INVALID_INPUT naming the range, before the vault opens",
        async ({ flag, value, line }) => {
          const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
          const { createEgressProxy } = await import("@harpoc/egress-proxy");

          await expect(run(["--session", "memory", "--proxy", flag, value])).rejects.toThrow(
            "process.exit",
          );
          expect(spies.exitSpy.mock.calls).toEqual([[1]]);
          expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${line}`]]);
          expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
          expect(createEgressProxy).toHaveBeenCalledTimes(0);
        },
      );

      it.each([
        ...BOUNDS,
        { flag: "--proxy-head-timeout", value: "60" },
        { flag: "--proxy-idle-timeout", value: "60" },
      ])(
        "$flag $value without --proxy is refused INVALID_INPUT: $flag requires --proxy",
        async ({ flag, value }) => {
          const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

          await expect(run(["--rest", flag, value])).rejects.toThrow("process.exit");
          expect(spies.exitSpy.mock.calls).toEqual([[1]]);
          expect(spies.errorSpy.mock.calls).toEqual([
            [`Error: [INVALID_INPUT] ${flag} requires --proxy`],
          ]);
          expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        },
      );
    });
  });

  // ── --proxy with the Harpoc CA ──────────────────────────────────

  describe("--proxy with the Harpoc CA", () => {
    const CERT_PEM =
      "-----BEGIN CERTIFICATE-----\nMIIBfixtureINTERMEDIATE\n-----END CERTIFICATE-----\n";
    const ROOT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBfixtureROOT\n-----END CERTIFICATE-----\n";
    const KEY_PEM =
      "-----BEGIN PRIVATE KEY-----\nMIGHfixturecaKEYbody\n-----END PRIVATE KEY-----\n";
    /** What `loadProxyCa` resolves: a fresh key buffer per start, so the wipe of one is observable. */
    const loaded = (unconstrained = false, keyAlgorithm = "ML-DSA-65") => ({
      certPem: CERT_PEM,
      keyPem: Buffer.from(KEY_PEM, "utf8"),
      rootPem: ROOT_PEM,
      hosts: ["api.github.com", "127.0.0.1"],
      unconstrained,
      keyAlgorithm,
      notAfter: Date.UTC(2036, 10, 6, 10, 33, 14),
      fingerprint256:
        "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
    });
    let dir: string;

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-proxy-ca-"));
      mockEngine.loadProxyCa.mockImplementation(async () => loaded());
    });

    afterEach(() => {
      mockEngine.loadProxyCa.mockReset();
      mockEngine.loadProxyCa.mockResolvedValue(null);
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    function consumer(name: string): string {
      const path = join(dir, name);
      mkdirSync(path);
      chmodSync(path, 0o750);
      return path;
    }

    it("hands the proxy the intermediate, its key bytes and the stored hosts (the ca option); names CONNECT in the line", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");

      await run(["--session", "memory", "--proxy"]);

      expect(mockEngine.loadProxyCa).toHaveBeenCalledTimes(1);
      expect(createEgressProxy).toHaveBeenCalledWith({
        engine: mockEngine,
        ca: {
          certPem: CERT_PEM,
          keyPem: expect.any(Buffer),
          hosts: ["api.github.com", "127.0.0.1"],
        },
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
        onHandshakeFailed: expect.any(Function),
      });
      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] Harpoc CA: no consumer directory, no ca.pem written (harpoc proxy ca export prints the certificate)",
      ]);
      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir) — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…)",
      ]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("with a limit beside the CA the proxy gets both: the ca option and --proxy-head-timeout 600 / --proxy-idle-timeout 300 in milliseconds", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");

      await run([
        "--session",
        "memory",
        "--proxy",
        "--proxy-head-timeout",
        "600",
        "--proxy-idle-timeout",
        "300",
      ]);

      expect(createEgressProxy).toHaveBeenCalledWith({
        engine: mockEngine,
        ca: {
          certPem: CERT_PEM,
          keyPem: expect.any(Buffer),
          hosts: ["api.github.com", "127.0.0.1"],
        },
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
        onHandshakeFailed: expect.any(Function),
        timeoutMs: 600_000,
        bodyIdleTimeoutMs: 300_000,
      });
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("loads the CA after the vault opens and before the first listener (--rest beside it)", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const { startServer } = await import("@harpoc/rest-api");

      await run(["--session", "memory", "--rest", "--proxy", "--proxy-port", "4000"]);

      const opened = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder[0] as number;
      const caLoaded = mockEngine.loadProxyCa.mock.invocationCallOrder[0] as number;
      const rest = vi.mocked(startServer).mock.invocationCallOrder[0] as number;
      expect(opened).toBeLessThan(caLoaded);
      expect(caLoaded).toBeLessThan(rest);
    });

    // The fallback's certificates are unconstrained; the proxy's set is the host list.
    it("an unconstrained CA still bounds CONNECT by its host list; the line names the certificates and their expiry", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      mockEngine.loadProxyCa.mockImplementation(async () => loaded(true));

      await run(["--session", "memory", "--proxy"]);

      expect(vi.mocked(createEgressProxy).mock.calls[0]?.[0]).toMatchObject({
        ca: { hosts: ["api.github.com", "127.0.0.1"] },
      });
      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir) — CONNECT for 2 host(s), certificates unconstrained (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…, until 2036-11-06T10:33:14.000Z)",
      ]);
    });

    it("with a trusted socket the line names the consumer sockets, then the trusted socket, then CONNECT (the ladder stubbed, every platform)", async () => {
      mkdirSync(join(dir, "alice"));
      vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
      vi.mocked(consumerSocketPaths).mockImplementation((_runtimeDir, socketName) => [
        join(dir, "alice", socketName),
      ]);
      try {
        await run([
          "--session",
          "memory",
          "--proxy",
          "--runtime-dir",
          dir,
          "--proxy-trust-socket",
          "agent=alice,secrets=api-key",
        ]);
      } finally {
        vi.mocked(consumerSocketPaths).mockReset();
        vi.mocked(assertRuntimeDir).mockReset();
      }

      expect(mockEgressProxy.listenTrustedSocket.mock.calls).toEqual([
        [join(dir, "alice", "proxy-trusted.sock"), "alice", ["api-key"]],
      ]);
      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 1 consumer socket (<consumer>/proxy.sock) and 1 trusted socket (<consumer>/proxy-trusted.sock) — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…)",
      ]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it.skipIf(process.platform === "win32")(
      "writes the root as <consumer>/ca.pem, 0640, into every consumer directory before the proxy listens (POSIX)",
      async () => {
        consumer("alice");
        consumer("bob");
        const umask = process.umask(0o077);
        try {
          await run(["--session", "memory", "--proxy", "--runtime-dir", dir]);
        } finally {
          process.umask(umask);
        }

        for (const name of ["alice", "bob"]) {
          const path = join(dir, name, "ca.pem");
          expect(readFileSync(path, "utf8")).toBe(ROOT_PEM);
          expect(statSync(path).mode & 0o777).toBe(0o640);
        }
        expect(spies.errorSpy.mock.calls).toContainEqual([
          "[harpoc] Harpoc CA: the certificate written to 2 consumer directories (<consumer>/ca.pem)",
        ]);
      },
    );

    it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
      "a consumer directory the daemon cannot write refuses the start FILE_IO_ERROR naming the file, before the proxy listens (POSIX)",
      async () => {
        const alice = consumer("alice");
        chmodSync(alice, 0o550);
        try {
          await expect(
            run(["--session", "memory", "--proxy", "--runtime-dir", dir]),
          ).rejects.toThrow("process.exit");
        } finally {
          chmodSync(alice, 0o750);
        }

        expect(spies.errorSpy.mock.calls.at(-1)?.[0]).toMatch(
          /^Error: \[FILE_IO_ERROR\] could not write the CA certificate .*ca\.pem \(EACCES\)$/,
        );
        expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(0);
        expect(mockEngine.destroy).toHaveBeenCalled();
      },
    );

    it("an expired CA prints the line and starts intercepting no host (createEgressProxy called without ca; no ca.pem written)", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      const { startServer } = await import("@harpoc/rest-api");
      mockEngine.loadProxyCa.mockRejectedValueOnce(
        VaultError.proxyCaExpired("2026-11-01T00:00:00.000Z"),
      );
      stubPlatform("win32");
      vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
      mkdirSync(join(dir, "alice"));
      vi.mocked(consumerDirs).mockImplementation(() => [
        { consumer: "alice", dir: join(dir, "alice"), sid: "S-1-5-21-1-2-3-1002" },
      ]);
      try {
        await run([
          "--session",
          "memory",
          "--rest",
          "--proxy",
          "--proxy-port",
          "4000",
          "--runtime-dir",
          dir,
        ]);
      } finally {
        vi.mocked(consumerDirs).mockReset();
        vi.mocked(assertRuntimeDir).mockReset();
      }

      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] Harpoc CA expired at 2026-11-01T00:00:00.000Z — no host is intercepted until harpoc proxy ca init --force",
      ]);
      expect(createEgressProxy).toHaveBeenCalledWith({
        engine: mockEngine,
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
      });
      expect(existsSync(join(dir, "alice", "ca.pem"))).toBe(false);
      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] egress proxy listening on http://127.0.0.1:4000 (TCP only: Windows serves no proxy.sock)",
      ]);
      expect(startServer).toHaveBeenCalled();
      expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("an expired CA whose refusal names no instant takes the same path: the line with <unknown>, the daemon started intercepting no host", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      mockEngine.loadProxyCa.mockRejectedValueOnce(
        new VaultError(ErrorCode.CERT_EXPIRED, "Certificate expired"),
      );

      await run(["--session", "memory", "--proxy"]);

      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] Harpoc CA expired at <unknown> — no host is intercepted until harpoc proxy ca init --force",
      ]);
      expect(createEgressProxy).toHaveBeenCalledWith({
        engine: mockEngine,
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
      });
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("an expired CA beside a --proxy-pass-connect spec: the line says blind tunnels stay served and a brokered host is refused; the proxy gets the spec and no ca", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      mockEngine.loadProxyCa.mockRejectedValueOnce(
        VaultError.proxyCaExpired("2026-11-01T00:00:00.000Z"),
      );

      await run(["--session", "memory", "--proxy", "--proxy-pass-connect", "agent=agent1,hosts=*"]);

      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [
          "[harpoc] Harpoc CA expired at 2026-11-01T00:00:00.000Z — no host is intercepted until harpoc proxy ca init --force; blind tunnels stay served, a brokered host is refused",
        ],
        [
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir) and blind tunnels for 1 agent (agent1)",
        ],
      ]);
      expect(createEgressProxy).toHaveBeenCalledWith({
        engine: mockEngine,
        onListenerError: expect.any(Function),
        onError: expect.any(Function),
        passConnect: [{ agent: "agent1", entries: [{ host: "*", port: 443 }] }],
      });
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("zero-fills the key bytes when a listener fails between the CA's load and the proxy's creation", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const material = loaded();
      mockEngine.loadProxyCa.mockImplementation(async () => material);
      vi.mocked(startServer).mockRejectedValueOnce(
        new Error("listen EADDRINUSE: address already in use 127.0.0.1:3000"),
      );

      await expect(
        run(["--session", "memory", "--rest", "--proxy", "--proxy-port", "4000"]),
      ).rejects.toThrow("process.exit");

      expect(allZero(material.keyPem)).toBe(true);
      expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalled();
    });

    it("zero-fills the key bytes once the proxy is created, and never prints the key", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");

      await run(["--session", "memory", "--proxy"]);

      const handed = vi.mocked(createEgressProxy).mock.calls[0]?.[0] as unknown as {
        ca: { keyPem: Buffer };
      };
      expect(handed.ca.keyPem.length).toBe(Buffer.byteLength(KEY_PEM));
      expect(allZero(handed.ca.keyPem)).toBe(true);
      expectAbsent(`${spies.stdout()}\n${spies.stderr()}`, CA_KEY_BODY);
    });

    it("zero-fills the key bytes when the proxy's creation throws", async () => {
      const { createEgressProxy } = await import("@harpoc/egress-proxy");
      let handedKey: Buffer | undefined;
      vi.mocked(createEgressProxy).mockImplementationOnce((options) => {
        handedKey = (options as unknown as { ca: { keyPem: Buffer } }).ca.keyPem;
        throw new VaultError(
          ErrorCode.CERT_INVALID,
          "Certificate invalid: CA private key PEM is not parseable",
        );
      });

      await expect(run(["--session", "memory", "--proxy"])).rejects.toThrow("process.exit");

      expect(handedKey !== undefined && allZero(handedKey)).toBe(true);
      expect(mockEngine.destroy).toHaveBeenCalled();
    });

    it("an EC P-256 CA serves as before and the start names what replaces it", async () => {
      mockEngine.loadProxyCa.mockImplementation(async () => loaded(false, "EC P-256"));

      await run(["--session", "memory", "--proxy"]);

      expect(spies.errorSpy.mock.calls).toContainEqual([
        "[harpoc] Harpoc CA uses EC P-256 — harpoc proxy ca init --force replaces it with ML-DSA-65",
      ]);
      expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
        "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir) — CONNECT for 2 host(s) (Harpoc CA EC P-256, SHA-256 AB:CD:EF:01:23:45:67:89…)",
      ]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    describe("a failed handshake on the default chain", () => {
      type Hook = (info: { agent: string; keyAlgorithm: string }) => void;

      async function startedHook(): Promise<Hook> {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        await run(["--session", "memory", "--proxy"]);
        const [options] = vi.mocked(createEgressProxy).mock.calls[0] as [
          { onHandshakeFailed?: Hook },
        ];
        spies.errorSpy.mockClear();
        return options.onHandshakeFailed as Hook;
      }

      it("is one line: the agent, the chain's algorithm and the option that names the agent classical", async () => {
        const onHandshakeFailed = await startedHook();

        onHandshakeFailed({ agent: "alice", keyAlgorithm: "ML-DSA-65" });

        expect(spies.errorSpy.mock.calls).toEqual([
          [
            "[harpoc] egress proxy: alice's TLS handshake failed on the ML-DSA-65 chain — a client that cannot use that chain is named with --proxy-classical agent=alice",
          ],
        ]);
      });

      it("prints nothing once the stop began", async () => {
        const onSpy = vi.spyOn(process, "on");
        spies.exitSpy.mockImplementation(() => undefined as never);
        const onHandshakeFailed = await startedHook();
        const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
        (sigtermCall?.[1] as () => void)();
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
        spies.errorSpy.mockClear();

        onHandshakeFailed({ agent: "alice", keyAlgorithm: "ML-DSA-65" });

        expect(spies.errorSpy).toHaveBeenCalledTimes(0);
        onSpy.mockRestore();
      });

      it.each([
        { label: "without a CA", ca: () => null },
        { label: "beside an EC P-256 CA", ca: () => loaded(false, "EC P-256") },
      ])("no hook is handed over $label", async ({ ca }) => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        mockEngine.loadProxyCa.mockImplementation(async () => ca());

        await run(["--session", "memory", "--proxy"]);

        expect(createEgressProxy).toHaveBeenCalledTimes(1);
        const [options] = vi.mocked(createEgressProxy).mock.calls[0] as [object];
        expect("onHandshakeFailed" in options).toBe(false);
      });
    });

    describe("--proxy-classical", () => {
      const CLASSICAL_CERT_PEM =
        "-----BEGIN CERTIFICATE-----\nMIIBfixtureCLASSICALINTERMEDIATE\n-----END CERTIFICATE-----\n";
      const CLASSICAL_ROOT_PEM =
        "-----BEGIN CERTIFICATE-----\nMIIBfixtureCLASSICALROOT\n-----END CERTIFICATE-----\n";
      const CLASSICAL_KEY_BODY = "fixtureclassicalKEYbody";
      const CLASSICAL_KEY_PEM = `-----BEGIN PRIVATE KEY-----\nMIGH${CLASSICAL_KEY_BODY}\n-----END PRIVATE KEY-----\n`;
      const live = () => ({
        state: "live" as const,
        certPem: CLASSICAL_CERT_PEM,
        keyPem: Buffer.from(CLASSICAL_KEY_PEM, "utf8"),
        rootPem: CLASSICAL_ROOT_PEM,
        keyAlgorithm: "EC P-384",
        notAfter: Date.UTC(2036, 10, 6, 10, 33, 14),
        fingerprint256:
          "CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB",
      });
      const EXPIRED = {
        state: "expired" as const,
        keyAlgorithm: "EC P-384",
        notAfter: Date.UTC(2026, 10, 1),
      };
      const NONE = { state: "none" as const };
      const EXPIRED_LINE =
        "[harpoc] classical Harpoc CA expired at 2026-11-01T00:00:00.000Z — CONNECT to its hosts answers 501 to bob until harpoc proxy ca init --classical --force";
      const FOR_BOB = ["--session", "memory", "--proxy", "--proxy-classical", "agent=bob"];

      /** The runtime-directory ladder stubbed for one start, the directories real, as the platform hands them on. */
      function stubConsumers(platform: "linux" | "win32", ...names: string[]): void {
        stubPlatform(platform);
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        if (platform === "win32") {
          vi.mocked(consumerDirs).mockImplementation(() =>
            names.map((name) => ({
              consumer: name,
              dir: join(dir, name),
              sid: "S-1-5-21-1-2-3-1002",
            })),
          );
        } else {
          vi.mocked(consumerSocketPaths).mockImplementation((_runtimeDir, socketName) =>
            names.map((name) => join(dir, name, socketName)),
          );
        }
      }

      beforeEach(() => {
        mockEngine.loadProxyCa.mockImplementation(async () => ({ ...loaded(), classical: live() }));
      });

      afterEach(() => {
        vi.mocked(assertRuntimeDir).mockReset();
        vi.mocked(consumerDirs).mockReset();
        vi.mocked(consumerSocketPaths).mockReset();
      });

      it("the option's help gives the spec's grammar and the command that makes its CA", () => {
        expect(startOption("--proxy-classical")?.description).toContain(
          "(repeatable; requires --proxy): agent=<name>",
        );
        expect(startOption("--proxy-classical")?.description).toContain(
          "harpoc proxy ca init --classical",
        );
      });

      it("without --proxy is refused INVALID_INPUT before the vault opens", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(run(["--rest", "--proxy-classical", "agent=bob"])).rejects.toThrow(
          "process.exit",
        );

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          ["Error: [INVALID_INPUT] --proxy-classical requires --proxy"],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      });

      it.each([
        { label: "an unknown key", specs: ["secrets=x"], text: 'unknown key "secrets" (agent)' },
        {
          label: "one agent in two specs",
          specs: ["agent=bob", "agent=bob"],
          text: 'agent "bob" is named by two specs (one spec per agent)',
        },
      ])("refuses $label INVALID_INPUT before the vault opens", async ({ specs, text }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(
          run([
            "--session",
            "memory",
            "--proxy",
            ...specs.flatMap((spec) => ["--proxy-classical", spec]),
          ]),
        ).rejects.toThrow("process.exit");

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [`Error: [INVALID_INPUT] --proxy-classical: ${text}`],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      });

      it("hands the proxy both CAs, the agents in the specs' order beside the classical chain", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");

        await run([...FOR_BOB, "--proxy-classical", "agent=alice"]);

        expect(mockEngine.loadProxyCa.mock.calls).toEqual([[{ classical: true }]]);
        expect(vi.mocked(createEgressProxy).mock.calls).toStrictEqual([
          [
            {
              engine: mockEngine,
              ca: {
                certPem: CERT_PEM,
                keyPem: expect.any(Buffer),
                hosts: ["api.github.com", "127.0.0.1"],
              },
              classical: {
                agents: ["bob", "alice"],
                chain: { certPem: CLASSICAL_CERT_PEM, keyPem: expect.any(Buffer) },
                keyAlgorithm: "EC P-384",
              },
              onListenerError: expect.any(Function),
              onError: expect.any(Function),
              onHandshakeFailed: expect.any(Function),
            },
          ],
        ]);
        expect(spies.errorSpy.mock.calls).toContainEqual([
          "[harpoc] Harpoc CA: no consumer directory, no ca.pem written (harpoc proxy ca export prints the certificate, harpoc proxy ca export --classical the classical one, for bob, alice)",
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it.each([{ platform: "linux" }, { platform: "win32" }] as const)(
        "each consumer directory gets the root of its agent's chain ($platform, the ladder stubbed)",
        async ({ platform }) => {
          stubConsumers(platform, "alice", "bob");
          mkdirSync(join(dir, "alice"));
          mkdirSync(join(dir, "bob"));

          await run([...FOR_BOB, "--runtime-dir", dir]);

          expect(readFileSync(join(dir, "alice", "ca.pem"), "utf8")).toBe(ROOT_PEM);
          expect(readFileSync(join(dir, "bob", "ca.pem"), "utf8")).toBe(CLASSICAL_ROOT_PEM);
          expect(spies.errorSpy.mock.calls).toContainEqual([
            "[harpoc] Harpoc CA: the certificate written to 1 consumer directory and the classical one to 1 consumer directory (<consumer>/ca.pem)",
          ]);
          expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        },
      );

      it.each([
        {
          label: "constrained certificates",
          unconstrained: false,
          clause:
            " — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…; classical EC P-384, SHA-256 CD:EF:01:23:45:67:89:AB…, for bob)",
        },
        {
          label: "unconstrained certificates",
          unconstrained: true,
          clause:
            " — CONNECT for 2 host(s), certificates unconstrained (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…, until 2036-11-06T10:33:14.000Z; classical EC P-384, SHA-256 CD:EF:01:23:45:67:89:AB…, for bob)",
        },
      ])(
        "the start line names both CAs and the classical agents: $label",
        async ({ unconstrained, clause }) => {
          mockEngine.loadProxyCa.mockImplementation(async () => ({
            ...loaded(unconstrained),
            classical: live(),
          }));

          await run(FOR_BOB);

          expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
            `[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)${clause}`,
          ]);
          expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        },
      );

      it.each([
        { reason: "no-primary", ca: () => null },
        {
          reason: "primary-not-post-quantum",
          ca: () => ({ ...loaded(false, "EC P-256"), classical: NONE }),
        },
        { reason: "no-classical", ca: () => ({ ...loaded(), classical: NONE }) },
      ] as const)(
        "refused CERT_NOT_CONFIGURED before any listener where no classical CA is served: $reason",
        async ({ reason, ca }) => {
          const { startServer } = await import("@harpoc/rest-api");
          const { createEgressProxy } = await import("@harpoc/egress-proxy");
          const material = ca();
          mockEngine.loadProxyCa.mockImplementation(async () => material);
          stubConsumers("linux", "bob");
          mkdirSync(join(dir, "bob"));

          await expect(
            run([...FOR_BOB, "--rest", "--proxy-port", "4000", "--runtime-dir", dir]),
          ).rejects.toThrow("process.exit");

          expect(spies.exitSpy.mock.calls).toEqual([[1]]);
          expect(spies.errorSpy.mock.calls).toEqual([
            [BUILD_LINE],
            [MEMORY_SESSION],
            [
              `Error: [CERT_NOT_CONFIGURED] ${VaultError.proxyClassicalCaNotConfigured(reason).message}`,
            ],
          ]);
          expect(startServer).toHaveBeenCalledTimes(0);
          expect(createEgressProxy).toHaveBeenCalledTimes(0);
          expect(existsSync(join(dir, "bob", "ca.pem"))).toBe(false);
          expect(material === null || allZero(material.keyPem)).toBe(true);
          expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
        },
      );

      it("an expired classical CA starts: the line, bob's ca.pem not written, the proxy given no chain", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        mockEngine.loadProxyCa.mockImplementation(async () => ({
          ...loaded(),
          classical: EXPIRED,
        }));
        stubConsumers("linux", "alice", "bob");
        mkdirSync(join(dir, "alice"));
        mkdirSync(join(dir, "bob"));

        await run([...FOR_BOB, "--runtime-dir", dir]);

        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [EXPIRED_LINE],
          [
            "[harpoc] Harpoc CA: the certificate written to 1 consumer directory (<consumer>/ca.pem)",
          ],
          [
            "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 2 consumer sockets (<consumer>/proxy.sock) — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…)",
          ],
        ]);
        expect(readFileSync(join(dir, "alice", "ca.pem"), "utf8")).toBe(ROOT_PEM);
        expect(existsSync(join(dir, "bob", "ca.pem"))).toBe(false);
        const [options] = vi.mocked(createEgressProxy).mock.calls[0] as [{ classical?: unknown }];
        expect(options.classical).toStrictEqual({ agents: ["bob"], keyAlgorithm: "EC P-384" });
        expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it.each<[string, string[], string]>([
        ["a spec of another agent changes nothing", ["alice"], EXPIRED_LINE],
        [
          "carol has a spec of her own",
          ["carol"],
          `${EXPIRED_LINE}; for carol the blind tunnels of --proxy-pass-connect stay served and every other host is refused`,
        ],
        [
          "both have one",
          ["bob", "carol"],
          "[harpoc] classical Harpoc CA expired at 2026-11-01T00:00:00.000Z — for bob, carol the blind tunnels of --proxy-pass-connect stay served and every other host is refused until harpoc proxy ca init --classical --force",
        ],
      ])(
        "an expired classical CA beside --proxy-pass-connect: the line says of each named agent what it is served: %s",
        async (_label, agents, line) => {
          mockEngine.loadProxyCa.mockImplementation(async () => ({
            ...loaded(),
            classical: EXPIRED,
          }));

          await run([
            ...FOR_BOB,
            ...(agents.includes("carol") ? ["--proxy-classical", "agent=carol"] : []),
            ...agents.flatMap((agent) => ["--proxy-pass-connect", `agent=${agent},hosts=*`]),
          ]);

          expect(spies.errorSpy.mock.calls).toContainEqual([line]);
          expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        },
      );

      it("an expired classical CA whose agents' are the only consumer directories: no ca.pem is written and no line on the files is printed", async () => {
        mockEngine.loadProxyCa.mockImplementation(async () => ({
          ...loaded(),
          classical: EXPIRED,
        }));
        stubConsumers("linux", "bob");
        mkdirSync(join(dir, "bob"));

        await run([...FOR_BOB, "--runtime-dir", dir]);

        expect(existsSync(join(dir, "bob", "ca.pem"))).toBe(false);
        expect(spies.stderr().includes("[harpoc] Harpoc CA:")).toBe(false);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("an expired primary beside a classical agent keeps its line and starts: no ca, no classical chain, no hook", async () => {
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        mockEngine.loadProxyCa.mockRejectedValueOnce(
          VaultError.proxyCaExpired("2026-11-01T00:00:00.000Z"),
        );

        await run(FOR_BOB);

        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          [
            "[harpoc] Harpoc CA expired at 2026-11-01T00:00:00.000Z — no host is intercepted until harpoc proxy ca init --force",
          ],
          ["[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)"],
        ]);
        expect(vi.mocked(createEgressProxy).mock.calls).toStrictEqual([
          [
            {
              engine: mockEngine,
              onListenerError: expect.any(Function),
              onError: expect.any(Function),
            },
          ],
        ]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      describe("both key buffers", () => {
        /** One load's answer, held by the row, and whether the creation got both keys whole. */
        async function watchedKeys() {
          const { createEgressProxy } = await import("@harpoc/egress-proxy");
          const material = { ...loaded(), classical: live() };
          mockEngine.loadProxyCa.mockImplementation(async () => material);
          const handedWhole: boolean[] = [];
          const watch = (options: unknown): void => {
            const { ca, classical } = options as {
              ca: { keyPem: Buffer };
              classical: { chain: { keyPem: Buffer } };
            };
            handedWhole.push(
              ca.keyPem.equals(Buffer.from(KEY_PEM, "utf8")) &&
                classical.chain.keyPem.equals(Buffer.from(CLASSICAL_KEY_PEM, "utf8")),
            );
          };
          const wiped = (): boolean[] => [
            allZero(material.keyPem),
            allZero(material.classical.keyPem),
          ];
          return { createEgressProxy: vi.mocked(createEgressProxy), handedWhole, watch, wiped };
        }

        it("are zero-filled once the proxy is created, and neither key is printed", async () => {
          const { createEgressProxy, handedWhole, watch, wiped } = await watchedKeys();
          createEgressProxy.mockImplementationOnce((options) => {
            watch(options);
            return mockEgressProxy as unknown as ReturnType<typeof createEgressProxy>;
          });

          await run(FOR_BOB);

          expect(handedWhole).toEqual([true]);
          expect(wiped()).toEqual([true, true]);
          const printed = `${spies.stdout()}\n${spies.stderr()}`;
          expectAbsent(printed, CA_KEY_BODY);
          expectAbsent(printed, CLASSICAL_KEY_BODY);
        });

        it("are zero-filled where the creation throws the signer's refusal of the classical chain, told as any failed creation, nothing listening", async () => {
          const { createEgressProxy, handedWhole, watch, wiped } = await watchedKeys();
          const refusal = VaultError.certPrivateKeyMismatch();
          createEgressProxy.mockImplementationOnce((options) => {
            watch(options);
            throw refusal;
          });

          await expect(run(FOR_BOB)).rejects.toThrow("process.exit");

          expect(handedWhole).toEqual([true]);
          expect(wiped()).toEqual([true, true]);
          expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
            `Error: [CERT_PRIVATE_KEY_MISMATCH] ${refusal.message}`,
          ]);
          expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(0);
          expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
        });

        it("are zero-filled where a listener fails between the load and the creation", async () => {
          const { startServer } = await import("@harpoc/rest-api");
          const { createEgressProxy, wiped } = await watchedKeys();
          vi.mocked(startServer).mockRejectedValueOnce(
            new Error("listen EADDRINUSE: address already in use 127.0.0.1:3000"),
          );

          await expect(run([...FOR_BOB, "--rest", "--proxy-port", "4000"])).rejects.toThrow(
            "process.exit",
          );

          expect(wiped()).toEqual([true, true]);
          expect(createEgressProxy).toHaveBeenCalledTimes(0);
        });

        it("are zero-filled where a consumer's ca.pem cannot be written, which refuses the start", async () => {
          const { createEgressProxy, wiped } = await watchedKeys();
          stubConsumers("linux", "bob");

          await expect(run([...FOR_BOB, "--runtime-dir", dir])).rejects.toThrow("process.exit");

          expect(spies.errorSpy.mock.calls.at(-1)?.[0]).toMatch(
            /^Error: \[FILE_IO_ERROR\] could not write the CA certificate .*ca\.pem \(ENOENT\)$/,
          );
          expect(wiped()).toEqual([true, true]);
          expect(createEgressProxy).toHaveBeenCalledTimes(0);
        });
      });
    });

    // Model A untouched: without --proxy the CA is never read.
    it("--rest alone never loads the CA (negative control)", async () => {
      await run(["--rest"]);

      expect(mockEngine.loadProxyCa).toHaveBeenCalledTimes(0);
    });

    describe("on Windows (the platform stubbed)", () => {
      beforeEach(() => stubPlatform("win32"));

      afterEach(() => {
        vi.mocked(consumerDirs).mockReset();
        vi.mocked(assertRuntimeDir).mockReset();
      });

      it("writes ca.pem into each consumer directory the access-list check passed (inherited list, no icacls)", async () => {
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        mkdirSync(join(dir, "alice"));
        vi.mocked(consumerDirs).mockImplementation(() => [
          { consumer: "alice", dir: join(dir, "alice"), sid: "S-1-5-21-1-2-3-1002" },
        ]);

        await run(["--session", "memory", "--proxy", "--runtime-dir", dir]);

        expect(readFileSync(join(dir, "alice", "ca.pem"), "utf8")).toBe(ROOT_PEM);
        expect(spies.errorSpy.mock.calls).toContainEqual([
          "[harpoc] Harpoc CA: the certificate written to 1 consumer directory (<consumer>/ca.pem)",
        ]);
        expect(spies.errorSpy.mock.calls).toContainEqual([
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: Windows serves no proxy.sock) — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…)",
        ]);
      });
    });
  });

  // ── --ssh-agent (the persistent agent socket) ──────────────────

  describe("--ssh-agent", () => {
    const REQUIRES =
      "Error: --ssh-agent requires --runtime-dir (or systemd's $RUNTIME_DIRECTORY): one ssh-agent.sock per consumer directory.";
    let dir: string;

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-ssh-agent-"));
      mockAgentSocketServer.started.length = 0;
      mockAgentSocketServer.start.mockImplementation(
        async (options: { socketPath: string; consumer: string }) => {
          const server = {
            socketPath: options.socketPath,
            consumer: options.consumer,
            stop: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
          };
          mockAgentSocketServer.started.push(server);
          return server;
        },
      );
    });

    afterEach(() => {
      vi.unstubAllEnvs();
      // Back to the real implementations the spy wrapper was built on.
      vi.mocked(assertRuntimeDir).mockReset();
      vi.mocked(consumerSocketPaths).mockReset();
      mockAgentSocketServer.start.mockReset();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    /**
     * The runtime-directory ladder stubbed for one start, so a start row runs on every platform
     * (a win32 host cannot check the real ladder's owner and mode, and on win32 a runtime
     * directory is judged by its access list; the real ladder's rows are runtime-dir.test.ts's,
     * the --proxy describe's and the POSIX rows below): the directory passes, and the listing
     * names `<dir>/<consumer>/<socket>` for each consumer, by name.
     */
    function stubConsumers(...names: string[]): void {
      vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
      vi.mocked(consumerSocketPaths).mockImplementation((_runtimeDir, socketName) =>
        names.map((name) => join(dir, name, socketName)),
      );
    }

    function serveFirstSocket(second: () => Promise<unknown>): void {
      mockAgentSocketServer.start.mockImplementationOnce(
        async (options: { socketPath: string; consumer: string }) => {
          const server = {
            ...options,
            stop: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
          };
          mockAgentSocketServer.started.push(server);
          return server;
        },
      );
      mockAgentSocketServer.start.mockImplementationOnce(second);
    }

    /** A consumer directory as the recipe leaves it: this user's own, 0750 whatever the umask. */
    function consumer(name: string): string {
      const path = join(dir, name);
      mkdirSync(path);
      chmodSync(path, 0o750);
      return path;
    }

    it("--ssh-agent without a runtime directory is refused before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(run(["--session", "memory", "--ssh-agent"])).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      // The combination-check form: the line, then exit 1 (the stub's throw is handleError's).
      expect(spies.errorSpy.mock.calls[0]).toEqual([REQUIRES]);
      expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("At least one of"));
      expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
    });

    // The socket is a per-consumer feature, so systemd's variable is its default.
    // A drive-less absolute path: on win32 a drive letter's colon would read as a list of
    // several directories.
    it("under --ssh-agent the ambient RUNTIME_DIRECTORY is read and asserted before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const missing = "/harpoc-no-such-runtime-dir";
      vi.stubEnv("RUNTIME_DIRECTORY", missing);

      await expect(run(["--session", "memory", "--ssh-agent"])).rejects.toThrow("process.exit");
      expect(assertRuntimeDir).toHaveBeenCalledWith({
        path: missing,
        source: "$RUNTIME_DIRECTORY",
      });
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        `Error: [INVALID_INPUT] $RUNTIME_DIRECTORY: no such directory: ${missing}`,
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    it("--ssh-agent --runtime-dir on Windows meets the access-list check before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      stubPlatform("win32");

      await expect(
        run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          `Error: [INVALID_INPUT] --runtime-dir: the access list cannot be read (ACL listing failed (exit 1)): ${dir}`,
        ],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
    });

    describe("on Windows (the platform stubbed)", () => {
      beforeEach(() => stubPlatform("win32"));

      afterEach(() => {
        vi.mocked(consumerDirs).mockReset();
      });

      it("serves one pipe per consumer directory, the consumer's name in it, each granting its consumer's SID", async () => {
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        vi.mocked(consumerDirs).mockImplementation(() => [
          { consumer: "alice", dir: join(dir, "alice"), sid: "S-1-5-21-1-2-3-1002" },
          { consumer: "bob", dir: join(dir, "bob"), sid: "S-1-5-21-1-2-3-1003" },
        ]);

        await run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]);

        expect(consumerSocketPaths).toHaveBeenCalledTimes(0);
        expect(mockAgentSocketServer.start.mock.calls).toEqual([
          [
            {
              socketPath: "\\\\.\\pipe\\harpoc-alice-ssh-agent",
              consumer: "alice",
              engine: mockEngine,
              win32ConsumerSid: "S-1-5-21-1-2-3-1002",
              onError: expect.any(Function),
            },
          ],
          [
            {
              socketPath: "\\\\.\\pipe\\harpoc-bob-ssh-agent",
              consumer: "bob",
              engine: mockEngine,
              win32ConsumerSid: "S-1-5-21-1-2-3-1003",
              onError: expect.any(Function),
            },
          ],
        ]);
        expect(spies.errorSpy).toHaveBeenCalledWith(
          `[harpoc] ssh-agent listening on 2 consumer pipes (\\\\.\\pipe\\harpoc-<consumer>-ssh-agent) for the consumer directories under ${dir}`,
        );
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });

      it("without --runtime-dir --ssh-agent defaults to %ProgramData%'s harpoc\\run, asserted before the vault opens", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        vi.stubEnv("ProgramData", "C:\\ProgramData");

        await expect(run(["--session", "memory", "--ssh-agent"])).rejects.toThrow("process.exit");
        expect(assertRuntimeDir).toHaveBeenCalledWith({
          path: "C:\\ProgramData\\harpoc\\run",
          source: "%ProgramData%",
        });
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      });

      it("without --runtime-dir --ssh-agent refuses an unset %ProgramData%, naming --runtime-dir, before the vault opens", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        vi.stubEnv("ProgramData", undefined);

        await expect(run(["--session", "memory", "--ssh-agent"])).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            "Error: [INVALID_INPUT] %ProgramData% is not set to an absolute path; name the runtime directory with --runtime-dir",
          ],
        ]);
        expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      });

      it("refuses a consumer directory entry without an account SID before the vault opens: no pipe without its access list", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        vi.mocked(consumerDirs).mockImplementation(() => [
          { consumer: "alice", dir: join(dir, "alice") },
        ]);

        await expect(
          run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]),
        ).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            'Error: [INVALID_INPUT] consumer "alice": no account SID resolved for the pipe\'s access list',
          ],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
      });

      it("a runtime directory listing no consumer names the Windows recipe", async () => {
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        vi.mocked(consumerDirs).mockImplementation(() => []);

        await expect(
          run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]),
        ).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --runtime-dir: --ssh-agent found no consumer directory under ${dir} (one per agent user: deploy/windows/install-two-identity.ps1)`,
          ],
        ]);
      });

      it("--proxy alone reads no %ProgramData% default: TCP only, no --runtime-dir", async () => {
        vi.stubEnv("ProgramData", "C:\\ProgramData");

        await run(["--session", "memory", "--proxy"]);

        expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
        expect(spies.errorSpy).toHaveBeenCalledWith(
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: no --runtime-dir)",
        );
      });

      it("--proxy --runtime-dir checks each consumer directory and starts no proxy.sock", async () => {
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        vi.mocked(consumerDirs).mockImplementation(() => [
          { consumer: "alice", dir: join(dir, "alice"), sid: "S-1-5-21-1-2-3-1002" },
        ]);

        await run(["--session", "memory", "--proxy", "--runtime-dir", dir]);

        expect(vi.mocked(consumerDirs).mock.calls).toEqual([
          [{ path: dir, source: "--runtime-dir" }],
        ]);
        expect(consumerSocketPaths).toHaveBeenCalledTimes(0);
        expect(mockEgressProxy.listenSocket).toHaveBeenCalledTimes(0);
        expect(spies.errorSpy).toHaveBeenCalledWith(
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 (TCP only: Windows serves no proxy.sock)",
        );
      });
    });

    it("starts one AgentSocketServer per consumer directory on the engine, by name, after the REST listener", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const { startServer } = await import("@harpoc/rest-api");
      stubConsumers("alice", "bob");

      await run(["--session", "memory", "--rest", "--ssh-agent", "--runtime-dir", dir]);

      expect(vi.mocked(consumerSocketPaths).mock.calls).toEqual([
        [{ path: dir, source: "--runtime-dir" }, "ssh-agent.sock"],
      ]);
      const [listed] = vi.mocked(consumerSocketPaths).mock.invocationCallOrder;
      const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
      expect(listed as number).toBeLessThan(loaded as number);
      expect(mockAgentSocketServer.start.mock.calls).toEqual([
        [
          {
            socketPath: join(dir, "alice", "ssh-agent.sock"),
            consumer: "alice",
            engine: mockEngine,
            onError: expect.any(Function),
          },
        ],
        [
          {
            socketPath: join(dir, "bob", "ssh-agent.sock"),
            consumer: "bob",
            engine: mockEngine,
            onError: expect.any(Function),
          },
        ],
      ]);
      const [rest] = vi.mocked(startServer).mock.invocationCallOrder;
      const [firstSocket] = mockAgentSocketServer.start.mock.invocationCallOrder;
      expect(rest as number).toBeLessThan(firstSocket as number);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        `[harpoc] ssh-agent listening on 2 consumer sockets (<consumer>/ssh-agent.sock) under ${dir}`,
      );
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("--ssh-agent alone is a start mode: one consumer, the singular line", async () => {
      stubConsumers("alice");

      await run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]);

      expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(1);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [
          `[harpoc] ssh-agent listening on 1 consumer socket (<consumer>/ssh-agent.sock) under ${dir}`,
        ],
      ]);
    });

    it("a runtime directory listing no consumer refuses the start before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      stubConsumers();

      await expect(
        run(["--session", "memory", "--rest", "--ssh-agent", "--runtime-dir", dir]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          `Error: [INVALID_INPUT] --runtime-dir: --ssh-agent found no consumer directory under ${dir} (one per agent user: deploy/linux/install-two-identity.sh)`,
        ],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    // Model A untouched: without --ssh-agent nothing lists a consumer directory for a socket.
    it("--rest --runtime-dir starts no agent socket and lists no consumer directory (negative control)", async () => {
      stubConsumers("alice");

      await run(["--rest", "--runtime-dir", dir]);

      expect(consumerSocketPaths).toHaveBeenCalledTimes(0);
      expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
      expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("ssh-agent"));
    });

    it("onError names the consumer and the code, never the message; silent once shutdown began", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice");

      await run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]);
      const [[options]] = mockAgentSocketServer.start.mock.calls as [
        [{ onError: (err: VaultError) => void }],
      ];
      spies.errorSpy.mockClear();
      options.onError(new VaultError(ErrorCode.INTERNAL_ERROR, "a message that names a value"));
      expect(spies.errorSpy.mock.calls).toEqual([["[harpoc] ssh-agent alice: INTERNAL_ERROR"]]);

      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
      spies.errorSpy.mockClear();
      options.onError(new VaultError(ErrorCode.VAULT_LOCKED, "Vault is locked"));
      expect(spies.errorSpy).toHaveBeenCalledTimes(0);

      onSpy.mockRestore();
    });

    it("a rejected start reaches the fatal path: the error on stderr, exit 1, engine destroyed", async () => {
      stubConsumers("alice");
      mockAgentSocketServer.start.mockRejectedValueOnce(
        VaultError.invalidInput("ssh-agent socket: a live socket answers at the path"),
      );

      await expect(
        run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        "Error: [INVALID_INPUT] ssh-agent socket: a live socket answers at the path",
      );
      expect(mockEngine.destroy).toHaveBeenCalled();
    });

    it("SIGTERM: the proxy's pair, then one server.stop per consumer socket, each before its stop(), all before destroy", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice", "bob");

      await run(["--session", "memory", "--proxy", "--ssh-agent", "--runtime-dir", dir]);
      // Beside --proxy both sockets live in each consumer directory.
      expect(vi.mocked(consumerSocketPaths).mock.calls.map((call) => call[1])).toEqual([
        "proxy.sock",
        "ssh-agent.sock",
      ]);
      expect(mockEgressProxy.listenSocket.mock.calls).toEqual([
        [join(dir, "alice", "proxy.sock")],
        [join(dir, "bob", "proxy.sock")],
      ]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "proxy", port: 3128, trigger: "SIGTERM" })],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "bob",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      const [alice, bob] = mockAgentSocketServer.started;
      const [, aliceRow, bobRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
      const proxyClose = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
      const aliceStop = alice?.stop.mock.invocationCallOrder[0] as number;
      const bobStop = bob?.stop.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(proxyClose).toBeLessThan(aliceRow as number);
      expect(aliceRow as number).toBeLessThan(aliceStop);
      expect(aliceStop).toBeLessThan(bobRow as number);
      expect(bobRow as number).toBeLessThan(bobStop);
      expect(bobStop).toBeLessThan(destroy);

      onSpy.mockRestore();
    });

    it("SIGTERM while a socket's start is pending waits for it: the serving socket's row and stop(), then the pending one's, destroy last, exit 0", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice", "bob");
      let releaseBob: () => void = () => undefined;
      const bobStop = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
      mockAgentSocketServer.start.mockImplementationOnce(
        async (options: { socketPath: string; consumer: string }) => {
          const server = {
            ...options,
            stop: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
          };
          mockAgentSocketServer.started.push(server);
          return server;
        },
      );
      mockAgentSocketServer.start.mockImplementationOnce(
        (options: { socketPath: string; consumer: string }) =>
          new Promise((resolve) => {
            releaseBob = () => resolve({ ...options, stop: bobStop });
          }),
      );

      const started = run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]);
      await vi.waitFor(() => expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(2));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);

      releaseBob();
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "bob",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      const aliceStop = mockAgentSocketServer.started[0]?.stop;
      expect(aliceStop).toHaveBeenCalledTimes(1);
      expect(bobStop).toHaveBeenCalledTimes(1);
      const [aliceRow, bobRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
      const aliceStopped = aliceStop?.mock.invocationCallOrder[0] as number;
      const bobStopped = bobStop.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(aliceRow as number).toBeLessThan(aliceStopped);
      expect(aliceStopped).toBeLessThan(bobRow as number);
      expect(bobRow as number).toBeLessThan(bobStopped);
      expect(bobStopped).toBeLessThan(destroy);

      onSpy.mockRestore();
    });

    it("a proxy socket refused after the first consumer's stops the started proxy: its start_failed row, then its close, then destroy; the refusal alone, exit 1", async () => {
      stubConsumers("alice", "bob");
      const refused = join(dir, "bob", "proxy.sock");
      mockEgressProxy.listenSocket
        .mockResolvedValueOnce(undefined)
        .mockRejectedValueOnce(
          VaultError.invalidInput(
            `Egress proxy socket: another process is listening on ${refused}`,
          ),
        );

      await expect(run(["--session", "memory", "--proxy", "--runtime-dir", dir])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [`Error: [INVALID_INPUT] Egress proxy socket: another process is listening on ${refused}`],
      ]);
      expect(mockEgressProxy.listenSocket.mock.calls).toEqual([
        [join(dir, "alice", "proxy.sock")],
        [refused],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 3128,
            uptimeMs: expect.any(Number),
            trigger: "start_failed",
          },
        ],
      ]);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
      const close = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(row).toBeLessThan(close);
      expect(close).toBeLessThan(destroy);
    });

    it("a second agent socket refused after REST and the proxy stops what started in the shutdown's order, each start_failed row before its close; nothing for the refused socket", async () => {
      stubConsumers("alice", "bob");
      serveFirstSocket(() =>
        Promise.reject(
          VaultError.invalidInput("ssh-agent socket: a live socket answers at the path"),
        ),
      );

      await expect(
        run(["--session", "memory", "--rest", "--proxy", "--ssh-agent", "--runtime-dir", dir]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 2 consumer sockets (<consumer>/proxy.sock)",
        ],
        ["Error: [INVALID_INPUT] ssh-agent socket: a live socket answers at the path"],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "rest",
            tokenless: false,
            port: 3000,
            uptimeMs: expect.any(Number),
            trigger: "start_failed",
          },
        ],
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 3128,
            uptimeMs: expect.any(Number),
            trigger: "start_failed",
          },
        ],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "start_failed",
          },
        ],
      ]);
      expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(2);
      const [alice, ...others] = mockAgentSocketServer.started;
      expect(others).toEqual([]);
      expect(mockRestServer.close).toHaveBeenCalledTimes(1);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(alice?.stop).toHaveBeenCalledTimes(1);
      expect(mockRestOAuthManager.cancelPendingFlows).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      const [restRow, proxyRow, aliceRow] = mockEngine.auditServerStop.mock
        .invocationCallOrder as number[];
      const restClose = mockRestServer.close.mock.invocationCallOrder[0] as number;
      const proxyClose = mockEgressProxy.close.mock.invocationCallOrder[0] as number;
      const aliceStop = alice?.stop.mock.invocationCallOrder[0] as number;
      const cancel = mockRestOAuthManager.cancelPendingFlows.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(restRow as number).toBeLessThan(restClose);
      expect(restClose).toBeLessThan(proxyRow as number);
      expect(proxyRow as number).toBeLessThan(proxyClose);
      expect(proxyClose).toBeLessThan(aliceRow as number);
      expect(aliceRow as number).toBeLessThan(aliceStop);
      expect(aliceStop).toBeLessThan(cancel);
      expect(cancel).toBeLessThan(destroy);
    });

    it("a close and a destroy that fail in the unwind hide nothing: the refusal alone on stderr, the later row and stop() still run, exit 1", async () => {
      const marker = "unwind-close-failure-marker";
      stubConsumers("alice", "bob");
      serveFirstSocket(() =>
        Promise.reject(
          VaultError.invalidInput("ssh-agent socket: a live socket answers at the path"),
        ),
      );
      mockEgressProxy.close.mockRejectedValueOnce(new Error(marker));
      mockEngine.destroy.mockRejectedValueOnce(new Error(`${marker} (destroy)`));

      await expect(
        run(["--session", "memory", "--rest", "--proxy", "--ssh-agent", "--runtime-dir", dir]),
      ).rejects.toThrow("process.exit");
      expectAbsent(spies.stderr(), marker);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [
          "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 2 consumer sockets (<consumer>/proxy.sock)",
        ],
        ["Error: [INVALID_INPUT] ssh-agent socket: a live socket answers at the path"],
      ]);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "rest", trigger: "start_failed" })],
        [expect.objectContaining({ transport: "proxy", trigger: "start_failed" })],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "start_failed",
          },
        ],
      ]);
      const [alice] = mockAgentSocketServer.started;
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(alice?.stop).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      const aliceStop = alice?.stop.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(aliceStop).toBeLessThan(destroy);
    });

    it("a start refused after SIGTERM's shutdown began keeps the exit at 0: the SIGTERM row alone, no refusal line, one destroy", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice", "bob");
      let refuseBob: () => void = () => undefined;
      serveFirstSocket(
        () =>
          new Promise((_resolve, reject) => {
            refuseBob = () =>
              reject(
                VaultError.invalidInput("ssh-agent socket: a live socket answers at the path"),
              );
          }),
      );

      const started = run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]);
      await vi.waitFor(() => expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(2));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      refuseBob();
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it("a proxy socket refused while SIGTERM's stop waits for it ends as the stop does: the proxy's SIGTERM row alone, one close, no error line, one destroy, exit 0", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice", "bob");
      const refused = join(dir, "bob", "proxy.sock");
      let refuseBob: () => void = () => undefined;
      mockEgressProxy.listenSocket.mockResolvedValueOnce(undefined).mockReturnValueOnce(
        new Promise<void>((_resolve, reject) => {
          refuseBob = () =>
            reject(
              VaultError.invalidInput(
                `Egress proxy socket: another process is listening on ${refused}`,
              ),
            );
        }),
      );

      const started = run(["--session", "memory", "--proxy", "--runtime-dir", dir]);
      await vi.waitFor(() => expect(mockEgressProxy.listenSocket).toHaveBeenCalledTimes(2));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      refuseBob();
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 3128,
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it("SIGTERM while a socket's start is pending, then the MCP listener's onListenerError, then that start's refusal keeps the exit at 0: every stop row SIGTERM, no error line, one destroy", async () => {
      const { startMcpHttpServer } = await import("@harpoc/mcp-server");
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice", "bob");
      let refuseBob: () => void = () => undefined;
      serveFirstSocket(
        () =>
          new Promise((_resolve, reject) => {
            refuseBob = () =>
              reject(
                VaultError.invalidInput("ssh-agent socket: a live socket answers at the path"),
              );
          }),
      );

      const started = run([
        "--session",
        "memory",
        "--mcp-http",
        "--ssh-agent",
        "--runtime-dir",
        dir,
      ]);
      await vi.waitFor(() => expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(2));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      const onListenerError = vi.mocked(startMcpHttpServer).mock.calls[0]?.[0].onListenerError;
      expect(onListenerError).toBeTypeOf("function");
      onListenerError?.(
        new VaultError(
          ErrorCode.INTERNAL_ERROR,
          "MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
          { errno: "ENOBUFS" },
        ),
      );
      refuseBob();
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "http",
            tokenless: false,
            port: 3001,
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
      ]);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it("SIGTERM with a failing proxy close and a failing destroy still stops the socket after the close: its row, its stop(), destroy, exit 0", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      const marker = "unwind-close-failure-marker";
      stubConsumers("alice");
      mockEgressProxy.close.mockRejectedValueOnce(new Error(marker));
      mockEngine.destroy.mockRejectedValueOnce(new Error(`${marker} (destroy)`));

      await run(["--session", "memory", "--proxy", "--ssh-agent", "--runtime-dir", dir]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "proxy", port: 3128, trigger: "SIGTERM" })],
        [
          {
            transport: "ssh-agent",
            tokenless: true,
            consumer: "alice",
            uptimeMs: expect.any(Number),
            trigger: "SIGTERM",
          },
        ],
      ]);
      const [alice] = mockAgentSocketServer.started;
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(alice?.stop).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      const aliceStop = alice?.stop.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(aliceStop).toBeLessThan(destroy);

      onSpy.mockRestore();
    });

    it("a signal during a failed start's unwind keeps the exit at 1: the refusal alone, the start_failed row alone, one destroy", async () => {
      const onSpy = vi.spyOn(process, "on");
      stubConsumers("alice", "bob");
      const refused = join(dir, "bob", "proxy.sock");
      mockEgressProxy.listenSocket
        .mockResolvedValueOnce(undefined)
        .mockRejectedValueOnce(
          VaultError.invalidInput(
            `Egress proxy socket: another process is listening on ${refused}`,
          ),
        );
      let releaseClose: () => void = () => undefined;
      mockEgressProxy.close.mockReturnValueOnce(
        new Promise<void>((resolve) => {
          releaseClose = resolve;
        }),
      );

      const started = run(["--session", "memory", "--proxy", "--runtime-dir", dir]);
      await vi.waitFor(() => expect(mockEgressProxy.close).toHaveBeenCalledTimes(1));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      releaseClose();
      await expect(started).rejects.toThrow("process.exit");
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [`Error: [INVALID_INPUT] Egress proxy socket: another process is listening on ${refused}`],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [
          {
            transport: "proxy",
            tokenless: false,
            port: 3128,
            uptimeMs: expect.any(Number),
            trigger: "start_failed",
          },
        ],
      ]);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it("a socket start refused after the MCP listener's onListenerError keeps the first cause: the listener's line alone, not the refusal, every started listener's row listener_failed, one destroy, exit 1 from the teardown", async () => {
      const { startMcpHttpServer } = await import("@harpoc/mcp-server");
      const watched = watchUnhandled();
      try {
        stubConsumers("alice", "bob");
        let refuseBob: () => void = () => undefined;
        serveFirstSocket(
          () =>
            new Promise((_resolve, reject) => {
              refuseBob = () =>
                reject(
                  VaultError.invalidInput("ssh-agent socket: a live socket answers at the path"),
                );
            }),
        );

        const started = run([
          "--session",
          "memory",
          "--mcp-http",
          "--rest",
          "--proxy",
          "--ssh-agent",
          "--runtime-dir",
          dir,
        ]);
        await vi.waitFor(() => expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(2));
        const onListenerError = vi.mocked(startMcpHttpServer).mock.calls[0]?.[0].onListenerError;
        expect(onListenerError).toBeTypeOf("function");
        onListenerError?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        refuseBob();
        await started;
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
        await new Promise<void>((resolve) => setImmediate(resolve));

        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(watched.rejections).toEqual([new Error("process.exit")]);
        expect(watched.exceptions.length).toBe(0);
        expect(spies.errorSpy.mock.calls).toEqual([
          [BUILD_LINE],
          [MEMORY_SESSION],
          ["[harpoc] MCP server (Streamable HTTP) listening on http://127.0.0.1:3001/mcp"],
          [
            "[harpoc] egress proxy listening on http://127.0.0.1:3128 and 2 consumer sockets (<consumer>/proxy.sock)",
          ],
          [
            "Error: [INTERNAL_ERROR] MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
          ],
        ]);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [
            {
              transport: "http",
              tokenless: false,
              port: 3001,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
          [
            {
              transport: "rest",
              tokenless: false,
              port: 3000,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
          [
            {
              transport: "proxy",
              tokenless: false,
              port: 3128,
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
          [
            {
              transport: "ssh-agent",
              tokenless: true,
              consumer: "alice",
              uptimeMs: expect.any(Number),
              trigger: "listener_failed",
            },
          ],
        ]);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      } finally {
        watched.stop();
      }
    });

    it("the REST listener's onListenerError while the proxy's bind is pending opens no socket once that bind ends: listenSocket and AgentSocketServer.start never called, no start line behind the failure, the rest and proxy rows listener_failed, exit 1", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice", "bob");
      let releaseBind: (bound: { port: number }) => void = () => undefined;
      mockEgressProxy.listenTcp.mockReturnValueOnce(
        new Promise<{ port: number }>((resolve) => {
          releaseBind = resolve;
        }),
      );

      const started = run([
        "--session",
        "memory",
        "--rest",
        "--proxy",
        "--ssh-agent",
        "--runtime-dir",
        dir,
      ]);
      await vi.waitFor(() => expect(mockEgressProxy.listenTcp).toHaveBeenCalledTimes(1));
      const onListenerError = vi.mocked(startServer).mock.calls[0]?.[0].onListenerError;
      expect(onListenerError).toBeTypeOf("function");
      onListenerError?.(
        new VaultError(
          ErrorCode.INTERNAL_ERROR,
          "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
          { errno: "ENOBUFS" },
        ),
      );
      releaseBind({ port: 3128 });
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(mockEgressProxy.listenSocket).toHaveBeenCalledTimes(0);
      expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)"],
      ]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "rest", port: 3000, trigger: "listener_failed" })],
        [expect.objectContaining({ transport: "proxy", port: 3128, trigger: "listener_failed" })],
      ]);
      expect(mockEgressProxy.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    });

    it("redirects console.log to stderr beside the stdio server (--mcp --ssh-agent)", async () => {
      stubConsumers("alice");

      await run(["--session", "memory", "--mcp", "--ssh-agent", "--runtime-dir", dir]);

      expect(console.log).toBe(console.error);
    });

    it("stdin EOF beside --ssh-agent: only the stdio server stops, the sockets keep serving", async () => {
      const onceSpy = vi.spyOn(process.stdin, "once");
      spies.exitSpy.mockImplementation(() => undefined as never);
      stubConsumers("alice");

      await run([
        "--session",
        "memory",
        "--mcp",
        "--allow-tokenless",
        "--ssh-agent",
        "--runtime-dir",
        dir,
      ]);
      const endCall = onceSpy.mock.calls.find((call) => (call[0] as string) === "end");
      (endCall?.[1] as () => void)();
      await vi.waitFor(() => expect(mockHandle.close).toHaveBeenCalledTimes(1));
      // A shutdown would be chained on the close's settlement: let it run before the negative.
      await new Promise<void>((resolve) => setImmediate(resolve));

      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "stdio", trigger: "transport_closed" })],
      ]);
      expect(mockAgentSocketServer.started[0]?.stop).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);

      onceSpy.mockRestore();
    });

    // The real ladder: mkdtemp creates the directory 0700, owned by this user (mkdtemp(3)); a
    // win32 host cannot check that owner and mode, and on win32 a runtime directory is judged by
    // its access list and --ssh-agent serves a named pipe per consumer.
    it.skipIf(process.platform === "win32")(
      "opens one ssh-agent.sock per real consumer directory, by name; a plain file is no consumer (POSIX)",
      async () => {
        consumer("bob");
        consumer("alice");
        writeFileSync(join(dir, "not-a-consumer"), "");

        await run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]);

        expect(mockAgentSocketServer.start.mock.calls.map((call) => call[0])).toEqual([
          expect.objectContaining({
            socketPath: join(dir, "alice", "ssh-agent.sock"),
            consumer: "alice",
          }),
          expect.objectContaining({
            socketPath: join(dir, "bob", "ssh-agent.sock"),
            consumer: "bob",
          }),
        ]);
      },
    );

    it.skipIf(process.platform === "win32")(
      "a real runtime directory without consumer directories refuses --ssh-agent (POSIX)",
      async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(
          run(["--session", "memory", "--ssh-agent", "--runtime-dir", dir]),
        ).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls[0]).toEqual([
          `Error: [INVALID_INPUT] --runtime-dir: --ssh-agent found no consumer directory under ${dir} (one per agent user: deploy/linux/install-two-identity.sh)`,
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    describe("a link entry under the runtime directory", () => {
      const links: string[] = [];

      afterEach(() => {
        vi.mocked(listWindowsAclSync).mockReset();
        for (const path of links.splice(0)) unlinkSync(path);
      });

      /** `<dir>/run` holding the real consumer directory `bob` (`0750`) and `alice`, a link to a directory beside it — a junction on win32, a symbolic link elsewhere — unlinked after the row; returns the runtime directory. */
      function runtimeWithLink(): string {
        const runtime = join(dir, "run");
        mkdirSync(runtime);
        mkdirSync(join(runtime, "bob"));
        chmodSync(join(runtime, "bob"), 0o750);
        mkdirSync(join(dir, "target"));
        symlinkSync(join(dir, "target"), join(runtime, "alice"), "junction");
        links.push(join(runtime, "alice"));
        return runtime;
      }

      it("on Windows (the platform stubbed) refuses the start before the vault opens, the link named", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        stubPlatform("win32");
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        const daemon = "S-1-5-21-1-2-3-1001";
        vi.mocked(listWindowsAclSync).mockImplementation(() => ({
          user: daemon,
          owner: daemon,
          account: "S-1-5-21-1-2-3-1002",
          rules: [
            {
              allow: true,
              sid: daemon,
              rights: 0x1f01ff,
              inherited: false,
              inheritance: 3,
              propagation: 0,
            },
          ],
        }));
        const runtime = runtimeWithLink();

        await expect(
          run(["--session", "memory", "--ssh-agent", "--runtime-dir", runtime]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy).toHaveBeenCalledWith(1);
        expect(vi.mocked(consumerDirs).mock.calls).toEqual([
          [{ path: runtime, source: "--runtime-dir" }],
        ]);
        expect(listWindowsAclSync).toHaveBeenCalledTimes(0);
        expect(consumerSocketPaths).toHaveBeenCalledTimes(0);
        const line = String(spies.errorSpy.mock.calls[0]?.[0]);
        expect(line.includes("is a symbolic link or junction")).toBe(true);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --runtime-dir: the entry is a symbolic link or junction, not a consumer directory: ${join(runtime, "alice")}`,
          ],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
      });

      it("off Windows (the platform stubbed) refuses the start before the vault opens, the link named", async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        vi.mocked(assertRuntimeDir).mockImplementation(() => undefined);
        const runtime = runtimeWithLink();

        await expect(
          run(["--session", "memory", "--ssh-agent", "--runtime-dir", runtime]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy).toHaveBeenCalledWith(1);
        expect(vi.mocked(consumerSocketPaths).mock.calls).toEqual([
          [{ path: runtime, source: "--runtime-dir" }, "ssh-agent.sock"],
        ]);
        expect(consumerDirs).toHaveBeenCalledTimes(0);
        const line = String(spies.errorSpy.mock.calls[0]?.[0]);
        expect(line.includes("is a symbolic link or junction")).toBe(true);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --runtime-dir: the entry is a symbolic link or junction, not a consumer directory: ${join(runtime, "alice")}`,
          ],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(mockAgentSocketServer.start).toHaveBeenCalledTimes(0);
      });
    });
  });

  // ── --unlock-key-file / --unlock-credential (the unlock key) ──────

  describe("--unlock-key-file / --unlock-credential", () => {
    const KEY_FILE = "/etc/harpoc/unlock.key";
    const standing = (path: string): string =>
      `Warning: --unlock-key-file is a password file by another name: without a sealer, whoever can read ${path} unlocks the vault.`;
    const KEY_BYTES = Array.from({ length: 32 }, (_, i) => 0xa0 + i);
    let key: Uint8Array;

    beforeEach(() => {
      key = Uint8Array.from(KEY_BYTES);
      mockUnlockKeySource.readUnlockKeyFile.mockResolvedValue(key);
      mockUnlockKeySource.readUnlockCredential.mockResolvedValue(key);
    });

    afterEach(() => {
      vi.unstubAllEnvs();
      mockUnlockKeySource.readUnlockKeyFile.mockReset();
      mockUnlockKeySource.readUnlockCredential.mockReset();
    });

    /**
     * No form of the fixture key reached stdout or stderr, `JSON.stringify`'s object included —
     * every check an `expectAbsent` whose label names the form, so a red never echoes the output it
     * searched; a row sweeps before it asserts on the captured output.
     */
    function expectNoKeyBytes(): void {
      const bytes = Buffer.from(KEY_BYTES);
      const forms: [form: string, needle: string][] = [
        ["hex", bytes.toString("hex")],
        ["base64", bytes.toString("base64")],
        ["a decimal list", KEY_BYTES.join(",")],
        ["util.inspect's list", KEY_BYTES.join(", ")],
        ["a JSON object", JSON.stringify(new Uint8Array(KEY_BYTES))],
        ["raw bytes", bytes.toString("latin1")],
      ];
      for (const [form, needle] of forms) {
        expectAbsent(spies.stdout(), needle, `stdout, the key as ${form}`);
        expectAbsent(spies.stderr(), needle, `stderr, the key as ${form}`);
      }
      const decimal = KEY_BYTES.join(",");
      const stripped = (text: string): string => text.replace(/\s+/g, "");
      expectAbsent(stripped(spies.stdout()), decimal, "stdout, the key as an inspected array");
      expectAbsent(stripped(spies.stderr()), decimal, "stderr, the key as an inspected array");
    }

    /** The engine was unlocked once, from the vault directory, with the reader's buffer itself. */
    async function expectUnlockedWithKey(): Promise<void> {
      const { unlockEngineWithKey } = await import("../utils/vault-loader.js");
      const calls = vi.mocked(unlockEngineWithKey).mock.calls;
      expect(calls.length).toBe(1);
      expect(calls[0]?.[0]).toBe("/mock/.harpoc");
      // Handed over, not copied, so the engine's wipe reaches it; compared by identity so a red
      // prints no byte of the key.
      expect(calls[0]?.[1] === key).toBe(true);
    }

    it("--unlock-key-file reads the key before the vault opens and unlocks the daemon's own engine with it", async () => {
      const { loadUnlockedEngine, unlockEngineWithKey } = await import("../utils/vault-loader.js");
      const { startServer } = await import("@harpoc/rest-api");

      await run(["--session", "memory", "--rest", "--unlock-key-file", KEY_FILE]);

      expectNoKeyBytes();
      expect(mockUnlockKeySource.readUnlockKeyFile.mock.calls).toEqual([
        [KEY_FILE, { onWarning: expect.any(Function) }],
      ]);
      expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
      await expectUnlockedWithKey();
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      const [read] = mockUnlockKeySource.readUnlockKeyFile.mock.invocationCallOrder;
      const [unlocked] = vi.mocked(unlockEngineWithKey).mock.invocationCallOrder;
      const [served] = vi.mocked(startServer).mock.invocationCallOrder;
      expect(read as number).toBeLessThan(unlocked as number);
      expect(unlocked as number).toBeLessThan(served as number);
      expect(startServer).toHaveBeenCalledWith(expect.objectContaining({ engine: mockEngine }));
      // The build's line, the standing warning exactly once, then the memory session's line.
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [standing(KEY_FILE)],
        [MEMORY_SESSION],
      ]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("--unlock-credential reads systemd's credential through the process environment, with no standing warning", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await run(["--session", "memory", "--rest", "--unlock-credential", "harpoc-unlock"]);

      expectNoKeyBytes();
      const reads = mockUnlockKeySource.readUnlockCredential.mock.calls;
      expect(reads.length).toBe(1);
      expect(reads[0]?.[0]).toBe("harpoc-unlock");
      // The process environment itself, by identity: a red prints no variable of the runner's.
      expect(reads[0]?.[1] === process.env).toBe(true);
      expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
      await expectUnlockedWithKey();
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("prints each warning the reader reports as a Warning: line after the standing one", async () => {
      mockUnlockKeySource.readUnlockKeyFile.mockImplementationOnce(
        async (path: string, options?: { onWarning?: (warning: string) => void }) => {
          options?.onWarning?.(
            `${path} is on a vfat filesystem — its modes are the mount's options, not the file's`,
          );
          return key;
        },
      );

      await run(["--session", "memory", "--rest", "--unlock-key-file", "/mnt/usb/unlock.key"]);

      expectNoKeyBytes();
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [standing("/mnt/usb/unlock.key")],
        [
          "Warning: --unlock-key-file: /mnt/usb/unlock.key is on a vfat filesystem — its modes are the mount's options, not the file's",
        ],
        [MEMORY_SESSION],
      ]);
    });

    it("the key-unlocked engine serves the stdio server under its own launch token and mints the UI token after the unlock", async () => {
      const { createStdioServerFactory } = await import("@harpoc/mcp-server");
      const { unlockEngineWithKey } = await import("../utils/vault-loader.js");

      await run([
        "--session",
        "memory",
        "--mcp",
        "--token-file",
        "/tmp/launch-token",
        "--rest",
        "--ui",
        "--unlock-credential",
        "harpoc-unlock",
      ]);

      expectNoKeyBytes();
      expect(createStdioServerFactory).toHaveBeenCalledWith({
        engine: mockEngine,
        launchToken: "file.jwt.token",
        enableTtyPrompt: true,
      });
      const [unlocked] = vi.mocked(unlockEngineWithKey).mock.invocationCallOrder;
      const [minted] = mockEngine.createToken.mock.invocationCallOrder;
      expect(unlocked as number).toBeLessThan(minted as number);
    });

    it("refuses both sources at once before anything is read or the vault opens", async () => {
      const { loadUnlockedEngine, unlockEngineWithKey } = await import("../utils/vault-loader.js");

      await expect(
        run(["--rest", "--unlock-key-file", KEY_FILE, "--unlock-credential", "harpoc-unlock"]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      // The combination-check form: the line, then exit 1 (the stub's throw is handleError's).
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        "Error: --unlock-key-file and --unlock-credential exclude each other: one unlock key source per start.",
      ]);
      expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
      expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
    });

    it.each([
      {
        argv: ["--unlock-key-file", "--rest"],
        line: "Error: [INVALID_INPUT] --unlock-key-file: a flag, not a path (give a path that starts with a dash as ./-name)",
      },
      {
        argv: ["--rest", "--unlock-key-file=-k"],
        line: "Error: [INVALID_INPUT] --unlock-key-file: a flag, not a path (give a path that starts with a dash as ./-name)",
      },
      {
        argv: ["--rest", "--unlock-key-file", ""],
        line: "Error: [INVALID_INPUT] --unlock-key-file: empty path",
      },
      {
        argv: ["--unlock-credential", "--rest"],
        line: "Error: [INVALID_INPUT] --unlock-credential: a flag, not a credential name",
      },
      {
        argv: ["--rest", "--unlock-credential", " "],
        line: "Error: [INVALID_INPUT] --unlock-credential: empty name",
      },
    ])(
      "refuses $argv first, before the transport check, any read or the vault",
      async ({ argv, line }) => {
        const { loadUnlockedEngine, unlockEngineWithKey } =
          await import("../utils/vault-loader.js");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[line]]);
        expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
        expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
      },
    );

    // Model A's line is byte-identical: an unlock key source is not a start mode.
    it.each([
      ["--unlock-key-file", KEY_FILE],
      ["--unlock-credential", "harpoc-unlock"],
    ])(
      "%s alone meets the at-least-one-mode refusal, its line unchanged, nothing read",
      async (flag, value) => {
        await expect(run(["--session", "memory", flag, value])).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls[0]).toEqual([
          "Error: At least one of --mcp, --mcp-http, --rest, --oauth-refresh or --cert-renew is required.",
        ]);
        expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
        expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
      },
    );

    it.each([
      {
        label: "a --port typo",
        argv: ["--rest", "--port", "abc", "--unlock-key-file", KEY_FILE],
        line: 'Error: [INVALID_INPUT] Invalid port "abc". Must be 1-65535.',
      },
      {
        // The ladder's first rung, on every platform (exists → directory → platform → owner → mode).
        label: "a --runtime-dir refusal",
        argv: [
          "--rest",
          "--runtime-dir",
          "/harpoc-no-such-runtime-dir",
          "--unlock-key-file",
          KEY_FILE,
        ],
        line: "Error: [INVALID_INPUT] --runtime-dir: no such directory: /harpoc-no-such-runtime-dir",
      },
    ])(
      "the key is read after every other refusal: $label is reported first",
      async ({ argv, line }) => {
        await expect(run(["--session", "memory", ...argv])).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([[line]]);
        expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
      },
    );

    it.each([
      {
        label: "a refused key file (UNLOCK_KEY_SOURCE_UNSAFE)",
        argv: ["--rest", "--unlock-key-file", KEY_FILE],
        reader: mockUnlockKeySource.readUnlockKeyFile,
        refusal: VaultError.unlockKeySourceUnsafe(KEY_FILE, "mode", "mode 0640"),
      },
      {
        label: "an unset CREDENTIALS_DIRECTORY (INVALID_INPUT)",
        argv: ["--rest", "--unlock-credential", "harpoc-unlock"],
        reader: mockUnlockKeySource.readUnlockCredential,
        refusal: VaultError.invalidInput(
          "--unlock-credential: $CREDENTIALS_DIRECTORY is not set (systemd sets it for a unit with LoadCredential= or LoadCredentialEncrypted=)",
        ),
      },
    ])(
      "$label: the reader's refusal exits 1 with its line, no warning, before any engine is built",
      async ({ argv, reader, refusal }) => {
        const { loadUnlockedEngine, unlockEngineWithKey } =
          await import("../utils/vault-loader.js");
        reader.mockRejectedValueOnce(refusal);

        await expect(run(["--session", "memory", ...argv])).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [`Error: [${refusal.code}] ${refusal.message}`],
        ]);
        expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    it("a reader warning before the reader's refusal is not printed: the refusal's line alone, no standing warning", async () => {
      const { loadUnlockedEngine, unlockEngineWithKey } = await import("../utils/vault-loader.js");
      const err = VaultError.invalidUnlockKey(
        `${KEY_FILE} holds 31 bytes; an unlock key file holds exactly 32 raw bytes`,
      );
      mockUnlockKeySource.readUnlockKeyFile.mockImplementationOnce(
        async (_path: string, options?: { onWarning?: (warning: string) => void }) => {
          options?.onWarning?.(
            "/mnt/usb/unlock.key is on a vfat filesystem — its modes are the mount's options, not the file's",
          );
          throw err;
        },
      );

      await expect(
        run(["--session", "memory", "--rest", "--unlock-key-file", KEY_FILE]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_UNLOCK_KEY] ${err.message}`]]);
      expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    it.each([
      {
        label: "a wrong key",
        refusal: () => VaultError.invalidUnlockKey(),
        line: (err: VaultError) => `Error: [INVALID_UNLOCK_KEY] ${err.message}`,
      },
      {
        label: "no enrolled key",
        refusal: () => VaultError.unlockKeyNotEnrolled(),
        line: (err: VaultError) => `Error: [UNLOCK_KEY_NOT_ENROLLED] ${err.message}`,
      },
      {
        label: "the lockout the password path shares",
        refusal: () => VaultError.lockoutActive(30_000),
        line: () => "Error: Account locked. Try again in 30s.",
      },
    ])(
      "$label: the refused unlock exits 1 with the code's line, nothing served, no key byte",
      async ({ refusal, line }) => {
        const { unlockEngineWithKey } = await import("../utils/vault-loader.js");
        const { startServer } = await import("@harpoc/rest-api");
        const err = refusal();
        vi.mocked(unlockEngineWithKey).mockRejectedValueOnce(err);

        await expect(
          run(["--session", "memory", "--rest", "--unlock-credential", "harpoc-unlock"]),
        ).rejects.toThrow("process.exit");
        expectNoKeyBytes();
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [line(err)]]);
        expect(startServer).toHaveBeenCalledTimes(0);
        expect(mockEngine.destroy).toHaveBeenCalledTimes(0);
      },
    );

    // Model A untouched: a unit's LoadCredentialEncrypted= sets the variable for a daemon that
    // asked for no unlock key.
    it("without either option an ambient CREDENTIALS_DIRECTORY is not read and the session loads as before", async () => {
      const { loadUnlockedEngine, unlockEngineWithKey } = await import("../utils/vault-loader.js");
      vi.stubEnv("CREDENTIALS_DIRECTORY", "/run/credentials/harpoc.service");

      await run(["--rest"]);

      expect(vi.mocked(loadUnlockedEngine).mock.calls).toEqual([["/mock/.harpoc"]]);
      expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
      expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
      expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE]]);
    });

    describe("--unlock-key-dpapi (the DPAPI-sealed key)", () => {
      const DPAPI_FILE = "C:\\ProgramData\\harpoc\\vault\\unlock-key.dpapi";

      beforeEach(() => {
        mockUnlockKeySource.readUnlockKeyDpapi.mockResolvedValue(key);
      });

      afterEach(() => {
        mockUnlockKeySource.readUnlockKeyDpapi.mockReset();
      });

      it.each([
        {
          argv: ["--rest", "--unlock-key-dpapi", ""],
          line: "Error: [INVALID_INPUT] --unlock-key-dpapi: empty path",
        },
        {
          argv: ["--unlock-key-dpapi", "--rest"],
          line: "Error: [INVALID_INPUT] --unlock-key-dpapi: a flag, not a path (give a path that starts with a dash as ./-name)",
        },
      ])(
        "refuses --unlock-key-dpapi's value in $argv first, before the transport check, any read or the vault",
        async ({ argv, line }) => {
          const { loadUnlockedEngine, unlockEngineWithKey } =
            await import("../utils/vault-loader.js");

          await expect(run(argv)).rejects.toThrow("process.exit");
          expect(spies.exitSpy.mock.calls).toEqual([[1]]);
          expect(spies.errorSpy.mock.calls).toEqual([[line]]);
          expect(mockUnlockKeySource.readUnlockKeyDpapi).toHaveBeenCalledTimes(0);
          expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
          expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
        },
      );

      it.each([
        { other: "--unlock-key-file", argv: ["--unlock-key-file", KEY_FILE] },
        { other: "--unlock-credential", argv: ["--unlock-credential", "harpoc-unlock"] },
      ])(
        "refuses --unlock-key-dpapi beside $other before anything is read or the vault opens",
        async ({ other, argv }) => {
          const { loadUnlockedEngine, unlockEngineWithKey } =
            await import("../utils/vault-loader.js");

          await expect(run(["--rest", "--unlock-key-dpapi", DPAPI_FILE, ...argv])).rejects.toThrow(
            "process.exit",
          );
          expect(spies.exitSpy).toHaveBeenCalledWith(1);
          // The combination-check form: the line, then exit 1 (the stub's throw is handleError's).
          expect(spies.errorSpy.mock.calls[0]).toEqual([
            `Error: --unlock-key-dpapi and ${other} exclude each other: one unlock key source per start.`,
          ]);
          expect(mockUnlockKeySource.readUnlockKeyDpapi).toHaveBeenCalledTimes(0);
          expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
          expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
          expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
          expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
        },
      );

      it("in file session mode (the default) it is refused SESSION_MODE_CONFLICT naming it, ahead of the platform refusal, nothing read", async () => {
        const { loadUnlockedEngine, unlockEngineWithKey } =
          await import("../utils/vault-loader.js");

        await expect(run(["--rest", "--unlock-key-dpapi", DPAPI_FILE])).rejects.toThrow(
          "process.exit",
        );
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [SESSION_MODE_CONFLICT] ${VaultError.sessionModeConflict("--unlock-key-dpapi").message}`,
          ],
        ]);
        expect(
          VaultError.sessionModeConflict("--unlock-key-dpapi").message.startsWith(
            "--unlock-key-dpapi requires --session memory",
          ),
        ).toBe(true);
        expect(mockUnlockKeySource.readUnlockKeyDpapi).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
      });

      it("off Windows it is refused INVALID_INPUT naming the platform, before anything is read or any vault opens", async () => {
        const { loadUnlockedEngine, unlockEngineWithKey } =
          await import("../utils/vault-loader.js");
        stubPlatform("linux");

        await expect(
          run(["--session", "memory", "--rest", "--unlock-key-dpapi", DPAPI_FILE]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            "Error: [INVALID_INPUT] --unlock-key-dpapi: DPAPI is Windows' own and this platform is linux (systemd's sealer is --unlock-credential)",
          ],
        ]);
        expect(mockUnlockKeySource.readUnlockKeyDpapi).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
      });

      it("on Windows the key is read through readUnlockKeyDpapi before the vault opens and unlocks the daemon's own engine, no standing warning", async () => {
        const { loadUnlockedEngine, unlockEngineWithKey } =
          await import("../utils/vault-loader.js");
        const { startServer } = await import("@harpoc/rest-api");
        stubPlatform("win32");

        await run(["--session", "memory", "--rest", "--unlock-key-dpapi", DPAPI_FILE]);

        expectNoKeyBytes();
        expect(mockUnlockKeySource.readUnlockKeyDpapi.mock.calls).toEqual([[DPAPI_FILE]]);
        expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
        expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
        await expectUnlockedWithKey();
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        const [read] = mockUnlockKeySource.readUnlockKeyDpapi.mock.invocationCallOrder;
        const [unlocked] = vi.mocked(unlockEngineWithKey).mock.invocationCallOrder;
        const [served] = vi.mocked(startServer).mock.invocationCallOrder;
        expect(read as number).toBeLessThan(unlocked as number);
        expect(unlocked as number).toBeLessThan(served as number);
        expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      });
    });
  });

  // ── --session and the B-flag conflict (the memory session) ──────

  describe("--session and the B-flag conflict", () => {
    const KEY_FILE = "/etc/harpoc/unlock.key";
    const AT_LEAST_ONE =
      "Error: At least one of --mcp, --mcp-http, --rest, --oauth-refresh or --cert-renew is required.";
    const conflictLine = (flag: string): string =>
      `Error: [SESSION_MODE_CONFLICT] ${VaultError.sessionModeConflict(flag).message}`;

    beforeEach(() => {
      mockUnlockKeySource.readUnlockKeyFile.mockResolvedValue(new Uint8Array(32));
      mockUnlockKeySource.readUnlockCredential.mockResolvedValue(new Uint8Array(32));
    });

    afterEach(() => {
      mockUnlockKeySource.readUnlockKeyFile.mockReset();
      mockUnlockKeySource.readUnlockCredential.mockReset();
    });

    it("--session memory --rest builds the engine in memory mode and prints the memory session's line once it opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const { startServer } = await import("@harpoc/rest-api");
      const { TokenRotationScheduler } = await import("@harpoc/core");

      await run(["--session", "memory", "--rest"]);

      expect(vi.mocked(loadUnlockedEngine).mock.calls).toEqual([
        ["/mock/.harpoc", { sessionMode: "memory" }],
      ]);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
      const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
      const [, line] = spies.errorSpy.mock.invocationCallOrder;
      const [served] = vi.mocked(startServer).mock.invocationCallOrder;
      expect(loaded as number).toBeLessThan(line as number);
      expect(line as number).toBeLessThan(served as number);
      expect(TokenRotationScheduler).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    // Model A untouched: file mode, the default, calls the loader exactly as before.
    it.each([[["--rest"]], [["--session", "file", "--rest"]]])(
      "%j loads the session as before: the loader gets the vault directory alone, no memory line",
      async (argv) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await run(argv);

        expect(vi.mocked(loadUnlockedEngine).mock.calls).toEqual([["/mock/.harpoc"]]);
        expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE]]);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      },
    );

    it("--session memory beside an unlock key source builds the key-unlocked engine in memory mode", async () => {
      const { loadUnlockedEngine, unlockEngineWithKey } = await import("../utils/vault-loader.js");

      await run(["--session", "memory", "--rest", "--unlock-credential", "harpoc-unlock"]);

      const calls = vi.mocked(unlockEngineWithKey).mock.calls;
      expect(calls.length).toBe(1);
      expect(calls[0]?.[0]).toBe("/mock/.harpoc");
      expect(calls[0]?.[2]).toEqual({ sessionMode: "memory" });
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
    });

    it.each([
      { value: "nonsense", argv: ["--session", "nonsense", "--rest"] },
      { value: "MEMORY", argv: ["--session", "MEMORY", "--rest"] },
      { value: "", argv: ["--session", "", "--rest"] },
      { value: "--rest", argv: ["--session", "--rest"] },
    ])(
      "refuses --session $value INVALID_INPUT naming the two modes, before the transport check or any read",
      async ({ value, argv }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --session: ${JSON.stringify(value)} is not a session mode (memory or file)`,
          ],
        ]);
        expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    // Each B flag in file mode is refused at parse, before the flag's own checks
    // (the spec grammar, the readers, the runtime directory's empty-path refusal, the ssh-agent
    // requirement) and before the vault opens.
    it.each([
      { flag: "--issue-token", argv: ["--rest", "--issue-token", "not-a-spec"] },
      { flag: "--unlock-credential", argv: ["--rest", "--unlock-credential", "harpoc-unlock"] },
      { flag: "--unlock-key-file", argv: ["--rest", "--unlock-key-file", KEY_FILE] },
      { flag: "--proxy", argv: ["--proxy", "--runtime-dir", ""] },
      { flag: "--ssh-agent", argv: ["--ssh-agent"] },
      { flag: "--backup-dir", argv: ["--rest", "--backup-dir", "/var/backups/harpoc"] },
    ])(
      "$flag in file mode (the default) is refused SESSION_MODE_CONFLICT naming it, nothing read or loaded",
      async ({ flag, argv }) => {
        const { loadUnlockedEngine, unlockEngineWithKey } =
          await import("../utils/vault-loader.js");
        const { TokenRotationScheduler } = await import("@harpoc/core");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[conflictLine(flag)]]);
        expect(
          VaultError.sessionModeConflict(flag).message.startsWith(
            `${flag} requires --session memory`,
          ),
        ).toBe(true);
        expect(mockUnlockKeySource.readUnlockKeyFile).toHaveBeenCalledTimes(0);
        expect(mockUnlockKeySource.readUnlockCredential.mock.calls.length).toBe(0);
        expect(assertRuntimeDir).toHaveBeenCalledTimes(0);
        expect(assertOwnerOnlyDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
        expect(TokenRotationScheduler).toHaveBeenCalledTimes(0);
      },
    );

    it("an explicit --session file is file mode: --proxy is refused the same way", async () => {
      await expect(run(["--session", "file", "--rest", "--proxy"])).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([[conflictLine("--proxy")]]);
    });

    it.each([
      {
        flag: "--issue-token",
        argv: ["--ssh-agent", "--proxy", "--unlock-key-file", KEY_FILE, "--issue-token", "x"],
      },
      {
        flag: "--unlock-credential",
        argv: ["--proxy", "--ssh-agent", "--rest", "--unlock-credential", "harpoc-unlock"],
      },
      { flag: "--proxy", argv: ["--ssh-agent", "--proxy"] },
    ])(
      "several B flags in file mode: the first in the check's order is named ($flag)",
      async ({ flag, argv }) => {
        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([[conflictLine(flag)]]);
      },
    );

    it("the --session help says what the memory session does with a session file", () => {
      expect(startOption("--session")?.description).toContain(
        "memory keeps the keys from the unlock in this process alone — it writes no session file and has no idle seal, erases an expired session file in its vault directory, and is locked by POST /api/v1/vault/lock or SIGTERM",
      );
    });

    // Model A's line is byte-identical: --session is not a start mode.
    it("--session memory alone meets the at-least-one-mode refusal, its line unchanged", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(run(["--session", "memory"])).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls[0]).toEqual([AT_LEAST_ONE]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });
  });

  // ── --issue-token (the issuer-side token rotation) ─────────────

  describe("--issue-token", () => {
    const platform = process.platform;
    let dir: string;

    /** A spec for `agent`, its token file in this row's own directory. */
    function spec(agent: string, extra = ""): string {
      return `agent=${agent},file=${join(dir, `${agent}.jwt`)},scope=use,secrets=db-*${extra}`;
    }

    /** What the parser makes of `spec(agent)`. */
    function parsed(agent: string, ttlMinutes = 1440): Record<string, unknown> {
      return {
        agent,
        file: join(dir, `${agent}.jwt`),
        scope: ["use"],
        secrets: ["db-*"],
        ttlMinutes,
      };
    }

    const DAEMON = "S-1-5-21-1-2-3-1001";
    const ace = (sid: string, rights: number) => ({
      allow: true,
      sid,
      rights,
      inherited: true,
      inheritance: 3,
      propagation: 0,
    });
    const TRUSTED = [DAEMON, "S-1-5-18", "S-1-5-32-544"].map((sid) => ace(sid, 0x1f01ff));
    const listing = (rules = TRUSTED) => ({ user: DAEMON, owner: DAEMON, account: null, rules });

    /** The token directory listed as a mkdtemp directory on win32 — the trusted three alone, the agent naming no local account; on a win32 host the row takes win32's judgement, since the POSIX ladder reads `process.geteuid`, which Windows lacks. */
    function trustedThreeListing(): void {
      if (platform === "win32") stubPlatform("win32");
      vi.mocked(listWindowsAclSync).mockImplementation(() => listing());
    }

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-issue-token-"));
      stubPlatform("linux");
    });

    afterEach(() => {
      vi.mocked(listWindowsAclSync).mockReset();
      stubPlatform(platform);
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    it("one spec: the scheduler is built on the memory-mode engine with the parsed spec and started before any listener", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const { startServer } = await import("@harpoc/rest-api");
      const { TokenRotationScheduler } = await import("@harpoc/core");
      trustedThreeListing();

      await run(["--session", "memory", "--rest", "--issue-token", spec("alice")]);

      expect(vi.mocked(loadUnlockedEngine).mock.calls).toEqual([
        ["/mock/.harpoc", { sessionMode: "memory" }],
      ]);
      expect(rotationSchedulerCtorCalls).toEqual([
        {
          engine: mockEngine,
          specs: [parsed("alice")],
          options: { onError: expect.any(Function), onRotate: expect.any(Function) },
        },
      ]);
      expect(mockRotationScheduler.start).toHaveBeenCalledTimes(1);
      const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
      const [built] = vi.mocked(TokenRotationScheduler).mock.invocationCallOrder;
      const [started] = mockRotationScheduler.start.mock.invocationCallOrder;
      const [served] = vi.mocked(startServer).mock.invocationCallOrder;
      expect(loaded as number).toBeLessThan(built as number);
      expect(built as number).toBeLessThan(started as number);
      expect(started as number).toBeLessThan(served as number);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["[harpoc] token rotation: 1 token file written (alice), re-minted at half its TTL"],
      ]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("the listeners wait for the first mint: startServer is not called before start() resolves", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      trustedThreeListing();
      let release: () => void = () => undefined;
      mockRotationScheduler.start.mockReturnValueOnce(
        new Promise<void>((resolve) => {
          release = resolve;
        }),
      );

      const started = run(["--session", "memory", "--rest", "--issue-token", spec("alice")]);
      await vi.waitFor(() => expect(mockRotationScheduler.start).toHaveBeenCalledTimes(1));
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(startServer).toHaveBeenCalledTimes(0);
      release();
      await started;

      expect(startServer).toHaveBeenCalledTimes(1);
    });

    it("two specs: one scheduler for both, in order; the line names both agents", async () => {
      trustedThreeListing();
      await run([
        "--session",
        "memory",
        "--rest",
        "--issue-token",
        spec("alice"),
        "--issue-token",
        spec("bob", ",ttl=60"),
      ]);

      expect(rotationSchedulerCtorCalls.map((call) => call.specs)).toEqual([
        [parsed("alice"), parsed("bob", 60)],
      ]);
      expect(spies.errorSpy).toHaveBeenCalledWith(
        "[harpoc] token rotation: 2 token files written (alice, bob), each re-minted at half its TTL",
      );
    });

    // A consumer of the proxy alone uses the token there: no listener couples with --issue-token.
    it("beside --proxy alone the rotation starts before the proxy listens", async () => {
      trustedThreeListing();
      await run(["--session", "memory", "--proxy", "--issue-token", spec("alice")]);

      const [started] = mockRotationScheduler.start.mock.invocationCallOrder;
      const [listening] = mockEgressProxy.listenTcp.mock.invocationCallOrder;
      expect(started as number).toBeLessThan(listening as number);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("a refused first mint is a start failure: the code's line, exit 1, the engine destroyed, no listener", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const refusal = VaultError.agentNotFound("alice");
      mockRotationScheduler.start.mockRejectedValueOnce(refusal);
      trustedThreeListing();

      await expect(
        run(["--session", "memory", "--rest", "--issue-token", spec("alice")]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        [`Error: [AGENT_NOT_FOUND] ${refusal.message}`],
      ]);
      expect(startServer).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    });

    /** The scheduler's start as it runs beside an inactive agent: `skipped` heard by onError, every other spec written. */
    function startSkipping(...skipped: string[]): void {
      mockRotationScheduler.start.mockImplementationOnce(async (): Promise<void> => {
        const built = rotationSchedulerCtorCalls[0];
        const options = built?.options as {
          onError: (spec: unknown, err: unknown) => void;
          onRotate: (spec: unknown, jti: string) => void;
        };
        for (const spec of built?.specs as { agent: string }[]) {
          if (skipped.includes(spec.agent)) {
            options.onError(spec, VaultError.agentInactive(spec.agent));
          } else {
            options.onRotate(spec, "jti");
          }
        }
      });
    }

    it("an inactive agent's first mint skipped: the re-mint's warning, the line counting the two files written, the listeners started", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      trustedThreeListing();
      startSkipping("bob");

      await run([
        "--session",
        "memory",
        "--rest",
        "--issue-token",
        spec("alice"),
        "--issue-token",
        spec("bob"),
        "--issue-token",
        spec("carol"),
      ]);

      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["Warning: --issue-token agent=bob: AGENT_INACTIVE"],
        [
          "[harpoc] token rotation: 2 token files written (alice, carol), each re-minted at half its TTL",
        ],
      ]);
      expect(startServer).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("the one spec's agent inactive: its warning, a line that no token file was written, the listeners started", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      trustedThreeListing();
      startSkipping("alice");

      await run(["--session", "memory", "--rest", "--issue-token", spec("alice")]);

      expect(spies.errorSpy.mock.calls).toEqual([
        [BUILD_LINE],
        [MEMORY_SESSION],
        ["Warning: --issue-token agent=alice: AGENT_INACTIVE"],
        ["[harpoc] token rotation: no token file written"],
      ]);
      expect(startServer).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("SIGTERM stops the rotation first: before the refresh drain, every stop row and destroy", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      trustedThreeListing();

      await run([
        "--session",
        "memory",
        "--rest",
        "--oauth-refresh",
        "--issue-token",
        spec("alice"),
      ]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

      expect(mockRotationScheduler.stop).toHaveBeenCalledTimes(1);
      const rotationStop = mockRotationScheduler.stop.mock.invocationCallOrder[0] as number;
      const refreshStop = mockScheduler.stop.mock.invocationCallOrder[0] as number;
      const restRow = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(rotationStop).toBeLessThan(refreshStop);
      expect(refreshStop).toBeLessThan(restRow);
      expect(restRow).toBeLessThan(destroy);

      onSpy.mockRestore();
    });

    it("the shutdown awaits the rotation's stop: nothing else stops while a mint is in flight", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      trustedThreeListing();
      let releaseStop: () => void = () => undefined;
      mockRotationScheduler.stop.mockReturnValueOnce(
        new Promise<void>((resolve) => {
          releaseStop = resolve;
        }),
      );

      await run(["--session", "memory", "--rest", "--issue-token", spec("alice")]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(mockRotationScheduler.stop).toHaveBeenCalled());
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(0);

      releaseStop();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

      onSpy.mockRestore();
    });

    it("onError prints the agent and the code alone, a non-VaultError as INTERNAL_ERROR; silent once shutdown began", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      trustedThreeListing();
      const needle = "needle-4a1f-not-for-stderr";

      await run(["--session", "memory", "--rest", "--issue-token", spec("alice")]);
      const specs = rotationSchedulerCtorCalls[0]?.specs as unknown[];
      const options = rotationSchedulerCtorCalls[0]?.options as {
        onError: (spec: unknown, err: unknown) => void;
      };
      spies.errorSpy.mockClear();
      options.onError(specs[0], new VaultError(ErrorCode.TOKEN_REVOKED, `Token revoked ${needle}`));
      options.onError(specs[0], new Error(`EACCES: open '${needle}.tmp'`));
      options.onError(specs[0], needle);
      expect(spies.stderr().includes(needle)).toBe(false);
      expect(spies.errorSpy.mock.calls).toEqual([
        ["Warning: --issue-token agent=alice: TOKEN_REVOKED"],
        ["Warning: --issue-token agent=alice: INTERNAL_ERROR"],
        ["Warning: --issue-token agent=alice: INTERNAL_ERROR"],
      ]);

      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
      spies.errorSpy.mockClear();
      options.onError(specs[0], VaultError.vaultLocked());
      expect(spies.errorSpy).toHaveBeenCalledTimes(0);

      onSpy.mockRestore();
    });

    it("a spec over the token cap is refused INVALID_INPUT naming ttl, before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(
        run(["--session", "memory", "--rest", "--issue-token", spec("alice", ",ttl=1441")]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        ["Error: [INVALID_INPUT] --issue-token: ttl exceeds the 24 h token cap (1440)"],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    it("a missing token-file directory is refused INVALID_INPUT naming the file, before the vault opens", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const missing = join(dir, "missing", "alice.jwt");

      await expect(
        run([
          "--session",
          "memory",
          "--rest",
          "--issue-token",
          `agent=alice,file=${missing},scope=use,secrets=db-*`,
        ]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          `Error: [INVALID_INPUT] --issue-token: file ${missing}: no such directory: ${join(dir, "missing")}`,
        ],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    });

    it("the directory is checked after the option parses: a port typo reports the port", async () => {
      const missing = join(dir, "missing", "alice.jwt");

      await expect(
        run([
          "--session",
          "memory",
          "--rest",
          "--port",
          "abc",
          "--issue-token",
          `agent=alice,file=${missing},scope=use,secrets=db-*`,
        ]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        'Error: [INVALID_INPUT] Invalid port "abc". Must be 1-65535.',
      ]);
    });

    const STARTS = [
      { label: "--issue-token alone", argv: (s: string) => ["--rest", "--issue-token", s] },
      {
        label: "with --runtime-dir",
        argv: (s: string) => ["--rest", "--runtime-dir", dir, "--issue-token", s],
      },
      { label: "under --proxy", argv: (s: string) => ["--proxy", "--issue-token", s] },
    ];

    it.skipIf(process.platform === "win32").each(STARTS)(
      "$label: a token directory at 0755 is refused INVALID_INPUT naming it, before the vault opens (chmod; POSIX)",
      async ({ argv }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        const { TokenRotationScheduler } = await import("@harpoc/core");
        const tokenDir = join(dir, "alice");
        mkdirSync(tokenDir);
        chmodSync(tokenDir, 0o755);
        const file = join(tokenDir, "token.jwt");

        await expect(
          run(["--session", "memory", ...argv(`agent=alice,file=${file},scope=use,secrets=db-*`)]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --issue-token: file ${file}: mode 0755 is not 0750 or stricter (group-writable or world-accessible): ${tokenDir}`,
          ],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(TokenRotationScheduler).toHaveBeenCalledTimes(0);
        expect(createEgressProxy).toHaveBeenCalledTimes(0);
      },
    );

    it.each(STARTS)(
      "$label on Windows (the platform stubbed): a token directory whose access list grants Users is refused INVALID_INPUT naming it, before the vault opens",
      async ({ argv }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const { createEgressProxy } = await import("@harpoc/egress-proxy");
        const { TokenRotationScheduler } = await import("@harpoc/core");
        stubPlatform("win32");
        const tokenDir = join(dir, "alice");
        mkdirSync(tokenDir);
        const file = join(tokenDir, "token.jwt");
        vi.mocked(listWindowsAclSync).mockImplementation((path) =>
          listing(path === tokenDir ? [...TRUSTED, ace("S-1-5-32-545", 0x1200a9)] : TRUSTED),
        );

        await expect(
          run(["--session", "memory", ...argv(`agent=alice,file=${file},scope=use,secrets=db-*`)]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --issue-token: file ${file}: the access list grants S-1-5-32-545 0x001200A9 (inherited); only this process's account, SYSTEM, Administrators may hold a grant (no local account is named "alice"): ${tokenDir}`,
          ],
        ]);
        expect(listWindowsAclSync).toHaveBeenCalledWith(tokenDir, { account: "alice" });
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(TokenRotationScheduler).toHaveBeenCalledTimes(0);
        expect(createEgressProxy).toHaveBeenCalledTimes(0);
      },
    );

    // Not refused on win32: the token file inherits the consumer directory's access list.
    it("on Windows --issue-token builds and starts the scheduler as on Linux", async () => {
      const { TokenRotationScheduler } = await import("@harpoc/core");
      stubPlatform("win32");
      trustedThreeListing();

      await run(["--session", "memory", "--rest", "--issue-token", spec("alice")]);

      expect(TokenRotationScheduler).toHaveBeenCalledTimes(1);
      expect(rotationSchedulerCtorCalls[0]?.specs).toEqual([parsed("alice")]);
      expect(mockRotationScheduler.start).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("on Windows a spec typo still names its field: the grammar precedes the platform", async () => {
      stubPlatform("win32");

      await expect(
        run(["--session", "memory", "--rest", "--issue-token", "agent=alice"]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          "Error: [INVALID_INPUT] --issue-token: file is missing (agent, file, scope and secrets are required)",
        ],
      ]);
    });

    // Model A's line is byte-identical: --issue-token is not a start mode.
    it("--issue-token is not a start mode: beside --session memory alone it meets the at-least-one line", async () => {
      const { TokenRotationScheduler } = await import("@harpoc/core");

      await expect(run(["--session", "memory", "--issue-token", spec("alice")])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.errorSpy.mock.calls[0]).toEqual([
        "Error: At least one of --mcp, --mcp-http, --rest, --oauth-refresh or --cert-renew is required.",
      ]);
      expect(TokenRotationScheduler).toHaveBeenCalledTimes(0);
    });
  });

  // ── --backup-dir (the scheduled copies) ────────────────────────

  describe("--backup-dir", () => {
    const FLAG_AS_PATH =
      "Error: [INVALID_INPUT] --backup-dir: a flag, not a path (give a path that starts with a dash as ./-name)";
    const AT_LEAST_ONE =
      "Error: At least one of --mcp, --mcp-http, --rest, --oauth-refresh or --cert-renew is required.";
    let dir: string;

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-backup-dir-"));
    });

    afterEach(() => {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    it.each([
      { argv: ["--backup-dir", "--rest"], line: FLAG_AS_PATH },
      { argv: ["--rest", "--backup-dir=-x"], line: FLAG_AS_PATH },
      {
        argv: ["--rest", "--backup-dir", ""],
        line: "Error: [INVALID_INPUT] --backup-dir: empty path",
      },
      {
        argv: ["--rest", "--backup-dir", "  "],
        line: "Error: [INVALID_INPUT] --backup-dir: empty path",
      },
    ])(
      "refuses $argv first, before the transport check, the directory's judgement or the vault",
      async ({ argv, line }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(run(argv)).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[line]]);
        expect(assertOwnerOnlyDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(BackupScheduler).toHaveBeenCalledTimes(0);
      },
    );

    const BOUNDS = [
      {
        flag: "--backup-interval",
        value: "4",
        line: 'Invalid backup interval "4". Must be 5-10080.',
      },
      {
        flag: "--backup-interval",
        value: "10081",
        line: 'Invalid backup interval "10081". Must be 5-10080.',
      },
      {
        flag: "--backup-interval",
        value: "1e3",
        line: 'Invalid backup interval "1e3". Must be 5-10080.',
      },
      { flag: "--backup-keep", value: "0", line: 'Invalid backup keep count "0". Must be 1-365.' },
      {
        flag: "--backup-keep",
        value: "366",
        line: 'Invalid backup keep count "366". Must be 1-365.',
      },
    ];

    it.each(BOUNDS)(
      "$flag $value beside --backup-dir is refused INVALID_INPUT naming the range, before the directory's judgement or the vault",
      async ({ flag, value, line }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(
          run(["--session", "memory", "--rest", "--backup-dir", dir, flag, value]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${line}`]]);
        expect(assertOwnerOnlyDir).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    it.each(BOUNDS)(
      "$flag $value without --backup-dir is refused INVALID_INPUT: $flag requires --backup-dir",
      async ({ flag, value }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

        await expect(run(["--session", "memory", "--rest", flag, value])).rejects.toThrow(
          "process.exit",
        );
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [`Error: [INVALID_INPUT] ${flag} requires --backup-dir`],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    it("a start with nothing but the backup flags is refused as a start without a service", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await expect(
        run([
          "--session",
          "memory",
          "--backup-dir",
          dir,
          "--backup-interval",
          "60",
          "--backup-keep",
          "3",
        ]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy.mock.calls[0]).toEqual([AT_LEAST_ONE]);
      expect(assertOwnerOnlyDir).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
    });

    it("the backup directory is judged before the vault opens: a refused directory leaves the loader uncalled", async () => {
      const { loadUnlockedEngine, unlockEngineWithKey } = await import("../utils/vault-loader.js");
      const refusal = VaultError.invalidInput(
        `--backup-dir: mode 0755 is not 0700 (group- or world-accessible): ${resolve(dir)}`,
      );
      vi.mocked(assertOwnerOnlyDir).mockImplementationOnce(() => {
        throw refusal;
      });

      await expect(run(["--session", "memory", "--rest", "--backup-dir", dir])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${refusal.message}`]]);
      expect(vi.mocked(assertOwnerOnlyDir).mock.calls).toEqual([[resolve(dir), "--backup-dir"]]);
      const [walked] = vi.mocked(assertHeldDir).mock.invocationCallOrder;
      const [judged] = vi.mocked(assertOwnerOnlyDir).mock.invocationCallOrder;
      expect(walked as number).toBeLessThan(judged as number);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(vi.mocked(unlockEngineWithKey).mock.calls.length).toBe(0);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
    });

    it("the directories above the backup directory are judged before it and before the vault opens: a refused chain leaves the loader uncalled", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const refusal = VaultError.invalidInput(
        `--backup-dir: a directory on its path can be changed by another account: ${resolve(dir)}`,
      );
      vi.mocked(assertHeldDir).mockRejectedValueOnce(refusal);

      await expect(run(["--session", "memory", "--rest", "--backup-dir", dir])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${refusal.message}`]]);
      expect(vi.mocked(assertHeldDir).mock.calls).toEqual([[resolve(dir), "--backup-dir"]]);
      expect(vi.mocked(assertOwnerOnlyDir).mock.calls).toEqual([[resolve(dir), "--backup-dir"]]);
      const [walked] = vi.mocked(assertHeldDir).mock.invocationCallOrder;
      const [judged] = vi.mocked(assertOwnerOnlyDir).mock.invocationCallOrder;
      expect(walked as number).toBeLessThan(judged as number);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
    });

    it("a backup directory that is not closed, under directories that are not held, is refused with its own refusal", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const own = VaultError.invalidInput(
        `--backup-dir: mode 0750 is not 0700 (group- or world-accessible): ${resolve(dir)}`,
      );
      vi.mocked(assertHeldDir).mockRejectedValueOnce(
        VaultError.invalidInput(
          `--backup-dir: a directory on its path can be changed by another account: ${resolve(dir)}`,
        ),
      );
      vi.mocked(assertOwnerOnlyDir).mockImplementationOnce(() => {
        throw own;
      });

      await expect(run(["--session", "memory", "--rest", "--backup-dir", dir])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${own.message}`]]);
      expect(vi.mocked(assertOwnerOnlyDir).mock.calls).toEqual([[resolve(dir), "--backup-dir"]]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
    });

    it("the backup directory is judged closed at the path its links lead to, once the directories above it are held", async () => {
      const led = join(dir, "led");
      vi.mocked(assertHeldDir).mockResolvedValueOnce(led);

      await run(["--session", "memory", "--rest", "--backup-dir", dir]);

      expect(vi.mocked(assertUnlinkedDir).mock.calls).toEqual([[resolve(dir), "--backup-dir"]]);
      expect(vi.mocked(assertHeldDir).mock.calls).toEqual([[resolve(dir), "--backup-dir"]]);
      expect(vi.mocked(assertOwnerOnlyDir).mock.calls).toEqual([[led, "--backup-dir"]]);
      const [shaped] = vi.mocked(assertUnlinkedDir).mock.invocationCallOrder;
      const [walked] = vi.mocked(assertHeldDir).mock.invocationCallOrder;
      const [judged] = vi.mocked(assertOwnerOnlyDir).mock.invocationCallOrder;
      expect(shaped as number).toBeLessThan(walked as number);
      expect(walked as number).toBeLessThan(judged as number);
      expect(backupSchedulerCtorCalls[0]?.options["dir"]).toBe(resolve(dir));
    });

    it("a backup directory that is a link, or none, is refused before the directories above it are judged", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
      const refusal = VaultError.invalidInput(
        `--backup-dir: the path is a symbolic link or junction, not a directory: ${resolve(dir)}`,
      );
      vi.mocked(assertUnlinkedDir).mockImplementationOnce(() => {
        throw refusal;
      });

      await expect(run(["--session", "memory", "--rest", "--backup-dir", dir])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${refusal.message}`]]);
      expect(assertHeldDir).toHaveBeenCalledTimes(0);
      expect(assertOwnerOnlyDir).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
    });

    /** A closed directory under `open`, which another account can change (0777, or on win32 a delete grant for Users). */
    async function closedUnderOpen(): Promise<string> {
      const open = join(dir, "open");
      mkdirSync(open);
      if (REAL_PLATFORM === "win32") icacls(open, "/grant", "*S-1-5-32-545:(D)");
      else chmodSync(open, 0o777);
      const closed = join(open, "backups");
      mkdirSync(closed, { mode: 0o700 });
      // The real core loads its native modules for the platform it reads.
      stubPlatform(REAL_PLATFORM);
      const actual = await vi.importActual<typeof import("@harpoc/core")>("@harpoc/core");
      vi.mocked(assertOwnerOnlyDir).mockImplementationOnce(actual.assertOwnerOnlyDir);
      vi.mocked(assertHeldDir).mockImplementationOnce(actual.assertHeldDir);
      return closed;
    }

    // POSIX modes; the win32 arm below grants a delete.
    it.skipIf(REAL_PLATFORM === "win32")(
      "a 0700 directory under a 0777 directory that is not sticky is refused before the vault opens (POSIX)",
      async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const closed = await closedUnderOpen();

        await expect(
          run(["--session", "memory", "--rest", "--backup-dir", closed]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --backup-dir: a directory on its path can be changed by another account: ${closed}`,
          ],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(BackupScheduler).toHaveBeenCalledTimes(0);
      },
    );

    // The win32 arm of the row above: Users may delete the directory above the closed one.
    it.runIf(REAL_PLATFORM === "win32")(
      "on win32 a closed directory under a directory another account can delete is refused before the vault opens",
      async () => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        const closed = await closedUnderOpen();

        await expect(
          run(["--session", "memory", "--rest", "--backup-dir", closed]),
        ).rejects.toThrow("process.exit");
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(spies.errorSpy.mock.calls).toEqual([
          [
            `Error: [INVALID_INPUT] --backup-dir: a directory on its path can be changed by another account: ${closed}`,
          ],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(BackupScheduler).toHaveBeenCalledTimes(0);
      },
    );

    it("the scheduler gets the directory, the interval in milliseconds and the keep count; it is built and started once the vault is open", async () => {
      const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

      await run([
        "--session",
        "memory",
        "--rest",
        "--backup-dir",
        dir,
        "--backup-interval",
        "60",
        "--backup-keep",
        "3",
      ]);

      expect(backupSchedulerCtorCalls).toEqual([
        {
          engine: mockEngine,
          options: {
            dir: resolve(dir),
            intervalMs: 3_600_000,
            keep: 3,
            label: "--backup-dir",
            onError: expect.any(Function),
          },
        },
      ]);
      expect(mockBackupScheduler.start).toHaveBeenCalledTimes(1);
      const [judged] = vi.mocked(assertOwnerOnlyDir).mock.invocationCallOrder;
      const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
      const [built] = vi.mocked(BackupScheduler).mock.invocationCallOrder;
      const [started] = mockBackupScheduler.start.mock.invocationCallOrder;
      expect(judged as number).toBeLessThan(loaded as number);
      expect(loaded as number).toBeLessThan(built as number);
      expect(built as number).toBeLessThan(started as number);
      expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE], [MEMORY_SESSION]]);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("the scheduler's defaults: one copy a day, seven kept", async () => {
      await run(["--session", "memory", "--rest", "--backup-dir", dir]);

      expect(backupSchedulerCtorCalls.map((call) => call.options)).toEqual([
        {
          dir: resolve(dir),
          intervalMs: 86_400_000,
          keep: 7,
          label: "--backup-dir",
          onError: expect.any(Function),
        },
      ]);
      expect(mockBackupScheduler.start).toHaveBeenCalledTimes(1);
    });

    it("a relative --backup-dir is judged and scheduled as resolved against the working directory", async () => {
      await run(["--session", "memory", "--rest", "--backup-dir", "harpoc-backups"]);

      expect(vi.mocked(assertOwnerOnlyDir).mock.calls).toEqual([
        [resolve("harpoc-backups"), "--backup-dir"],
      ]);
      expect(backupSchedulerCtorCalls[0]?.options["dir"]).toBe(resolve("harpoc-backups"));
    });

    it("without --backup-dir no directory is judged and no scheduler is built", async () => {
      await run(["--session", "memory", "--rest"]);

      expect(assertOwnerOnlyDir).toHaveBeenCalledTimes(0);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
      expect(mockBackupScheduler.start).toHaveBeenCalledTimes(0);
    });

    it("the scheduler's error prints the code alone and nothing once the stop began", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      const needle = "needle-7c3e-not-for-stderr";

      await run(["--session", "memory", "--rest", "--backup-dir", dir]);
      const options = backupSchedulerCtorCalls[0]?.options as { onError: (err: unknown) => void };
      spies.errorSpy.mockClear();
      options.onError(new VaultError(ErrorCode.DATABASE_ERROR, `copy failed at ${needle}`));
      options.onError(new Error(`ENOSPC: write '${needle}.tmp'`));
      options.onError(needle);
      expect(spies.stderr().includes(needle)).toBe(false);
      expect(spies.errorSpy.mock.calls).toEqual([
        ["Warning: --backup-dir: DATABASE_ERROR"],
        ["Warning: --backup-dir: INTERNAL_ERROR"],
        ["Warning: --backup-dir: INTERNAL_ERROR"],
      ]);

      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
      spies.errorSpy.mockClear();
      options.onError(VaultError.vaultLocked());
      expect(spies.errorSpy).toHaveBeenCalledTimes(0);

      onSpy.mockRestore();
    });

    it("stopAll stops the backup scheduler after the renewal scheduler and before a listener closes, and awaits its stop before any stop row or the engine's destroy", async () => {
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseStop: () => void = () => undefined;
      mockBackupScheduler.stop.mockReturnValueOnce(
        new Promise<void>((resolveStop) => {
          releaseStop = resolveStop;
        }),
      );

      await run(["--session", "memory", "--rest", "--cert-renew", "--backup-dir", dir]);
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      await vi.waitFor(() => expect(mockBackupScheduler.stop).toHaveBeenCalledTimes(1));
      await new Promise<void>((resolveTick) => setImmediate(resolveTick));
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(0);
      expect(mockRestServer.close).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(0);

      releaseStop();
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
      const renewalStop = mockRenewalScheduler.stop.mock.invocationCallOrder[0] as number;
      const backupStop = mockBackupScheduler.stop.mock.invocationCallOrder[0] as number;
      const restRow = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
      const restClose = mockRestServer.close.mock.invocationCallOrder[0] as number;
      const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
      expect(renewalStop).toBeLessThan(backupStop);
      expect(backupStop).toBeLessThan(restRow);
      expect(restRow).toBeLessThan(restClose);
      expect(restClose).toBeLessThan(destroy);

      onSpy.mockRestore();
    });

    it("a stop that begins during the start builds no backup scheduler", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      const onSpy = vi.spyOn(process, "on");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let releaseListen: (server: typeof mockRestServer) => void = () => undefined;
      (startServer as unknown as Mock).mockReturnValueOnce(
        new Promise<typeof mockRestServer>((resolveListen) => {
          releaseListen = resolveListen;
        }),
      );

      const started = run(["--session", "memory", "--rest", "--backup-dir", dir]);
      await vi.waitFor(() => expect(startServer).toHaveBeenCalledTimes(1));
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      releaseListen(mockRestServer);
      await started;
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

      expect(spies.exitSpy.mock.calls).toEqual([[0]]);
      expect(mockEngine.auditServerStop.mock.calls).toEqual([
        [expect.objectContaining({ transport: "rest", port: 3000, trigger: "SIGTERM" })],
      ]);
      expect(mockRestServer.close).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
      expect(mockBackupScheduler.start).toHaveBeenCalledTimes(0);

      onSpy.mockRestore();
    });

    it("the MCP listener's onListenerError while REST's start is pending builds no backup scheduler: the http and rest rows listener_failed, the listener's line, exit 1 from the teardown", async () => {
      const { startMcpHttpServer } = await import("@harpoc/mcp-server");
      const { startServer } = await import("@harpoc/rest-api");
      const watched = watchUnhandled();
      try {
        let releaseListen: (server: typeof mockRestServer) => void = () => undefined;
        (startServer as unknown as Mock).mockReturnValueOnce(
          new Promise<typeof mockRestServer>((resolveListen) => {
            releaseListen = resolveListen;
          }),
        );

        const started = run(["--session", "memory", "--mcp-http", "--rest", "--backup-dir", dir]);
        await vi.waitFor(() => expect(startServer).toHaveBeenCalledTimes(1));
        const onListenerError = vi.mocked(startMcpHttpServer).mock.calls[0]?.[0].onListenerError;
        expect(onListenerError).toBeTypeOf("function");
        onListenerError?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        releaseListen(mockRestServer);
        await started;
        await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
        await new Promise<void>((resolveTick) => setImmediate(resolveTick));

        expect(BackupScheduler).toHaveBeenCalledTimes(0);
        expect(mockBackupScheduler.start).toHaveBeenCalledTimes(0);
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(watched.rejections).toEqual([new Error("process.exit")]);
        expect(watched.exceptions.length).toBe(0);
        expect(mockEngine.auditServerStop.mock.calls).toEqual([
          [expect.objectContaining({ transport: "http", trigger: "listener_failed" })],
          [expect.objectContaining({ transport: "rest", trigger: "listener_failed" })],
        ]);
        expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
          "Error: [INTERNAL_ERROR] MCP Streamable HTTP: the listener on 127.0.0.1:3001 failed (ENOBUFS)",
        ]);
      } finally {
        watched.stop();
      }
    });

    it("the REST listener's onListenerError behind the last listener's start, the start still going on, acts at once and builds no backup scheduler: the rest row before the start goes on, the listener's line, one destroy, exit 1", async () => {
      const { startServer } = await import("@harpoc/rest-api");
      spies.exitSpy.mockImplementation(() => undefined as never);
      let rowsAtOnce: unknown[] = [];
      mockRenewalScheduler.start.mockImplementationOnce(() => {
        vi.mocked(startServer).mock.calls[0]?.[0].onListenerError?.(
          new VaultError(
            ErrorCode.INTERNAL_ERROR,
            "REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
            { errno: "ENOBUFS" },
          ),
        );
        rowsAtOnce = [...mockEngine.auditServerStop.mock.calls];
      });

      await run(["--session", "memory", "--rest", "--cert-renew", "--backup-dir", dir]);
      await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());
      await new Promise<void>((resolveTick) => setImmediate(resolveTick));

      expect(rowsAtOnce).toEqual([
        [expect.objectContaining({ transport: "rest", port: 3000, trigger: "listener_failed" })],
      ]);
      expect(BackupScheduler).toHaveBeenCalledTimes(0);
      expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(1);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls.at(-1)).toEqual([
        "Error: [INTERNAL_ERROR] REST API: the listener on 127.0.0.1:3000 failed (ENOBUFS)",
      ]);
    });

    it("the --session help names --backup-dir among the flags that need the memory session", () => {
      expect(startOption("--session")?.description).toContain(
        "(required by --issue-token, --unlock-credential, --unlock-key-file, --unlock-key-dpapi, --proxy, --ssh-agent and --backup-dir)",
      );
    });
  });

  // ── The daemon's declaration (every start) ──────────────────────

  describe("the daemon's declaration", () => {
    const platform = process.platform;
    const DAEMON = "S-1-5-21-1-2-3-1001";
    const TRUSTED = [DAEMON, "S-1-5-18", "S-1-5-32-544"].map((sid) => ({
      allow: true,
      sid,
      rights: 0x1f01ff,
      inherited: true,
      inheritance: 3,
      propagation: 0,
    }));
    const key = new Uint8Array(32);
    let dir: string;

    /** The runtime and token directory listed as a mkdtemp directory on win32 — the trusted three alone; on a win32 host the row takes win32's judgement, since the POSIX ladder reads `process.geteuid`, which Windows lacks. */
    function trustedThreeListing(): void {
      if (platform === "win32") stubPlatform("win32");
      vi.mocked(listWindowsAclSync).mockImplementation(() => ({
        user: DAEMON,
        owner: DAEMON,
        account: null,
        rules: TRUSTED,
      }));
    }

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "harpoc-server-daemon-"));
      mockUnlockKeySource.readUnlockKeyFile.mockResolvedValue(key);
      mockUnlockKeySource.readUnlockCredential.mockResolvedValue(key);
      mockUnlockKeySource.readUnlockKeyDpapi.mockResolvedValue(key);
    });

    afterEach(() => {
      vi.unstubAllEnvs();
      vi.mocked(listWindowsAclSync).mockReset();
      mockUnlockKeySource.readUnlockKeyFile.mockReset();
      mockUnlockKeySource.readUnlockCredential.mockReset();
      mockUnlockKeySource.readUnlockKeyDpapi.mockReset();
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    it.each([
      {
        label: "--rest",
        argv: ["--rest"],
        served: async (): Promise<number | undefined> =>
          vi.mocked((await import("@harpoc/rest-api")).startServer).mock.invocationCallOrder[0],
        stderr: [[BUILD_LINE]],
      },
      {
        label: "--mcp (standard input alone)",
        argv: ["--mcp"],
        served: async (): Promise<number | undefined> =>
          vi.mocked((await import("@modelcontextprotocol/server/stdio")).serveStdio).mock
            .invocationCallOrder[0],
        stderr: [[BUILD_LINE], ["[harpoc] MCP server running on stdio"]],
      },
    ])(
      "every start declares the daemon: a file-mode $label start declares no path and the loader still gets the vault directory alone",
      async ({ argv, served, stderr }) => {
        const { loadUnlockedEngine } = await import("../utils/vault-loader.js");
        vi.stubEnv("CREDENTIALS_DIRECTORY", join(dir, "credentials"));

        await run(argv);

        expect(mockEngine.declareDaemon.mock.calls).toEqual([
          [{ protectedDirs: [], protectedFiles: [] }],
        ]);
        expect(vi.mocked(loadUnlockedEngine).mock.calls).toEqual([["/mock/.harpoc"]]);
        const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
        const [declared] = mockEngine.declareDaemon.mock.invocationCallOrder;
        expect(loaded as number).toBeLessThan(declared as number);
        expect(declared as number).toBeLessThan((await served()) as number);
        expect(spies.errorSpy.mock.calls).toEqual(stderr);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      },
    );

    it("a memory-mode start declares exactly the paths it was given: the runtime directory, the credentials directory, the backup directory, each token file and the launch token's file", async () => {
      const { unlockEngineWithKey } = await import("../utils/vault-loader.js");
      trustedThreeListing();
      const credentials = join(dir, "credentials");
      const backups = join(dir, "backups");
      const launch = join(dir, "launch.jwt");
      vi.stubEnv("CREDENTIALS_DIRECTORY", credentials);
      const spec = (agent: string): string =>
        `agent=${agent},file=${join(dir, `${agent}.jwt`)},scope=use,secrets=db-*`;

      await run([
        "--session",
        "memory",
        "--rest",
        "--mcp",
        "--token-file",
        launch,
        "--runtime-dir",
        dir,
        "--unlock-credential",
        "harpoc-unlock",
        "--backup-dir",
        backups,
        "--issue-token",
        spec("alice"),
        "--issue-token",
        spec("bob"),
      ]);

      expect(mockEngine.declareDaemon.mock.calls).toEqual([
        [
          {
            protectedDirs: [resolve(dir), resolve(credentials), resolve(backups)],
            protectedFiles: [
              resolve(join(dir, "alice.jwt")),
              resolve(join(dir, "bob.jwt")),
              resolve(launch),
            ],
          },
        ],
      ]);
      const [unlocked] = vi.mocked(unlockEngineWithKey).mock.invocationCallOrder;
      const [declared] = mockEngine.declareDaemon.mock.invocationCallOrder;
      const [rotation] = mockRotationScheduler.start.mock.invocationCallOrder;
      expect(unlocked as number).toBeLessThan(declared as number);
      expect(declared as number).toBeLessThan(rotation as number);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    });

    it("--unlock-credential without a CREDENTIALS_DIRECTORY in the environment declares no credentials directory", async () => {
      vi.stubEnv("CREDENTIALS_DIRECTORY", undefined);

      await run(["--session", "memory", "--rest", "--unlock-credential", "harpoc-unlock"]);

      expect(mockEngine.declareDaemon.mock.calls).toEqual([
        [{ protectedDirs: [], protectedFiles: [] }],
      ]);
    });

    it("--unlock-key-file declares its file, resolved against the working directory", async () => {
      await run(["--session", "memory", "--rest", "--unlock-key-file", "unlock.key"]);

      expect(mockEngine.declareDaemon.mock.calls).toEqual([
        [{ protectedDirs: [], protectedFiles: [resolve("unlock.key")] }],
      ]);
    });

    it("--unlock-key-dpapi declares its file (the platform stubbed)", async () => {
      stubPlatform("win32");
      const sealed = join(dir, "unlock-key.dpapi");

      await run(["--session", "memory", "--rest", "--unlock-key-dpapi", sealed]);

      expect(mockEngine.declareDaemon.mock.calls).toEqual([
        [{ protectedDirs: [], protectedFiles: [resolve(sealed)] }],
      ]);
    });
  });

  // ── MCP Streamable HTTP mode ────────────────────────────────────

  it("starts MCP Streamable HTTP server with --mcp-http", async () => {
    const { startMcpHttpServer } = await import("@harpoc/mcp-server");

    await run(["--mcp-http"]);

    expect(startMcpHttpServer).toHaveBeenCalledWith({
      engine: mockEngine,
      port: 3001,
      onListenerError: expect.any(Function),
    });
  });

  it("starts MCP Streamable HTTP server with custom port", async () => {
    const { startMcpHttpServer } = await import("@harpoc/mcp-server");

    await run(["--mcp-http", "--mcp-http-port", "8090"]);

    expect(startMcpHttpServer).toHaveBeenCalledWith({
      engine: mockEngine,
      port: 8090,
      onListenerError: expect.any(Function),
    });
  });

  it("starts stdio and Streamable HTTP MCP servers together", async () => {
    const { createStdioServerFactory, startMcpHttpServer } = await import("@harpoc/mcp-server");

    await run(["--mcp", "--mcp-http"]);

    expect(createStdioServerFactory).toHaveBeenCalled();
    expect(startMcpHttpServer).toHaveBeenCalled();
  });

  // ── REST mode ───────────────────────────────────────────────────

  it("starts REST server with --rest", async () => {
    const { startServer } = await import("@harpoc/rest-api");

    await run(["--rest"]);

    expect(startServer).toHaveBeenCalledWith({
      engine: mockEngine,
      port: 3000,
      hostname: "127.0.0.1",
      allowedHosts: [],
      oauthManager: mockRestOAuthManager,
      onListenerError: expect.any(Function),
    });
  });

  it("starts REST server with custom port", async () => {
    const { startServer } = await import("@harpoc/rest-api");

    await run(["--rest", "--port", "8080"]);

    expect(startServer).toHaveBeenCalledWith({
      engine: mockEngine,
      port: 8080,
      hostname: "127.0.0.1",
      allowedHosts: [],
      oauthManager: mockRestOAuthManager,
      onListenerError: expect.any(Function),
    });
  });

  it("constructs the REST OAuth manager through the rest-api factory", async () => {
    const { createDefaultOAuthManager } = await import("@harpoc/rest-api");

    await run(["--rest"]);

    // The owner of the app's background flows must be the CLI, not createApp:
    // an internally-constructed manager has no dispose path on shutdown.
    expect(createDefaultOAuthManager).toHaveBeenCalledTimes(1);
    expect(createDefaultOAuthManager).toHaveBeenCalledWith(mockEngine);
  });

  it("does not construct a REST OAuth manager without --rest (negative control)", async () => {
    const { createDefaultOAuthManager } = await import("@harpoc/rest-api");

    await run(["--mcp-http"]);

    expect(createDefaultOAuthManager).toHaveBeenCalledTimes(0);
  });

  it("SIGINT shutdown cancels pending OAuth flows before destroying the engine", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--rest"]);

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    expect(sigintCall).toBeDefined();
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => {
      expect(spies.exitSpy).toHaveBeenCalledWith(0);
    });
    // A pending authorization-code flow pins a loopback listener and a 5-minute
    // timer, and completes against the store — abort it before the store closes.
    expect(mockRestOAuthManager.cancelPendingFlows).toHaveBeenCalledTimes(1);
    const cancelOrder = mockRestOAuthManager.cancelPendingFlows.mock
      .invocationCallOrder[0] as number;
    const destroyOrder = mockEngine.destroy.mock.invocationCallOrder[0] as number;
    expect(cancelOrder).toBeLessThan(destroyOrder);

    onSpy.mockRestore();
  });

  it("shutdown without --rest cancels nothing (negative control)", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--mcp"]);
    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockRestOAuthManager.cancelPendingFlows).toHaveBeenCalledTimes(0);

    onSpy.mockRestore();
  });

  // ── Web UI ──────────────────────────────────────────────────────

  it("--ui requires --rest", async () => {
    await expect(run(["--ui"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith("Error: --ui requires --rest.");
  });

  it("--rest --ui passes uiDir to startServer, mints the launch token, prints the URL", async () => {
    await run(["--rest", "--ui"]);
    const { startServer } = await import("@harpoc/rest-api");
    const call = (startServer as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as {
      uiDir?: string;
    };
    expect(call.uiDir).toMatch(/web-ui[\\/]dist$/);
    expect(mockEngine.createToken).toHaveBeenCalledWith("web-ui", ["admin"], 24 * 60 * 60 * 1000, {
      principalType: "user",
      label: "web-ui launch",
    });
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "[harpoc] Web UI: http://127.0.0.1:3000/ui#token=mock-launch-jwt",
    );
  });

  it.each<{ host: string; allowed?: string; bound: string; origin: string }>([
    { host: "localhost", bound: "127.0.0.1", origin: "http://127.0.0.1:3000" },
    { host: "LOCALHOST", bound: "::1", origin: "http://[::1]:3000" },
    { host: " localhost ", bound: "127.0.0.1", origin: "http://127.0.0.1:3000" },
    { host: "::1", bound: "::1", origin: "http://[::1]:3000" },
    { host: "[::1]", allowed: "::1", bound: "::1", origin: "http://[::1]:3000" },
    {
      host: "vault.example",
      allowed: "vault.example",
      bound: "192.0.2.10",
      origin: "http://vault.example:3000",
    },
  ])(
    "--rest --ui --host $host, bound to $bound, prints the launch link on $origin",
    async ({ host, allowed, bound, origin }) => {
      mockRestServer.address.mockReturnValue({ address: bound, port: 3000 });
      try {
        const allowedHost = allowed === undefined ? [] : ["--allowed-host", allowed];
        await run(["--rest", "--ui", "--host", host, ...allowedHost]);
        const minted = mockEngine.createToken.mock.results[0]?.value as string;
        const printed = spies.errorSpy.mock.calls.map(([line]) =>
          String(line).replaceAll(minted, "<token>"),
        );
        expect(printed).toEqual([
          BUILD_LINE,
          `[harpoc] Web UI: ${origin}/ui#token=<token>`,
          "[harpoc] The link grants admin access until the token expires (24 h cap). Do not share it.",
        ]);
      } finally {
        mockRestServer.address.mockReset();
      }
    },
  );

  it("SIGTERM while REST's start is pending under --ui mints no launch token and prints no link: REST's row, exit 0", async () => {
    const { startServer } = await import("@harpoc/rest-api");
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);
    let releaseListen: (server: typeof mockRestServer) => void = () => undefined;
    (startServer as unknown as Mock).mockReturnValueOnce(
      new Promise<typeof mockRestServer>((resolveListen) => {
        releaseListen = resolveListen;
      }),
    );

    const started = run(["--rest", "--ui"]);
    await vi.waitFor(() => expect(startServer).toHaveBeenCalledTimes(1));
    const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
    (sigtermCall?.[1] as () => void)();
    releaseListen(mockRestServer);
    await started;
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

    expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy.mock.calls).toEqual([[BUILD_LINE]]);
    expect(mockEngine.auditServerStop.mock.calls).toEqual([
      [expect.objectContaining({ transport: "rest", port: 3000, trigger: "SIGTERM" })],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[0]]);

    onSpy.mockRestore();
  });

  it("--rest without --ui passes no uiDir and mints no token", async () => {
    await run(["--rest"]);
    const { startServer } = await import("@harpoc/rest-api");
    const call = (startServer as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as {
      uiDir?: string;
    };
    expect(call.uiDir).toBeUndefined();
    expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
  });

  it("--ui-token-ttl requires --ui", async () => {
    await expect(run(["--rest", "--ui-token-ttl", "10"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith("Error: --ui-token-ttl requires --ui.");
  });

  it("--ui-token-ttl refuses a non-integer value", async () => {
    await expect(run(["--rest", "--ui", "--ui-token-ttl", "ten"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "Error: --ui-token-ttl must be a whole number of minutes (>= 1).",
    );
  });

  it("--ui-token-ttl refuses a value over the 24 h cap — never clamps", async () => {
    await expect(run(["--rest", "--ui", "--ui-token-ttl", "1441"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "Error: --ui-token-ttl exceeds the 24 h token cap (1440).",
    );
    expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
  });

  it("--ui-token-ttl mints the launch token with the shortened TTL", async () => {
    await run(["--rest", "--ui", "--ui-token-ttl", "30"]);
    expect(mockEngine.createToken).toHaveBeenCalledWith("web-ui", ["admin"], 30 * 60 * 1000, {
      principalType: "user",
      label: "web-ui launch",
    });
  });

  it.each(["0x10", "1e2", " 5 ", "5.0"])(
    "--ui-token-ttl refuses the non-decimal form %j",
    async (value: string) => {
      await expect(run(["--rest", "--ui", "--ui-token-ttl", value])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.errorSpy).toHaveBeenCalledWith(
        "Error: --ui-token-ttl must be a whole number of minutes (>= 1).",
      );
      expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
    },
  );

  it("--port refuses a hex form", async () => {
    await expect(run(["--rest", "--port", "0x1f90"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      'Error: [INVALID_INPUT] Invalid port "0x1f90". Must be 1-65535.',
    );
  });

  it("the port options are parsed by parseIntOption, not an exit-in-place helper (tripwire)", () => {
    const source = readFileSync(new URL("./server.ts", import.meta.url), "utf8");
    expect(source).not.toContain("function parsePort");
    expect(source).toContain("parseIntOption(");
  });

  it("--ui-token-ttl 1440 is accepted — the boundary equals the 24 h cap", async () => {
    await run(["--rest", "--ui", "--ui-token-ttl", "1440"]);
    expect(mockEngine.createToken).toHaveBeenCalledWith("web-ui", ["admin"], 1440 * 60_000, {
      principalType: "user",
      label: "web-ui launch",
    });
  });

  it("--ui-token-ttl 1 is accepted at the low boundary", async () => {
    await run(["--rest", "--ui", "--ui-token-ttl", "1"]);
    expect(mockEngine.createToken).toHaveBeenCalledWith("web-ui", ["admin"], 60_000, {
      principalType: "user",
      label: "web-ui launch",
    });
  });

  it("--ui-token-ttl 0 is refused", async () => {
    await expect(run(["--rest", "--ui", "--ui-token-ttl", "0"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "Error: --ui-token-ttl must be a whole number of minutes (>= 1).",
    );
    expect(mockEngine.createToken).toHaveBeenCalledTimes(0);
  });

  it("the launch warning names the 24 h cap when the flag is absent", async () => {
    await run(["--rest", "--ui"]);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "[harpoc] The link grants admin access until the token expires (24 h cap). Do not share it.",
    );
  });

  it("the launch warning names the actual validity under --ui-token-ttl", async () => {
    await run(["--rest", "--ui", "--ui-token-ttl", "30"]);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "[harpoc] The link grants admin access until the token expires (30 min). Do not share it.",
    );
  });

  // ── Dual mode ───────────────────────────────────────────────────

  it("starts both MCP and REST with --mcp --rest", async () => {
    const { createStdioServerFactory } = await import("@harpoc/mcp-server");
    const { startServer } = await import("@harpoc/rest-api");

    await run(["--mcp", "--rest"]);

    expect(createStdioServerFactory).toHaveBeenCalled();
    expect(startServer).toHaveBeenCalled();
  });

  it("redirects console.log to stderr in dual mode", async () => {
    await run(["--mcp", "--rest"]);

    // After dual-mode init, console.log should be console.error
    expect(console.log).toBe(console.error);
  });

  // ── OAuth refresh scheduler ─────────────────────────────────────

  it("--oauth-refresh alone is a valid start mode and starts the scheduler", async () => {
    const { TokenRefreshScheduler } = await import("@harpoc/oauth-proxy");

    await run(["--oauth-refresh"]);

    expect(TokenRefreshScheduler).toHaveBeenCalledTimes(1);
    expect(schedulerCtorCalls[0]?.engine).toBe(mockEngine);
    expect(mockScheduler.start).toHaveBeenCalledTimes(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("OAuth token refresh scheduler running"),
    );
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("--rest --oauth-refresh starts both", async () => {
    const { startServer } = await import("@harpoc/rest-api");

    await run(["--rest", "--oauth-refresh"]);

    expect(startServer).toHaveBeenCalled();
    expect(mockScheduler.start).toHaveBeenCalledTimes(1);
  });

  it("--rest alone does not construct a scheduler (negative control)", async () => {
    const { TokenRefreshScheduler } = await import("@harpoc/oauth-proxy");

    await run(["--rest"]);

    expect(TokenRefreshScheduler).toHaveBeenCalledTimes(0);
    expect(mockScheduler.start).toHaveBeenCalledTimes(0);
  });

  // startServer binds first and writes its row after, so a bind that
  // fails rejects instead of killing the process on an unhandled 'error'
  // event. The command's own fatal path is what the operator sees.
  it("a rejected REST bind reaches the fatal path: the error on stderr, exit 1, engine destroyed", async () => {
    const { startServer } = await import("@harpoc/rest-api");
    (startServer as unknown as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
      new VaultError(
        ErrorCode.INVALID_INPUT,
        "REST API: another process is listening on 127.0.0.1:3000 (EADDRINUSE)",
        { errno: "EADDRINUSE" },
      ),
    );

    await expect(run(["--rest"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      "Error: [INVALID_INPUT] REST API: another process is listening on 127.0.0.1:3000 (EADDRINUSE)",
    );
    expect(mockEngine.destroy).toHaveBeenCalled();
  });

  it("onRefreshError prints a Warning: line to stderr: fixed words for a plain Error, a VaultError's own message", async () => {
    await run(["--oauth-refresh"]);

    const options = schedulerCtorCalls[0]?.options as {
      onRefreshError: (secretId: string, err: unknown) => void;
    };
    spies.errorSpy.mockClear();
    options.onRefreshError("secret-1", new Error(MARKER));
    options.onRefreshError("secret-1", Object.assign(new Error(MARKER), { code: "ECONNRESET" }));
    options.onRefreshError(
      "secret-1",
      new VaultError(ErrorCode.OAUTH_REFRESH_FAILED, "the provider refused"),
    );

    expectAbsent(spies.stderr(), MARKER, "stderr");
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Warning: OAuth token refresh failed (secret-1): unexpected failure"],
      ["Warning: OAuth token refresh failed (secret-1): unexpected failure (ECONNRESET)"],
      ["Warning: OAuth token refresh failed (secret-1): the provider refused"],
    ]);
  });

  it("onRefreshError is suppressed once shutdown began", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--oauth-refresh"]);
    const options = schedulerCtorCalls[0]?.options as {
      onRefreshError: (secretId: string, err: unknown) => void;
    };

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

    spies.errorSpy.mockClear();
    // A drain-window failure (e.g. vaultLocked racing the teardown) must not
    // print a spurious warning while the process is already exiting.
    options.onRefreshError("secret-1", new Error("vault locked"));
    expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("Warning:"));

    onSpy.mockRestore();
  });

  it("SIGINT shutdown stops the scheduler before destroying the engine", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--oauth-refresh"]);

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    expect(sigintCall).toBeDefined();
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => {
      expect(spies.exitSpy).toHaveBeenCalledWith(0);
    });
    expect(mockScheduler.stop).toHaveBeenCalledTimes(1);
    const stopOrder = mockScheduler.stop.mock.invocationCallOrder[0] as number;
    const destroyOrder = mockEngine.destroy.mock.invocationCallOrder[0] as number;
    expect(stopOrder).toBeLessThan(destroyOrder);

    onSpy.mockRestore();
  });

  it("shutdown awaits the scheduler drain before destroying the engine", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);
    let releaseDrain: () => void = () => {};
    mockScheduler.stop.mockReturnValueOnce(
      new Promise<void>((resolve) => {
        releaseDrain = resolve;
      }),
    );

    await run(["--oauth-refresh"]);
    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => expect(mockScheduler.stop).toHaveBeenCalled());
    await new Promise((resolve) => setImmediate(resolve));
    // The store must stay open while a rotated token may still arrive —
    // pre-fix, shutdown fired stop() without awaiting the drain.
    expect(mockEngine.destroy).toHaveBeenCalledTimes(0);

    releaseDrain();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

    onSpy.mockRestore();
  });

  it("combined --oauth-refresh --rest: refresh drain precedes restServer.close", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--oauth-refresh", "--rest"]);

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    expect(sigintCall).toBeDefined();
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => {
      expect(spies.exitSpy).toHaveBeenCalledWith(0);
    });
    expect(mockScheduler.stop).toHaveBeenCalledTimes(1);
    expect(mockRestServer.close).toHaveBeenCalledTimes(1);
    // Tripwire on the drain's direction of travel: the stop < destroy pins
    // above stay green while the drain slides down the teardown sequence.
    const stopOrder = mockScheduler.stop.mock.invocationCallOrder[0] as number;
    const closeOrder = mockRestServer.close.mock.invocationCallOrder[0] as number;
    expect(stopOrder).toBeLessThan(closeOrder);

    onSpy.mockRestore();
  });

  // ── Certificate renewal scheduler ───────────────────────────────

  it("--cert-renew alone is a valid start mode and starts the scheduler", async () => {
    const { CertManager, RenewalScheduler } = await import("@harpoc/cert-manager");

    await run(["--cert-renew"]);

    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(CertManager).toHaveBeenCalledTimes(1);
    expect(certManagerCtorCalls[0]?.engine).toBe(mockEngine);
    expect(RenewalScheduler).toHaveBeenCalledTimes(1);
    expect(renewalSchedulerCtorCalls[0]?.engine).toBe(mockEngine);
    expect(mockRenewalScheduler.start).toHaveBeenCalledTimes(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("certificate renewal scheduler running"),
    );
    // The first check fires one interval after start, not at start — the
    // startup line has to say so, or an operator reads silence as failure.
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("first check in ~1 h"));
  });

  it("threads the default httpPort 80 into renewCertificate", async () => {
    await run(["--cert-renew"]);

    const renewer = renewalSchedulerCtorCalls[0]?.renewer as {
      renewCertificate: (secretId: string) => Promise<unknown>;
    };
    await renewer.renewCertificate("sid-1");

    expect(mockCertManager.renewCertificate).toHaveBeenCalledWith("sid-1", { httpPort: 80 });
  });

  it("--cert-renew-port 8080 threads httpPort 8080 into renewCertificate", async () => {
    await run(["--cert-renew", "--cert-renew-port", "8080"]);

    const renewer = renewalSchedulerCtorCalls[0]?.renewer as {
      renewCertificate: (secretId: string) => Promise<unknown>;
    };
    await renewer.renewCertificate("sid-1");

    expect(mockCertManager.renewCertificate).toHaveBeenCalledWith("sid-1", { httpPort: 8080 });
  });

  it("exits with error when --cert-renew-port is given without --cert-renew", async () => {
    await expect(run(["--rest", "--cert-renew-port", "8080"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--cert-renew-port requires --cert-renew"),
    );
  });

  it("exits with error for an invalid --cert-renew-port before loading the vault", async () => {
    const { loadUnlockedEngine } = await import("../utils/vault-loader.js");

    await expect(run(["--cert-renew", "--cert-renew-port", "abc"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      'Error: [INVALID_INPUT] Invalid cert renewal port "abc". Must be 1-65535.',
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--rest alone does not construct a renewal scheduler (negative control)", async () => {
    const { RenewalScheduler } = await import("@harpoc/cert-manager");

    await run(["--rest"]);

    expect(RenewalScheduler).toHaveBeenCalledTimes(0);
    expect(mockRenewalScheduler.start).toHaveBeenCalledTimes(0);
  });

  it("onRenewError prints a Warning: line to stderr: fixed words for a plain Error, a VaultError's own message", async () => {
    await run(["--cert-renew"]);

    const options = renewalSchedulerCtorCalls[0]?.options as {
      onRenewError: (secretId: string, err: unknown, phase: "renewal" | "audit") => void;
    };
    spies.errorSpy.mockClear();
    options.onRenewError("secret-1", new Error(MARKER), "renewal");
    options.onRenewError(
      "secret-1",
      Object.assign(new Error(MARKER), { code: "ETIMEDOUT" }),
      "renewal",
    );
    options.onRenewError(
      "secret-1",
      new VaultError(ErrorCode.CERT_ACME_FAILED, "the ACME server refused the order"),
      "renewal",
    );

    expectAbsent(spies.stderr(), MARKER, "stderr");
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Warning: certificate renewal failed (secret-1): unexpected failure"],
      ["Warning: certificate renewal failed (secret-1): unexpected failure (ETIMEDOUT)"],
      ["Warning: certificate renewal failed (secret-1): the ACME server refused the order"],
    ]);
  });

  it("onRenewError labels an audit-write failure as such, never as a renewal failure", async () => {
    await run(["--cert-renew"]);

    const options = renewalSchedulerCtorCalls[0]?.options as {
      onRenewError: (secretId: string, err: unknown, phase: "renewal" | "audit") => void;
    };
    spies.errorSpy.mockClear();
    options.onRenewError("secret-1", VaultError.vaultLocked(), "audit");
    options.onRenewError("secret-1", new Error(MARKER), "audit");

    expectAbsent(spies.stderr(), MARKER, "stderr");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        `Warning: the failed-renewal audit row could not be written (secret-1): ${VaultError.vaultLocked().message}`,
      ],
      ["Warning: the failed-renewal audit row could not be written (secret-1): unexpected failure"],
    ]);
    expect(spies.errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("certificate renewal failed"),
    );
  });

  it("onRenewError is suppressed once shutdown began", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--cert-renew"]);
    const options = renewalSchedulerCtorCalls[0]?.options as {
      onRenewError: (secretId: string, err: unknown, phase: "renewal" | "audit") => void;
    };

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

    spies.errorSpy.mockClear();
    options.onRenewError("secret-1", new Error("vault locked"), "renewal");
    expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("Warning:"));

    onSpy.mockRestore();
  });

  it("SIGINT shutdown stops the renewal scheduler before destroying the engine", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--cert-renew"]);

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    expect(sigintCall).toBeDefined();
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => {
      expect(spies.exitSpy).toHaveBeenCalledWith(0);
    });
    expect(mockRenewalScheduler.stop).toHaveBeenCalledTimes(1);
    const stopOrder = mockRenewalScheduler.stop.mock.invocationCallOrder[0] as number;
    const destroyOrder = mockEngine.destroy.mock.invocationCallOrder[0] as number;
    expect(stopOrder).toBeLessThan(destroyOrder);

    onSpy.mockRestore();
  });

  it("shutdown awaits the renewal scheduler drain before destroying the engine", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);
    let releaseDrain: () => void = () => {};
    mockRenewalScheduler.stop.mockReturnValueOnce(
      new Promise<void>((resolve) => {
        releaseDrain = resolve;
      }),
    );

    await run(["--cert-renew"]);
    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => expect(mockRenewalScheduler.stop).toHaveBeenCalled());
    await new Promise((resolve) => setImmediate(resolve));
    // An order abandoned between issuance and storage is lost for good —
    // the store must stay open while a renewal may still be settling.
    expect(mockEngine.destroy).toHaveBeenCalledTimes(0);

    releaseDrain();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);

    onSpy.mockRestore();
  });

  it("combined --cert-renew --rest: renewal drain precedes restServer.close", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--cert-renew", "--rest"]);

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    expect(sigintCall).toBeDefined();
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => {
      expect(spies.exitSpy).toHaveBeenCalledWith(0);
    });
    expect(mockRenewalScheduler.stop).toHaveBeenCalledTimes(1);
    expect(mockRestServer.close).toHaveBeenCalledTimes(1);
    // Same tripwire as the refresh twin: pins the direction the drain may
    // move in the shutdown sequence, which stop < destroy alone cannot see.
    const stopOrder = mockRenewalScheduler.stop.mock.invocationCallOrder[0] as number;
    const closeOrder = mockRestServer.close.mock.invocationCallOrder[0] as number;
    expect(stopOrder).toBeLessThan(closeOrder);

    onSpy.mockRestore();
  });

  // ── Shutdown ────────────────────────────────────────────────────

  it("registers SIGINT, SIGTERM and SIGBREAK handlers", async () => {
    const onSpy = vi.spyOn(process, "on");

    await run(["--mcp"]);

    const events = onSpy.mock.calls.map((c) => c[0]);
    expect(events).toContain("SIGINT");
    expect(events).toContain("SIGTERM");
    expect(events).toContain("SIGBREAK");

    onSpy.mockRestore();
  });

  it("SIGINT shutdown writes one server.stop per started listener, each before its close, all before destroy", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--rest", "--mcp-http", "--port", "3000", "--mcp-http-port", "3001"]);
    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

    expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(2);
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "http",
        tokenless: false,
        port: 3001,
        trigger: "SIGINT",
      }),
    );
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "rest",
        tokenless: false,
        port: 3000,
        trigger: "SIGINT",
      }),
    );
    const [httpRow, restRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
    const httpClose = mockMcpHttpServer.close.mock.invocationCallOrder[0] as number;
    const restClose = mockRestServer.close.mock.invocationCallOrder[0] as number;
    const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
    expect(httpRow).toBeLessThan(httpClose);
    expect(restRow).toBeLessThan(restClose);
    expect(restClose).toBeLessThan(destroy);
    expect(httpClose).toBeLessThan(destroy);

    onSpy.mockRestore();
  });

  it("SIGBREAK shutdown writes one server.stop per started listener with trigger SIGBREAK, each before its close, all before destroy, exit 0", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--rest", "--mcp-http", "--port", "3000", "--mcp-http-port", "3001"]);
    const sigbreakCall = onSpy.mock.calls.find((call) => call[0] === "SIGBREAK");
    (sigbreakCall?.[1] as () => void)();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));

    expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(2);
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "http",
        tokenless: false,
        port: 3001,
        trigger: "SIGBREAK",
      }),
    );
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "rest",
        tokenless: false,
        port: 3000,
        trigger: "SIGBREAK",
      }),
    );
    const [httpRow, restRow] = mockEngine.auditServerStop.mock.invocationCallOrder as number[];
    const httpClose = mockMcpHttpServer.close.mock.invocationCallOrder[0] as number;
    const restClose = mockRestServer.close.mock.invocationCallOrder[0] as number;
    const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
    expect(httpRow).toBeLessThan(httpClose);
    expect(restRow).toBeLessThan(restClose);
    expect(restClose).toBeLessThan(destroy);
    expect(httpClose).toBeLessThan(destroy);

    onSpy.mockRestore();
  });

  it("SIGTERM while the stdio server starts, --rest behind it: the stdio server's row, its close, destroy, exit 0; startServer never called", async () => {
    const { createStdioServerFactory } = await import("@harpoc/mcp-server");
    const { startServer } = await import("@harpoc/rest-api");
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);
    vi.mocked(createStdioServerFactory).mockImplementationOnce(() => {
      const sigtermCall = onSpy.mock.calls.find((call) => call[0] === "SIGTERM");
      (sigtermCall?.[1] as () => void)();
      return (() => mockMcpServer) as never;
    });

    await run(["--mcp", "--allow-tokenless", "--rest"]);
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalled());

    expect(spies.exitSpy.mock.calls).toEqual([[0]]);
    expect(mockEngine.auditServerStop.mock.calls).toEqual([
      [
        {
          transport: "stdio",
          tokenless: true,
          uptimeMs: expect.any(Number),
          trigger: "SIGTERM",
        },
      ],
    ]);
    expect(mockHandle.close).toHaveBeenCalledTimes(1);
    const row = mockEngine.auditServerStop.mock.invocationCallOrder[0] as number;
    const close = mockHandle.close.mock.invocationCallOrder[0] as number;
    const destroy = mockEngine.destroy.mock.invocationCallOrder[0] as number;
    expect(row).toBeLessThan(close);
    expect(close).toBeLessThan(destroy);
    expect(startServer).toHaveBeenCalledTimes(0);

    onSpy.mockRestore();
  });

  it("a stop row that cannot be written does not block the shutdown", async () => {
    const onSpy = vi.spyOn(process, "on");
    spies.exitSpy.mockImplementation(() => undefined as never);
    mockEngine.auditServerStop.mockImplementationOnce(() => {
      throw new Error("vault locked");
    });

    await run(["--rest"]);
    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();

    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(mockEngine.auditServerStop.mock.results[0]?.type).toBe("throw");
    expect(mockRestServer.close).toHaveBeenCalledTimes(1);
    expect(mockEngine.auditServerStop.mock.invocationCallOrder[0]).toBeLessThan(
      mockRestServer.close.mock.invocationCallOrder[0] as number,
    );
    onSpy.mockRestore();
  });

  it("stdin EOF alone: the stdio stop row with trigger transport_closed, then the full shutdown", async () => {
    const onceSpy = vi.spyOn(process.stdin, "once");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--mcp", "--allow-tokenless"]);
    const endCall = onceSpy.mock.calls.find((call) => (call[0] as string) === "end");
    expect(endCall).toBeDefined();
    (endCall?.[1] as () => void)();

    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(1);
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "stdio",
        tokenless: true,
        trigger: "transport_closed",
      }),
    );
    expect(mockHandle.close).toHaveBeenCalledTimes(1);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    onceSpy.mockRestore();
  });

  it("stdin EOF under a launch token: the stdio stop row says tokenless false", async () => {
    const onceSpy = vi.spyOn(process.stdin, "once");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--mcp", "--token-file", "/tmp/launch-token"]);
    const endCall = onceSpy.mock.calls.find((call) => (call[0] as string) === "end");
    (endCall?.[1] as () => void)();

    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(1);
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "stdio",
        tokenless: false,
        trigger: "transport_closed",
      }),
    );
    onceSpy.mockRestore();
  });

  it("stdin EOF beside --rest: only the stdio server stops, the REST listener keeps serving", async () => {
    const onSpy = vi.spyOn(process, "on");
    const onceSpy = vi.spyOn(process.stdin, "once");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["--mcp", "--allow-tokenless", "--rest"]);
    const endCall = onceSpy.mock.calls.find((call) => (call[0] as string) === "end");
    (endCall?.[1] as () => void)();
    await vi.waitFor(() => expect(mockHandle.close).toHaveBeenCalledTimes(1));

    expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(1);
    expect(mockEngine.auditServerStop).toHaveBeenCalledWith(
      expect.objectContaining({
        transport: "stdio",
        trigger: "transport_closed",
      }),
    );
    expect(mockRestServer.close).toHaveBeenCalledTimes(0);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);

    const sigintCall = onSpy.mock.calls.find((call) => call[0] === "SIGINT");
    (sigintCall?.[1] as () => void)();
    await vi.waitFor(() => expect(spies.exitSpy).toHaveBeenCalledWith(0));
    expect(mockEngine.auditServerStop).toHaveBeenCalledTimes(2);
    expect(mockEngine.auditServerStop).toHaveBeenLastCalledWith(
      expect.objectContaining({ transport: "rest", trigger: "SIGINT" }),
    );
    expect(mockHandle.close).toHaveBeenCalledTimes(1);

    onSpy.mockRestore();
    onceSpy.mockRestore();
  });
});
