import { randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { McpServer } from "@modelcontextprotocol/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  CallerContext,
  InjectionPolicyInput,
  OAuthProviderConfig,
  UseSecretAction,
} from "@harpoc/shared";
import {
  agentSocketCaller,
  AuditEventType,
  DEFAULT_SESSION_TTL_MS,
  ErrorCode,
  SESSION_CLEANUP_INTERVAL_MS,
  SecretStatus,
  VaultState,
} from "@harpoc/shared";
import { allZero, expectVaultError } from "@harpoc/test-utils";
import { elsewhere, heldAt } from "./__fixtures__/caller-ends.js";
import {
  makeApiKey,
  registerAgents,
  registryOf,
  retainDecryptedValues,
  seedLiveStdioEntry,
  storeOf,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import { agent, bytes, deferred, grant, internals, quiet } from "./__fixtures__/render-suite.js";
import type { AuditAttribution } from "./audit/attribution.js";
import { withAttribution } from "./audit/attribution.js";
import type { AuditLogger } from "./audit/audit-logger.js";
import {
  buildUserauthRequest,
  fixtureKnownHostsLine,
  fixturePublicBlob,
  readSshFixture,
} from "./injection/__fixtures__/agent-client.js";
import { OK_STEP } from "./injection/__fixtures__/git-suite.js";
import { notingCalls, TEST_SERVER } from "./injection/__fixtures__/mcp-downstream.js";
import {
  preferNativeSsh,
  resolveNativeSshClient,
} from "./injection/__fixtures__/native-ssh-client.js";
import { isAlive, leashedHold, untilWritten } from "./injection/__fixtures__/spawn-children.js";
import { BLOCK, BOOT } from "./injection/__fixtures__/ssh-public-keys.js";
import { resolveSupportedGit } from "./injection/__fixtures__/supported-git.js";
import { controlledPathDirs, resolveExecutable } from "./injection/allowlist.js";
import { pinnedPost } from "./injection/pinned-post.js";
import { spawnCaptured } from "./injection/spawn-captured.js";
import { loadPrivateKey } from "./injection/ssh-agent/key-loader.js";
import type { BootstrapOutcome } from "./injection/ssh-injector-bootstrap.js";
import { validateHostPort, validateUrl } from "./injection/url-validator.js";
import type { ProxyTarget, SshBootstrapSeam } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
  (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
);
vi.mock("./injection/spawn-captured.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/spawn-captured.js")>();
  return { ...actual, spawnCaptured: vi.fn() };
});
vi.mock("./injection/url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/url-validator.js")>();
  return {
    ...actual,
    validateUrl: vi.fn(actual.validateUrl),
    validateHostPort: vi.fn(actual.validateHostPort),
  };
});
vi.mock("./injection/ssh-agent/key-loader.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/ssh-agent/key-loader.js")>();
  return { ...actual, loadPrivateKey: vi.fn(actual.loadPrivateKey) };
});
vi.mock("./injection/pinned-post.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pinned-post.js")>();
  return { ...actual, pinnedPost: vi.fn() };
});

/**
 * A revoke is a lock for one secret's registered uses: a use that has read the value is ended, its
 * child killed or its request not sent, and answers `SECRET_REVOKED` with its one failed row.
 */

const actualSeam = await vi.importActual<typeof import("./injection/spawn-captured.js")>(
  "./injection/spawn-captured.js",
);
const actualValidator = await vi.importActual<typeof import("./injection/url-validator.js")>(
  "./injection/url-validator.js",
);

preferNativeSsh();
// Each context resolves its binary before the spawn; a host without one skips that context's row.
const SSH = resolveNativeSshClient("ssh");
const SFTP = resolveNativeSshClient("sftp");
const GIT = resolveSupportedGit();
const DOCKER = resolveExecutable("docker", controlledPathDirs());
const SSH_ON_PATH = resolveExecutable("ssh", controlledPathDirs());

const NODE = process.execPath;
const ENV: Record<string, string> = {
  PATH: process.env.PATH ?? process.env.Path ?? "",
  ...(process.platform === "win32" && process.env.SystemRoot
    ? { SystemRoot: process.env.SystemRoot }
    : {}),
};
const HOOK_TIMEOUT_MS = 120_000;
const ROW_TIMEOUT_MS = 60_000;
/** Beyond every budget of this file: a child gone before it was ended, not run out. */
const HOLD_MS = 120_000;
const MARKER_BOUND_MS = 15_000;
/** Under the 15 s a connect's handshake has: a child gone within it was not ended by that bound. */
const GONE_TIMEOUT_MS = 10_000;

const HANDLE = "secret://k";
const KEY_HANDLE = "secret://deploy-key";
const SERVER = "test-mcp";
const ALICE = agent("alice");
const PROXY_CALLER: CallerContext = {
  principal_type: "agent",
  principal_id: "alice",
  interface: "proxy",
  remote_address: "127.0.0.1",
};
const CONSUMER = "ci-bot";
const ADMIN = agent("admin", { interface: "cli" });
const HTTP: UseSecretAction = {
  type: "http",
  method: "GET",
  url: "https://api.example.com/user",
  injection: { type: "bearer" },
};
const TARGET: ProxyTarget = { method: "GET", origin: "https://api.example.com", path: "/user" };
const ED_KEY = fixturePublicBlob("ed25519_openssh");
const HOST_KEY = fixturePublicBlob("ecdsa384_openssh");
const SESSION = Buffer.alloc(32, 0x5a);
const FLOW: OAuthProviderConfig = {
  provider: "github",
  grant_type: "authorization_code",
  token_endpoint: "https://8.8.8.8/token",
  auth_endpoint: "https://github.com/login/oauth/authorize",
  client_id: "cid",
  client_secret: "the-client-secret",
};
const DONE: BootstrapOutcome = {
  kind: "done",
  key: "installed",
  sudoers: "not_asked",
  spawn: { exit_code: 0, timed_out: false, network_isolation: false, fs_isolation: false },
};

interface EngineInternals {
  auditLogger: AuditLogger;
  httpInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
  openProxyLease: (...args: unknown[]) => unknown;
  secretManager: object;
  sshBootstrap: SshBootstrapSeam;
  sealExpired(): void;
  sessionMonitorTick(): Promise<void>;
}

let dir: string;
/** The children's markers and their leash; apart from the vault's files, which the engine holds open. */
let childDir: string;
let cloneDir: string;
let engine: VaultEngine;
let opened: VaultEngine[];
let secretId: string;
let pending: Promise<unknown> | undefined;
let servers: (() => Promise<void>)[];

const at = (): EngineInternals => internals<EngineInternals>(engine);

/** The secret `k`, its `use` alice's, its `revoke` the administrator's. */
async function storeSecret(
  policy: InjectionPolicyInput,
  value = randomBytes(18).toString("base64url"),
): Promise<void> {
  secretId = await makeApiKey(engine, "k", value);
  await engine.setInjectionPolicy(HANDLE, policy, { acknowledge_interpreters: true });
  grant(engine, secretId, "alice", ["use"]);
  engine.grantPolicy(
    { secretId, principalType: "agent", principalId: "admin", permissions: ["revoke"] },
    "test",
  );
}

/** The revoke of the secret by its administrator, whose name stands on its row and on no use's. */
const revoke = (): Promise<unknown> => engine.revokeSecret(HANDLE, ADMIN);

interface TrailRow {
  event: string;
  success: boolean;
  by: string | null;
  detail: Record<string, unknown> | null;
}

let lastRow = 0;
const lastRowId = (): number =>
  (storeOf(engine).db.prepare("SELECT MAX(id) AS id FROM audit_log").get() as { id: number }).id;

/** The trail behind the last `fromHere`, oldest first, its reads left out. */
function trail(): TrailRow[] {
  return engine
    .queryAudit({ excludeEventType: AuditEventType.VAULT_READ })
    .filter((row) => row.id > lastRow)
    .reverse()
    .map((row) => ({
      event: row.event_type,
      success: row.success,
      by: row.principal_id,
      detail: row.detail,
    }));
}
const fromHere = (): void => {
  lastRow = lastRowId();
};

const REVOKED: TrailRow = {
  event: AuditEventType.SECRET_REVOKE,
  success: true,
  by: "admin",
  detail: { handle: HANDLE, interface: "cli" },
};
const ended = (detail: Record<string, unknown>, by = "alice"): TrailRow => ({
  event: AuditEventType.SECRET_USE,
  success: false,
  by,
  detail: { ...detail, error: ErrorCode.SECRET_REVOKED },
});
const endedUse = (context: string, iface = "rest"): TrailRow =>
  ended({ handle: HANDLE, context, interface: iface });
/** `mcp.terminate` and `mcp.spawn` rows hold a time and a pid: their reason alone. */
const reasonOf = (row: TrailRow): TrailRow | string =>
  row.event.startsWith("mcp.") ? `${row.event} ${String(row.detail?.["reason"])}` : row;

async function expectRevoked(call: Promise<unknown>, handle = HANDLE): Promise<void> {
  const err = await expectVaultError(() => call, ErrorCode.SECRET_REVOKED);
  expect(err.message).toBe(`Secret revoked: ${handle}`);
}

const alive = (path: string): boolean => isAlive(Number(readFileSync(path, "utf8").split("\n")[0]));

async function expectChildGone(pidFile: string): Promise<void> {
  await vi.waitFor(() => expect(alive(pidFile)).toBe(false), {
    timeout: GONE_TIMEOUT_MS,
    interval: 50,
  });
}

/** Listens on a free loopback port; closed with its connections after the row. */
async function listening<T extends Server>(server: T, sockets: Set<Socket>): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  return (server.address() as AddressInfo).port;
}

beforeEach(async () => {
  dir = join(tmpdir(), `harpoc-use-revoke-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  childDir = join(dir, "child");
  mkdirSync(childDir, { recursive: true });
  cloneDir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-ur-clone-")));
  opened = [];
  servers = [];
  lastRow = 0;
  engine = new VaultEngine({
    dbPath: join(dir, "test.vault.db"),
    sessionPath: join(dir, "session.json"),
  });
  await engine.initVault("password");
  registerAgents(engine, "alice", "admin", CONSUMER);
}, HOOK_TIMEOUT_MS);

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.mocked(spawnCaptured).mockReset();
  vi.mocked(pinnedPost).mockReset();
  vi.mocked(validateUrl).mockReset().mockImplementation(actualValidator.validateUrl);
  vi.mocked(validateHostPort).mockReset().mockImplementation(actualValidator.validateHostPort);
  try {
    // Ahead of the wait: a use whose revoke ended nothing settles once the leash has ended its child.
    rmSync(childDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    for (const close of servers) await close();
  } finally {
    await pending?.catch(() => undefined);
    pending = undefined;
    for (const other of opened) await other.destroy();
    await engine.destroy();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    rmSync(cloneDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}, HOOK_TIMEOUT_MS);

describe("a revoke under a use that sends", () => {
  const SENDS: {
    context: string;
    lookup: "url" | "host";
    target: (port: number) => { policy: InjectionPolicyInput; action: UseSecretAction };
  }[] = [
    {
      context: "http",
      lookup: "url",
      target: (port) => ({
        policy: { url_allowlist: [`http://127.0.0.1:${port}/*`] },
        action: { ...HTTP, url: `http://127.0.0.1:${port}/x` } as UseSecretAction,
      }),
    },
    {
      context: "websocket",
      lookup: "url",
      target: (port) => ({
        policy: { url_allowlist: [`ws://127.0.0.1:${port}/*`] },
        action: {
          type: "websocket",
          url: `ws://127.0.0.1:${port}/feed`,
          injection: { type: "bearer" },
        },
      }),
    },
    {
      context: "database",
      lookup: "host",
      target: (port) => ({
        policy: { host_allowlist: [`127.0.0.1:${port}`] },
        action: {
          type: "database",
          engine: "postgresql",
          host: "127.0.0.1",
          port,
          database: "app",
          query: "SELECT 1",
        },
      }),
    },
    {
      context: "smtp",
      lookup: "host",
      target: (port) => ({
        policy: { host_allowlist: [`127.0.0.1:${port}`] },
        action: {
          type: "smtp",
          host: "127.0.0.1",
          port,
          security: "tls",
          from: "ops@example.com",
          to: ["dev@example.com"],
          subject: "build finished",
          text: "green",
        },
      }),
    },
    {
      context: "imap",
      lookup: "host",
      target: (port) => ({
        policy: { host_allowlist: [`127.0.0.1:${port}`] },
        action: {
          type: "imap",
          host: "127.0.0.1",
          port,
          mailbox: "INBOX",
          operation: { kind: "search", unseen: true },
        },
      }),
    },
  ];

  it.each(SENDS)(
    "$context: a revoke in its target's lookup: nothing is sent, SECRET_REVOKED, one failed row behind the revoke's",
    async ({ context, lookup, target }) => {
      const sockets = new Set<Socket>();
      const port = await listening(
        createTcpServer((socket) => {
          sockets.add(socket);
          socket.destroy();
        }),
        sockets,
      );
      const { policy, action } = target(port);
      await storeSecret(policy, `svc:${randomBytes(12).toString("base64url")}`);
      const values = retainDecryptedValues(engine);
      fromHere();
      if (lookup === "url") {
        vi.mocked(validateUrl).mockImplementationOnce(async (...args) => {
          const answer = await actualValidator.validateUrl(...args);
          await revoke();
          return answer;
        });
      } else {
        vi.mocked(validateHostPort).mockImplementationOnce(async (...args) => {
          const answer = await actualValidator.validateHostPort(...args);
          await revoke();
          return answer;
        });
      }

      await expectRevoked(engine.useSecret(HANDLE, action, ALICE));

      expect(sockets.size).toBe(0);
      expect(values.map(allZero)).toStrictEqual([true]);
      expect(trail()).toStrictEqual([REVOKED, endedUse(context)]);
    },
  );
});

describe("a revoke under a use with a child", () => {
  /** A child that renames its own pid into place whole, then sleeps past every budget. */
  function holdScript(pidFile: string): string {
    const [whole, part] = [pidFile, `${pidFile}.tmp`].map((path) => JSON.stringify(path));
    return `const fs = require("node:fs"); fs.writeFileSync(${part}, String(process.pid)); fs.renameSync(${part}, ${whole}); ${leashedHold(childDir, HOLD_MS)}`;
  }

  const sshTarget = async (command: string): Promise<void> => {
    await storeSecret(
      { command_allowlist: [command], host_allowlist: ["127.0.0.1"] },
      readSshFixture("ed25519_openssh"),
    );
    await engine.setConnectionConfig(HANDLE, {
      ssh: { known_hosts: ["127.0.0.1 ssh-ed25519 AAAA"] },
    });
  };
  const gitUse = async (): Promise<UseSecretAction> => {
    await storeSecret(
      { command_allowlist: ["git"], url_allowlist: ["https://127.0.0.1:1/*"] },
      `x-access-token:${randomBytes(18).toString("base64url")}`,
    );
    return {
      type: "git",
      operation: "clone",
      repository: "https://127.0.0.1:1/harpoc/r.git",
      working_directory: join(cloneDir, "clone"),
    };
  };

  /** The targets are loopback port 1 or `localhost:5999`, and every spawn runs the held child: nothing leaves the host. */
  const CHILDREN: {
    context: string;
    tool: string | null;
    arrange: () => Promise<UseSecretAction>;
  }[] = [
    {
      context: "process",
      tool: NODE,
      arrange: async () => {
        await storeSecret({ command_allowlist: [NODE] });
        return { type: "process", command: NODE, args: ["-e", ""], env_var: "TOKEN" };
      },
    },
    {
      context: "ssh",
      tool: SSH,
      arrange: async () => {
        await sshTarget("ssh");
        return { type: "ssh", host: "127.0.0.1", port: 1, user: "deploy", command: "true" };
      },
    },
    {
      context: "sftp",
      tool: SFTP,
      arrange: async () => {
        await sshTarget("sftp");
        return {
          type: "sftp",
          host: "127.0.0.1",
          port: 1,
          user: "deploy",
          operation: "list",
          remote_path: "/srv",
        };
      },
    },
    { context: "git", tool: GIT, arrange: gitUse },
    {
      context: "docker_registry",
      tool: DOCKER,
      arrange: async () => {
        await storeSecret(
          { command_allowlist: ["docker"], host_allowlist: ["localhost:5999"] },
          `harpoc-user:${randomBytes(18).toString("base64url")}`,
        );
        return {
          type: "docker_registry",
          operation: "pull",
          image: "localhost:5999/harpoc/r:1",
          timeout_ms: 300_000,
        };
      },
    },
  ];

  describe.each(CHILDREN)("$context", ({ context, tool, arrange }) => {
    it.skipIf(tool === null)(
      `the child of a ${context} use is killed: SECRET_REVOKED, one failed row behind the revoke's, never PROCESS_TIMEOUT`,
      async () => {
        const pidFile = join(childDir, "child.pid");
        vi.mocked(spawnCaptured).mockImplementation((_command, _args, opts) =>
          actualSeam.spawnCaptured(NODE, ["-e", holdScript(pidFile)], { ...opts, env: ENV }),
        );
        const action = await arrange();
        fromHere();
        pending = quiet(engine.useSecret(HANDLE, action, ALICE));
        await untilWritten(pidFile, pending, MARKER_BOUND_MS);
        expect(alive(pidFile)).toBe(true);

        await revoke();

        await expectChildGone(pidFile);
        await expectRevoked(pending);
        expect(trail()).toStrictEqual([REVOKED, endedUse(context)]);
      },
      ROW_TIMEOUT_MS,
    );
  });

  it.skipIf(GIT === null)(
    "a git use starts no later step",
    async () => {
      const entered = deferred<undefined>();
      let calls = 0;
      vi.mocked(spawnCaptured).mockImplementation(async (_command, _args, { signal }) => {
        calls += 1;
        entered.resolve(undefined);
        if (calls > 1) return OK_STEP;
        await Promise.race([
          new Promise((resolve) => signal?.addEventListener("abort", resolve, { once: true })),
          new Promise((resolve) => setTimeout(resolve, 2_000)),
        ]);
        return signal?.aborted
          ? { ...OK_STEP, exit_code: null, timed_out: true, signal: "SIGKILL" }
          : OK_STEP;
      });
      const action = await gitUse();
      pending = quiet(engine.useSecret(HANDLE, action, ALICE));
      await Promise.race([entered.promise, pending]);

      await revoke();

      await expectRevoked(pending);
      expect(calls).toBe(1);
    },
    ROW_TIMEOUT_MS,
  );
});

describe("a revoke under an mcp use", () => {
  const callOf = (tool: string): Promise<unknown> =>
    engine.useSecret(HANDLE, { type: "mcp", server: SERVER, tool }, ALICE);
  const TERMINATED = "mcp.terminate secret_revoked";

  async function overStdio(script: string): Promise<void> {
    await storeSecret({ command_allowlist: [NODE] });
    await engine.setMcpServerConfig(HANDLE, {
      server_name: SERVER,
      transport: "stdio",
      protocol: "2025-11-25",
      command: NODE,
      args: ["-e", script],
      env_var: "DOWNSTREAM_TOKEN",
    });
  }

  interface Downstream {
    /** Settles once the server holds the request it does not answer. */
    reached: Promise<undefined>;
    requests: () => number;
    connected: () => boolean;
  }

  /** A server that answers no request where it is `mute`, else none of its tool `slow`. */
  async function overHttp(mute: boolean): Promise<Downstream> {
    const reached = deferred<undefined>();
    const sockets = new Set<Socket>();
    const transport = new NodeStreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });
    const mcp = new McpServer({ name: "revoke", version: "1.0.0" });
    mcp.registerTool("pid", { description: "Answers" }, async () => ({
      content: [{ type: "text" as const, text: "up" }],
    }));
    mcp.registerTool("slow", { description: "Never answers" }, () => {
      reached.resolve(undefined);
      return new Promise(() => undefined);
    });
    await mcp.connect(transport);
    let requests = 0;
    const port = await listening(
      createServer((req, res) => {
        requests += 1;
        sockets.add(req.socket);
        if (mute) reached.resolve(undefined);
        else void transport.handleRequest(req, res);
      }),
      sockets,
    );
    const origin = `http://127.0.0.1:${port}`;
    await storeSecret({ url_allowlist: [`${origin}/*`] });
    await engine.setMcpServerConfig(HANDLE, {
      server_name: SERVER,
      transport: "http",
      protocol: "2025-11-25",
      url: `${origin}/mcp`,
    });
    return {
      reached: reached.promise,
      requests: () => requests,
      connected: () => [...sockets].some((socket) => !socket.destroyed),
    };
  }

  it(
    "over stdio, in the handshake: the child is killed, not waited for",
    async () => {
      const pidFile = join(childDir, "child.pid");
      await overStdio(
        `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); ${leashedHold(childDir, HOLD_MS)}`,
      );
      fromHere();
      pending = quiet(callOf("slow"));
      await untilWritten(pidFile, pending, MARKER_BOUND_MS);

      const revoking = quiet(revoke());

      await expectChildGone(pidFile);
      await revoking;
      await expectRevoked(pending);
      expect(registryOf(engine).get(secretId) === undefined).toBe(true);
      expect(trail().map(reasonOf)).toStrictEqual([REVOKED, endedUse("mcp")]);
    },
    ROW_TIMEOUT_MS,
  );

  it(
    "over stdio, a call running over the live connection: the child is ended, the call answers SECRET_REVOKED",
    async () => {
      const calls = join(childDir, "calls");
      await overStdio(notingCalls(TEST_SERVER, calls));
      await callOf("pid");
      fromHere();
      pending = quiet(callOf("slow"));
      await vi.waitFor(
        () => expect(readFileSync(calls, "utf8").trim().split("\n")).toHaveLength(2),
        MARKER_BOUND_MS,
      );

      await revoke();

      await expectChildGone(calls);
      await expectRevoked(pending);
      expect(trail().map(reasonOf)).toStrictEqual([REVOKED, endedUse("mcp"), TERMINATED]);
    },
    ROW_TIMEOUT_MS,
  );

  it(
    "over http, in the handshake: the request is cut and no other goes out",
    async () => {
      const to = await overHttp(true);
      fromHere();
      pending = quiet(callOf("slow"));
      await Promise.race([to.reached, pending]);

      const revoking = quiet(revoke());

      await vi.waitFor(() => expect(to.connected()).toBe(false), GONE_TIMEOUT_MS);
      await revoking;
      await expectRevoked(pending);
      expect(to.requests()).toBe(1);
      expect(trail().map(reasonOf)).toStrictEqual([REVOKED, endedUse("mcp")]);
    },
    ROW_TIMEOUT_MS,
  );

  it(
    "over http, a call running over the live connection: the session is closed, the call answers SECRET_REVOKED",
    async () => {
      const to = await overHttp(false);
      await callOf("pid");
      fromHere();
      pending = quiet(callOf("slow"));
      await Promise.race([to.reached, pending]);
      const requests = to.requests();

      await revoke();

      await vi.waitFor(() => expect(to.connected()).toBe(false), GONE_TIMEOUT_MS);
      await expectRevoked(pending);
      expect(to.requests()).toBe(requests);
      expect(trail().map(reasonOf)).toStrictEqual([REVOKED, endedUse("mcp"), TERMINATED]);
    },
    ROW_TIMEOUT_MS,
  );
});

describe("a revoke while the value is read", () => {
  const signatures = (): Promise<unknown> =>
    engine.signForAgentSocket(agentSocketCaller(CONSUMER), {
      keyBlob: ED_KEY,
      data: buildUserauthRequest({
        sessionId: SESSION,
        user: "git",
        algorithm: "ssh-ed25519",
        publicKeyBlob: ED_KEY,
      }),
      flags: 0,
      binding: { hostKeyBlob: HOST_KEY, sessionId: SESSION },
      forwarding: false,
    });

  /** `nth`: the name index the value's own read derives. */
  const PATHS: {
    path: string;
    nth: number;
    handle: string;
    arrange: () => Promise<void>;
    call: () => Promise<unknown>;
    row: TrailRow;
  }[] = [
    {
      path: "a use",
      nth: 2,
      handle: HANDLE,
      arrange: () => storeSecret({ url_allowlist: ["https://api.example.com/*"] }),
      call: () => engine.useSecret(HANDLE, HTTP, ALICE),
      row: endedUse("http"),
    },
    {
      path: "a proxied resolve",
      nth: 2,
      handle: HANDLE,
      arrange: () => storeSecret({ url_allowlist: ["https://api.example.com/*"], proxy: true }),
      call: () => engine.resolveForProxy(HANDLE, PROXY_CALLER, TARGET),
      row: ended({ handle: HANDLE, context: "proxy", ...TARGET, interface: "proxy" }),
    },
    {
      path: "a signature",
      nth: 1,
      handle: KEY_HANDLE,
      arrange: async () => {
        const id = await makeApiKey(engine, "deploy-key", readSshFixture("ed25519_openssh"));
        await engine.setInjectionPolicy(KEY_HANDLE, {
          host_allowlist: ["github.test"],
          ssh_agent_socket: true,
        });
        await engine.setConnectionConfig(KEY_HANDLE, {
          ssh: { known_hosts: [fixtureKnownHostsLine("ecdsa384_openssh", "github.test")] },
        });
        grant(engine, id, CONSUMER, ["use"]);
        await engine.listAgentSocketIdentities(agentSocketCaller(CONSUMER), null);
      },
      call: signatures,
      row: ended(
        {
          handle: KEY_HANDLE,
          context: "ssh_agent",
          key_type: "ssh-ed25519",
          interface: "ssh_agent",
        },
        CONSUMER,
      ),
    },
  ];
  const revokedBare = (handle: string): TrailRow => ({ ...REVOKED, by: null, detail: { handle } });
  /** How often, from here on, a value is handed to its context, a lease is opened and a key is loaded to sign. */
  const acts = (): (() => number[]) => {
    const injected = vi.spyOn(at().httpInjector, "executeWithSecret");
    const leased = vi.spyOn(at(), "openProxyLease");
    const loads = vi.mocked(loadPrivateKey).mock.calls.length;
    return () => [
      injected.mock.calls.length,
      leased.mock.calls.length,
      vi.mocked(loadPrivateKey).mock.calls.length - loads,
    ];
  };

  it.each(PATHS)(
    "$path, ahead of the value: SECRET_REVOKED with the handle, one failed row behind the revoke's, nothing handed out",
    async ({ nth, handle, arrange, call, row }) => {
      await arrange();
      const acted = acts();
      fromHere();

      await expectRevoked(
        heldAt(nth, call, () => engine.revokeSecret(handle)),
        handle,
      );

      expect(acted()).toStrictEqual([0, 0, 0]);
      expect(trail()).toStrictEqual([revokedBare(handle), row]);
    },
  );

  it.each(PATHS)(
    "$path, as its value has been read: the same, the value wiped",
    async ({ handle, arrange, call, row }) => {
      await arrange();
      const acted = acts();
      const values = retainDecryptedValues(engine);
      wipeDuring(at().secretManager, "getSecretValue", async () => {
        await engine.revokeSecret(handle);
      });
      fromHere();

      await expectRevoked(call(), handle);

      expect(acted()).toStrictEqual([0, 0, 0]);
      expect(values.map(allZero)).toStrictEqual([true]);
      expect(trail()).toStrictEqual([revokedBare(handle), row]);
    },
  );

  it.each(PATHS)(
    "$path, and then a lock in the same wait: VAULT_LOCKED, the revoke's one row in the trail",
    async ({ handle, arrange, call, row }) => {
      await arrange();
      const acted = acts();
      fromHere();
      wipeDuring(at().secretManager, "getSecretValue", async () => {
        await engine.revokeSecret(handle);
        at().sealExpired();
      });

      await expectVaultError(call, ErrorCode.VAULT_LOCKED);

      expect(acted()).toStrictEqual([0, 0, 0]);
      await engine.unlock("password");
      expect(trail().filter((one) => one.event === AuditEventType.SECRET_USE)).toStrictEqual([row]);
    },
  );

  it.each([
    { path: "a use", answers: "its ending", code: ErrorCode.SECRET_REVOKED },
    { path: "a proxied resolve", answers: "the sealed state", code: ErrorCode.VAULT_LOCKED },
    { path: "a signature", answers: "the sealed state", code: ErrorCode.VAULT_LOCKED },
  ])(
    "$path, as its value has been read, and then a lock whose wipe is still to come: $answers answers, $code, the revoke's one row in the trail",
    async ({ path, code }) => {
      const { handle, arrange, call, row } = PATHS.find(
        (one) => one.path === path,
      ) as (typeof PATHS)[number];
      await arrange();
      const closeGate = deferred<undefined>();
      await seedLiveStdioEntry(engine, await makeApiKey(engine, "other"), () => closeGate.promise);
      const acted = acts();
      const logger = at().auditLogger;
      let locking: Promise<void> | undefined;
      wipeDuring(at().secretManager, "getSecretValue", async () => {
        await engine.revokeSecret(handle);
        locking = engine.lock();
      });
      fromHere();

      await expectVaultError(call, code);

      expect(logger.sealed).toBe(false);
      expect(acted()).toStrictEqual([0, 0, 0]);
      closeGate.resolve(undefined);
      await locking;
      await engine.unlock("password");
      expect(trail().filter((one) => one.event === AuditEventType.SECRET_USE)).toStrictEqual([row]);
    },
  );

  const OAUTH = "secret://gh";
  it.each([
    {
      path: "a use",
      call: () => engine.useSecret(OAUTH, HTTP, ALICE),
      row: ended({ handle: OAUTH, context: "http", interface: "rest" }),
    },
    {
      path: "a proxied resolve",
      call: () => engine.resolveForProxy(OAUTH, PROXY_CALLER, TARGET),
      row: ended({ handle: OAUTH, context: "proxy", ...TARGET, interface: "proxy" }),
    },
  ])(
    "$path of an OAuth secret inside its refresh: SECRET_REVOKED, one failed row ahead of the refresh's own, no token handed out",
    async ({ call, row }) => {
      const { secretId: id, flowMark } = await engine.createOAuthSecret("gh", FLOW);
      await engine.completeOAuthFlow(id, "old", "refresh", Date.now() + 30_000, flowMark);
      await engine.setInjectionPolicy(OAUTH, {
        url_allowlist: ["https://api.example.com/*"],
        proxy: true,
      });
      grant(engine, id, "alice", ["use"]);
      const acted = acts();
      vi.mocked(pinnedPost).mockImplementationOnce(async () => {
        fromHere();
        await engine.revokeSecret(OAUTH);
        return {
          status: 200,
          text: JSON.stringify({ access_token: "renewed", expires_in: 3600 }),
        } as never;
      });

      await expectRevoked(call(), OAUTH);

      expect(acted()).toStrictEqual([0, 0, 0]);
      const rows = trail();
      expect(rows.slice(0, 2)).toStrictEqual([revokedBare(OAUTH), row]);
      expect(rows.slice(2).map(({ event, success }) => [event, success])).toStrictEqual([
        [AuditEventType.OAUTH_REFRESH, false],
      ]);
    },
  );
});

interface HeldUses {
  /** The values the injector was handed, each as its text. */
  handed: string[];
  /** Resolves once the `count`th use waits in its context. */
  entered: (count?: number) => Promise<undefined>;
  release: () => void;
}

/**
 * The http injector replaced: each call waits until `release`, then writes its success row through
 * the logger it was built with, the first `written` calls on arrival instead.
 */
function holdHttp(written = 0): HeldUses {
  const gate = deferred<undefined>();
  const arrivals = [deferred<undefined>(), deferred<undefined>()];
  const logger = at().auditLogger;
  const handed: string[] = [];
  at().httpInjector = {
    executeWithSecret: async (...args) => {
      const call = handed.push(Buffer.from(args[1] as Uint8Array).toString("utf8"));
      const [, , , , id, attribution] = args as [
        unknown,
        unknown,
        unknown,
        unknown,
        string,
        AuditAttribution,
      ];
      const row = () =>
        logger.log(
          withAttribution(
            {
              eventType: AuditEventType.SECRET_USE,
              secretId: id,
              detail: { context: "http", status: 200 },
              success: true,
            },
            attribution,
          ),
        );
      if (call <= written) row();
      arrivals[call - 1]?.resolve(undefined);
      await gate.promise;
      if (call > written) row();
      return { type: "http", status: 200 };
    },
  };
  return {
    handed,
    entered: (count = 1) => (arrivals[count - 1] as { promise: Promise<undefined> }).promise,
    release: () => gate.resolve(undefined),
  };
}

const served = (iface = "rest"): TrailRow => ({
  event: AuditEventType.SECRET_USE,
  success: true,
  by: "alice",
  detail: { context: "http", status: 200, interface: iface },
});
const ANSWER = { type: "http", status: 200 };
const use = (caller: CallerContext = ALICE): Promise<unknown> =>
  quiet(engine.useSecret(HANDLE, HTTP, caller));

describe("what a revoke ends and what it leaves", () => {
  beforeEach(async () => {
    await storeSecret({ url_allowlist: ["https://api.example.com/*"], proxy: true }, "older-value");
  });

  /** A use held in its context, behind its hand-over. */
  async function heldUse(written = 0): Promise<HeldUses & { pending: Promise<unknown> }> {
    const held = holdHttp(written);
    const call = use();
    await Promise.race([held.entered(), call]);
    fromHere();
    return { ...held, pending: call };
  }

  it("a use whose row is written is left alone: it returns what it had, with no other row", async () => {
    const held = await heldUse(1);

    await revoke();
    held.release();

    expect(await held.pending).toStrictEqual(ANSWER);
    expect(trail()).toStrictEqual([REVOKED]);
  });

  it("a use whose row comes behind the revoke: its success is discarded, one failed row", async () => {
    const held = await heldUse();

    await revoke();
    held.release();

    await expectRevoked(held.pending);
    expect(trail()).toStrictEqual([REVOKED, endedUse("http")]);
  });

  it("control: the same held use under a rotation completes with the older value", async () => {
    const held = await heldUse();

    await engine.rotateSecret(HANDLE, bytes("newer-value"));
    held.release();

    expect(await held.pending).toStrictEqual(ANSWER);
    expect(held.handed).toStrictEqual(["older-value"]);
    expect(trail().at(-1)).toStrictEqual(served());
  });

  it("control: the same held use under a policy write that takes its target away completes", async () => {
    const held = await heldUse();

    await engine.setInjectionPolicy(HANDLE, { url_allowlist: [] });
    held.release();

    expect(await held.pending).toStrictEqual(ANSWER);
    expect(trail().filter((row) => row.event === AuditEventType.SECRET_USE)).toStrictEqual([
      served(),
    ]);
  });

  it("control: the same held use under an expiry that another read notices completes", async () => {
    const held = await heldUse();
    storeOf(engine)
      .db.prepare("UPDATE secrets SET expires_at = ? WHERE id = ?")
      .run(Date.now() - 1, secretId);

    await expectVaultError(() => engine.getSecretValue(HANDLE), ErrorCode.SECRET_EXPIRED);
    held.release();

    expect(await held.pending).toStrictEqual(ANSWER);
    const rows = trail();
    expect(rows[0]).toMatchObject({ event: AuditEventType.SECRET_EXPIRE, success: true });
    expect(rows.filter((row) => row.event === AuditEventType.SECRET_USE)).toStrictEqual([served()]);
  });

  it("control: a revoke made by a second engine ends nothing here", async () => {
    const other = await elsewhere(engine, opened);
    const held = await heldUse();

    await other.revokeSecret(HANDLE, ADMIN);
    held.release();

    expect(await held.pending).toStrictEqual(ANSWER);
    expect(trail()).toStrictEqual([REVOKED, served()]);
  });

  it("control: a revoke of another secret ends nothing of this one", async () => {
    await makeApiKey(engine, "other");
    const held = await heldUse();

    await engine.revokeSecret("secret://other");
    held.release();

    expect(await held.pending).toStrictEqual(ANSWER);
  });

  it("control: a brokered request whose lease is open runs on, its row what it was completed with", async () => {
    const lease = await engine.resolveForProxy(HANDLE, PROXY_CALLER, TARGET);
    fromHere();

    await revoke();
    lease.complete({ status: 200, sanitized: false });

    expect(trail().map(({ event, success }) => [event, success])).toStrictEqual([
      [AuditEventType.SECRET_REVOKE, true],
      [AuditEventType.SECRET_USE, true],
    ]);
  });

  it("a revoke and then a lock: VAULT_LOCKED, the revoke's one row in the trail", async () => {
    const held = await heldUse();

    await revoke();
    await engine.lock();
    held.release();

    await expectVaultError(() => held.pending, ErrorCode.VAULT_LOCKED);
    await engine.unlock("password");
    expect(trail().filter((row) => row.event === AuditEventType.SECRET_USE)).toStrictEqual([
      endedUse("http"),
    ]);
  });

  it("two uses of the secret have a row each, under their own callers", async () => {
    const held = await heldUse();
    const second = use({ ...ALICE, interface: "mcp" });
    await Promise.race([held.entered(2), second]);

    await revoke();
    held.release();

    await expectRevoked(held.pending);
    await expectRevoked(second);
    expect(trail()).toStrictEqual([REVOKED, endedUse("http"), endedUse("http", "mcp")]);
  });

  it("a row of one use that cannot be written keeps neither the next use nor the connection from its end: that use is ended without a row", async () => {
    await seedLiveStdioEntry(engine, secretId);
    const held = await heldUse();
    const second = use({ ...ALICE, interface: "mcp" });
    await Promise.race([held.entered(2), second]);
    const store = storeOf(engine);
    const insert = store.insertAuditEvent.bind(store);
    let failures = 0;
    vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
      if (args[0].event_type === AuditEventType.SECRET_USE && failures++ === 0) {
        throw new Error("audit unavailable");
      }
      return insert(...args);
    });

    await revoke();
    held.release();

    await expectRevoked(held.pending);
    await expectRevoked(second);
    expect(registryOf(engine).get(secretId) === undefined).toBe(true);
    expect(trail().map(reasonOf)).toStrictEqual([
      REVOKED,
      endedUse("http", "mcp"),
      "mcp.terminate secret_revoked",
    ]);
  });

  it("an ended use still awaiting its call is no use in flight: the file-mode check seals past the session's expiry (Date faked; the tick called directly)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const held = await heldUse();

    await revoke();
    for (let past = 0; past <= DEFAULT_SESSION_TTL_MS; past += SESSION_CLEANUP_INTERVAL_MS) {
      vi.setSystemTime(Date.now() + SESSION_CLEANUP_INTERVAL_MS);
      await at().sessionMonitorTick();
    }

    expect(engine.getState()).toBe(VaultState.SEALED);
    held.release();
    await expectVaultError(() => held.pending, ErrorCode.VAULT_LOCKED);
  });

  describe("the secret ended by a bootstrap", () => {
    const UNCONFIRMED = { error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED, secret_ended: true };
    const bootstraps = (seam: Partial<SshBootstrapSeam>): void => {
      at().sshBootstrap = {
        refuseVaultHost: () => undefined,
        refuseOldClient: () => Promise.resolve(),
        refuseClassicalClient: () => Promise.resolve([]),
        refuseClientWithoutKeyType: () => Promise.resolve(),
        run: () => Promise.reject(new Error("the bootstrap must not run")),
        ...seam,
      };
    };
    const claimElsewhere = (): void => {
      storeOf(engine).claimBootstrapMark(secretId, "another process's claim", Date.now());
    };
    const boot = (): Promise<unknown> => engine.useSecret(HANDLE, BOOT, ALICE);

    interface Ending {
      by: string;
      needsSsh: boolean;
      arrange: () => void;
      call: () => Promise<unknown>;
      /** What the call itself answers; served without. */
      refused?: ErrorCode;
    }
    const ENDS: Ending[] = [
      {
        by: "a use that meets a mark no running bootstrap holds",
        needsSsh: false,
        arrange: claimElsewhere,
        call: use,
        refused: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
      },
      {
        by: "a bootstrap whose claim meets such a mark",
        needsSsh: true,
        arrange: () => bootstraps({ refuseClientWithoutKeyType: async () => claimElsewhere() }),
        call: boot,
        refused: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
      },
      {
        by: "a bootstrap that installed its key",
        needsSsh: true,
        arrange: () => bootstraps({ run: () => Promise.resolve(DONE) }),
        call: boot,
      },
    ];

    describe.each(ENDS)("$by", ({ needsSsh, arrange, call, refused }) => {
      const itRuns = it.skipIf(needsSsh && SSH_ON_PATH === null);

      async function beside(): Promise<Awaited<ReturnType<typeof heldUse>>> {
        const held = await heldUse();
        if (needsSsh) {
          await engine.setInjectionPolicy(HANDLE, {
            command_allowlist: ["ssh"],
            ssh_bootstrap: BLOCK,
          });
        }
        // Behind the policy's write, which ends a connection for the block.
        await seedLiveStdioEntry(engine, secretId);
        arrange();
        fromHere();
        return held;
      }

      itRuns(
        "the secret's open use is ended as at a revoke, behind the ending's rows, and its connection with secret_revoked",
        async () => {
          const held = await beside();

          if (refused === undefined) await call();
          else await expectVaultError(call, refused);
          held.release();

          await expectRevoked(held.pending);
          expect(storeOf(engine).getSecret(secretId)?.status).toBe(SecretStatus.REVOKED);
          const rows = trail();
          expect(rows.map(({ event }) => event)).toContain(AuditEventType.SECRET_REVOKE);
          if (refused !== undefined) expect(rows[1]?.detail).toMatchObject(UNCONFIRMED);
          expect(rows.slice(-2).map(reasonOf)).toStrictEqual([
            endedUse("http"),
            "mcp.terminate secret_revoked",
          ]);
        },
      );

      itRuns(
        "where the connection's end fails: INTERNAL_ERROR with no further row, the open use ended all the same",
        async () => {
          const held = await beside();
          vi.spyOn(registryOf(engine), "terminate").mockRejectedValue(new Error("boom"));

          const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);
          held.release();

          expect(err.message).toBe("the use failed unexpectedly");
          await expectRevoked(held.pending);
          expect(trail().at(-1)).toStrictEqual(endedUse("http"));
        },
      );
    });
  });
});

describe("the endings of a secret, as core's sources have them", () => {
  const SRC = fileURLToPath(new URL(".", import.meta.url));
  const SOURCES = readdirSync(SRC, { recursive: true, encoding: "utf8" })
    .map((file) => file.replaceAll("\\", "/"))
    .filter((file) => /\.ts$/.test(file) && !/\.test\.ts$|__fixtures__\//.test(file))
    .sort();
  const MEMBER =
    /^ {2}(?:(?:private|protected|public|static|async|override)\s+)*(\w+)(?:<[^\n]*?>)?\(/;

  const code = (text: string): string =>
    text.replace(/^\s*\/\*[\s\S]*?\*\//gm, "").replace(/^\s*\/\/.*$/gm, "");
  const TEXTS = new Map(SOURCES.map((file) => [file, code(readFileSync(join(SRC, file), "utf8"))]));

  /** Each place `text` stands in, as its file and the member it stands in. */
  function placesOf(text: string, texts: ReadonlyMap<string, string> = TEXTS): string[] {
    return [...texts].flatMap(([file, source]) => {
      let member = "";
      return source.split("\n").flatMap((line) => {
        const head = MEMBER.exec(line);
        if (head !== null) member = head[1] as string;
        return head === null && line.includes(text) ? [`${file} ${member}`] : [];
      });
    });
  }

  /** The engine's text with `line` planted as the first statement of the method `name`. */
  function planted(name: string, line: string): ReadonlyMap<string, string> {
    const text = TEXTS.get("vault-engine.ts") as string;
    const head = new RegExp(`^ {2}(?:(?:private|async) )*${name}\\([^{]*\\{$`, "m").exec(text);
    if (head === null) throw new Error(`no method ${name}`);
    const after = head.index + head[0].length;
    return new Map([
      ...TEXTS,
      ["vault-engine.ts", `${text.slice(0, after)}\n${line}${text.slice(after)}`],
    ]);
  }

  /** What writes a secret's end, and who calls that: the classical CA's alone ends no use, since a vault-managed certificate has none. */
  const ENDINGS = {
    "status: SecretStatus.REVOKED": ["secrets/secret-manager.ts revokeResolved"],
    ".revokeResolved(": [
      "secrets/secret-manager.ts revokeSecret",
      "vault-engine.ts revokeClassicalCa",
      "vault-engine.ts endSecretForBootstrap",
    ],
    "secretManager.revokeSecret(": ["vault-engine.ts revokeWithClassicalCa"],
    ".endSecretForBootstrap(": [
      "vault-engine.ts refuseOnBootstrapMark",
      "vault-engine.ts runSshBootstrap",
      "vault-engine.ts runSshBootstrap",
    ],
  };
  const ENDS_THE_USES = [
    "vault-engine.ts revokeWithClassicalCa",
    "vault-engine.ts refuseOnBootstrapMark",
    "vault-engine.ts runSshBootstrap",
    "vault-engine.ts runSshBootstrap",
  ];

  it("every call that ends a secret is one of the four whose method ends its uses, or the classical CA's", () => {
    expect(
      Object.fromEntries(Object.keys(ENDINGS).map((text) => [text, placesOf(text)])),
    ).toStrictEqual(ENDINGS);
    expect(placesOf(".endRevokedSecret(")).toStrictEqual(ENDS_THE_USES);
    expect(placesOf('"secret_revoked"')).toStrictEqual(["vault-engine.ts endRevokedSecret"]);
  });

  it("a use is ended by a revoke and by a wipe, and by nothing else", () => {
    expect(placesOf(".endUse(")).toStrictEqual([
      "vault-engine.ts endRevokedSecret",
      "vault-engine.ts wipeKeys",
    ]);
  });

  it("a further ending planted in the engine's text is seen", () => {
    const texts = planted("getState", "    s.secretManager.revokeResolved(secret);");

    expect(placesOf(".revokeResolved(", texts)).toContain("vault-engine.ts getState");
  });

  /** The text of each `transaction(…)` call that writes a use's row, as the member it stands in and the attribution it hands on. */
  function useRowsInTransactions(texts: ReadonlyMap<string, string> = TEXTS): string[] {
    return [...texts].flatMap(([file, source]) =>
      [...source.matchAll(/\.transaction\(/g)].flatMap(({ index }) => {
        let depth = 0;
        let end = index + ".transaction".length;
        do {
          if (source[end] === "(") depth += 1;
          if (source[end] === ")") depth -= 1;
          end += 1;
        } while (depth > 0);
        const call = source.slice(index, end);
        if (!/auditUse\(|auditDenied\(|refuseCaller\(|SECRET_USE/.test(call)) return [];
        const member = [...source.slice(0, index).matchAll(new RegExp(MEMBER, "gm"))].at(-1);
        const handed = new Set(call.match(/\b(?:un)?(?:marked|attribution)\b/g));
        return [`${file} ${member?.[1] ?? ""}: ${[...handed].join(", ")}`];
      }),
    );
  }

  /**
   * The logger refuses a marked row of an ended use, which inside a mutation's transaction would roll
   * the mutation back. A render and a bootstrap are never registered, so their attribution has no mark.
   */
  const UNMARKED = [
    "vault-engine.ts writeRows: ",
    "vault-engine.ts refuseOnBootstrapMark: unmarked",
    "vault-engine.ts runSshBootstrap: attribution",
    "vault-engine.ts runSshBootstrap: attribution",
  ];

  it("no marked secret.use row is written inside a mutation's transaction", () => {
    expect(useRowsInTransactions()).toStrictEqual(UNMARKED);
    expect(placesOf(".openUse(")).toStrictEqual([
      "vault-engine.ts useSecretInner",
      "vault-engine.ts resolveForProxy",
      "vault-engine.ts signForAgentSocket",
    ]);
  });

  it("a further such row planted in the engine's text is seen", () => {
    const texts = planted(
      "getState",
      "    s.store.transaction(() => this.auditUse(s, id, {}, false, attribution));",
    );

    expect(useRowsInTransactions(texts)).toHaveLength(UNMARKED.length + 1);
  });
});
