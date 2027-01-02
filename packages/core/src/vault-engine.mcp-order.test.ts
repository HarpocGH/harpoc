import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { McpServer } from "@modelcontextprotocol/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import type {
  CallerContext,
  ErrorCode as Code,
  InjectionPolicyInput,
  McpAction,
  McpResult,
  McpServerConfigInput,
  OAuthProviderConfig,
} from "@harpoc/shared";
import { AuditEventType, ErrorCode, SecretStatus, VaultState } from "@harpoc/shared";
import { allZero, expectVaultError } from "@harpoc/test-utils";
import { callerOf, elsewhere, heldAt } from "./__fixtures__/caller-ends.js";
import {
  makeApiKey,
  registerAgents,
  registryOf,
  retainDecryptedValues,
  secretUseRows,
  storeOf,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import { nameIndex } from "./__fixtures__/name-index-stub.js";
import { agent, bytes, deferred, internals, quiet } from "./__fixtures__/render-suite.js";
import type { AuditLogger } from "./audit/audit-logger.js";
import * as core from "./index.js";
import { mcpTestServer } from "./injection/__fixtures__/mcp-downstream.js";
import { isAlive } from "./injection/__fixtures__/spawn-children.js";
import { OlderStateSignal } from "./injection/mcp-registry.js";
import { pinnedPost } from "./injection/pinned-post.js";
import { validateUrl } from "./injection/url-validator.js";
import type { JobWrap } from "./injection/win32-job-wrapper.js";
import { wrapInJob } from "./injection/win32-job-wrapper.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
  (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
);
vi.mock("./injection/pinned-post.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pinned-post.js")>();
  return { ...actual, pinnedPost: vi.fn() };
});
vi.mock("./injection/url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/url-validator.js")>();
  return { ...actual, validateUrl: vi.fn(actual.validateUrl) };
});
// The strict posture is read from the launch, so a stand-in for the wrapper serves every platform.
vi.mock("./injection/win32-job-wrapper.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./injection/win32-job-wrapper.js")>()),
  wrapInJob: vi.fn(),
}));

const actualValidator = await vi.importActual<typeof import("./injection/url-validator.js")>(
  "./injection/url-validator.js",
);

/**
 * An `mcp` use is held against the store where it takes its seat: one that read an older state of
 * its secret joins and seats nothing, and is judged again from the start, once.
 */

const OLDER = "order-older-credential-0123456789";
const NEWER = "order-newer-credential-9876543210";
const HANDLE = "secret://order";
const SERVER = "order-mcp";
const USED: McpAction = { type: "mcp", server: SERVER, tool: "which" };
const USE_DETAIL = { handle: HANDLE, context: "mcp" };
const CALL_DETAIL = { context: "mcp", server: SERVER, tool: "which", transport: "stdio" };
/** Past the four seconds a stdio child's graceful close can take before its SIGKILL. */
const END_BUDGET_MS = 8_000;
const FLOW: OAuthProviderConfig = {
  provider: "github",
  grant_type: "authorization_code",
  token_endpoint: "https://8.8.8.8/token",
  auth_endpoint: "https://github.com/login/oauth/authorize",
  client_id: "cid",
  client_secret: "the-client-secret",
};

type Transport = "stdio" | "http";
type Configuration = "first" | "second";

/** What a connect that reached the downstream was handed, and under which configuration. */
interface Handed {
  credential: string;
  configuration: string;
}

interface Downstream {
  config: (which: Configuration) => McpServerConfigInput;
  policy: InjectionPolicyInput;
  connects: () => Handed[];
  /** Whether the nth connect is still up. */
  live: (nth: number) => boolean;
  close: () => Promise<void>;
}

const digest = (text: string): string => createHash("sha256").update(text).digest("hex");
const NAMES: Record<string, string> = { [digest(OLDER)]: "older", [digest(NEWER)]: "newer" };
const named = (seen: string): string => NAMES[seen] ?? "another";

let dir: string;
let engine: VaultEngine;
let opened: VaultEngine[];
let secretId: string;
let downstream: Downstream | undefined;
let decrypted: Uint8Array[];
let acquire: MockInstance;

/** A server that notes its pid and its credential's digest, and answers which configuration launched it. */
function stdioServer(marker: string, which: Configuration): string {
  const noting = `require("node:fs").appendFileSync(${JSON.stringify(marker)}, [process.pid,
    require("node:crypto").createHash("sha256").update(process.env.DOWNSTREAM_TOKEN || "").digest("hex"),
    ${JSON.stringify(which)}].join(" ") + "\\n");`;
  return `${noting}${mcpTestServer("order", JSON.stringify(which))}`;
}

function stdioDownstream(): Downstream {
  const marker = join(dir, "started");
  const started = (): string[][] =>
    existsSync(marker)
      ? readFileSync(marker, "utf8")
          .trim()
          .split("\n")
          .map((line) => line.split(" "))
      : [];
  return {
    policy: { command_allowlist: [process.execPath] },
    config: (which) => ({
      server_name: SERVER,
      transport: "stdio",
      protocol: "2025-11-25",
      command: process.execPath,
      args: ["-e", stdioServer(marker, which)],
      env_var: "DOWNSTREAM_TOKEN",
    }),
    connects: () =>
      started().map(([, seen, which]) => ({
        credential: named(seen as string),
        configuration: which as string,
      })),
    live: (nth) => isAlive(Number(started()[nth]?.[0])),
    close: () => Promise.resolve(),
  };
}

async function httpDownstream(): Promise<Downstream> {
  const sessions = new Map<string, NodeStreamableHTTPServerTransport>();
  const made: (Handed & { sockets: Set<Socket> })[] = [];
  const server = createServer((req, res) => {
    const credential = named(digest((req.headers.authorization ?? "").replace("Bearer ", "")));
    const which = (req.url as string).slice(1);
    const known = sessions.get(String(req.headers["mcp-session-id"]));
    if (known !== undefined) {
      made
        .filter((one) => one.credential === credential && one.configuration === which)
        .at(-1)
        ?.sockets.add(req.socket);
      void known.handleRequest(req, res);
      return;
    }
    made.push({ credential, configuration: which, sockets: new Set([req.socket]) });
    const mcp = new McpServer({ name: "order", version: "1.0.0" });
    mcp.registerTool("which", { description: "Answers the endpoint called" }, async () => ({
      content: [{ type: "text" as const, text: which }],
    }));
    const transport = new NodeStreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => void sessions.set(id, transport),
    });
    void mcp.connect(transport).then(() => transport.handleRequest(req, res));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
  return {
    policy: { url_allowlist: [`${origin}/*`] },
    config: (which) => ({
      server_name: SERVER,
      transport: "http",
      protocol: "2025-11-25",
      url: `${origin}/${which}`,
    }),
    connects: () => made.map(({ credential, configuration }) => ({ credential, configuration })),
    live: (nth) => [...(made[nth]?.sockets ?? [])].some((socket) => !socket.destroyed),
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

const asJob = (...[command, args, mode]: Parameters<typeof wrapInJob>): JobWrap => ({
  mechanism: "job",
  command,
  args: [...args],
  mode,
});
const answered = (body: Record<string, unknown>) => ({ status: 200, text: JSON.stringify(body) });
const ACKNOWLEDGED = { acknowledge_interpreters: true };

/** The secret `order` on a downstream of its own, its value (an OAuth secret's access token) `OLDER`. */
async function prepared(
  transport: Transport,
  options: { oauth?: boolean; strict?: boolean; tokenEndsIn?: number } = {},
): Promise<Downstream> {
  const made = transport === "stdio" ? stdioDownstream() : await httpDownstream();
  downstream = made;
  if (options.oauth === true) {
    const flow = await engine.createOAuthSecret("order", FLOW);
    secretId = flow.secretId;
    await engine.completeOAuthFlow(
      secretId,
      OLDER,
      "the-refresh-token",
      Date.now() + (options.tokenEndsIn ?? 3_600_000),
      flow.flowMark,
    );
  } else {
    secretId = await makeApiKey(engine, "order", OLDER);
  }
  await engine.setInjectionPolicy(
    HANDLE,
    { ...made.policy, strict_tree_exit: options.strict === true },
    ACKNOWLEDGED,
  );
  await engine.setMcpServerConfig(HANDLE, made.config("first"));
  return made;
}

const use = (caller?: CallerContext): Promise<McpResult> =>
  engine.useSecret(HANDLE, USED, caller) as Promise<McpResult>;
const textOf = (result: McpResult): unknown => (result.content[0] as { text?: unknown }).text;

/** Holds the next use in the last wait of its target's check, behind its second ask and ahead of its seat. */
function holdNextAheadOfSeat(transport: Transport): { held: Promise<undefined>; open: () => void } {
  const held = deferred<undefined>();
  const gate = deferred<undefined>();
  const wait = async (): Promise<void> => {
    held.resolve(undefined);
    await gate.promise;
  };
  if (transport === "stdio") {
    vi.mocked(wrapInJob).mockImplementationOnce(async (...launch) => {
      await wait();
      return asJob(...launch);
    });
  } else {
    vi.mocked(validateUrl).mockImplementationOnce(async (...args) => {
      await wait();
      return actualValidator.validateUrl(...args);
    });
  }
  return { held: held.promise, open: () => gate.resolve(undefined) };
}

/** Runs `call`, held ahead of its seat while `meanwhile` runs. */
async function heldAheadOfSeat<T>(
  transport: Transport,
  call: () => Promise<T>,
  meanwhile: () => unknown,
): Promise<T> {
  const { held, open } = holdNextAheadOfSeat(transport);
  const before = acquire.mock.calls.length;
  const running = quiet(call());
  try {
    await Promise.race([
      held,
      running.then(() => Promise.reject(new Error("the call was not held ahead of its seat"))),
    ]);
    expect(acquire).toHaveBeenCalledTimes(before);
    await meanwhile();
  } finally {
    open();
  }
  return running;
}

/**
 * Runs `call`, its connect held once it is made and ahead of its publish while `meanwhile` is
 * begun: a write in this process waits for that connect, so it is not waited for here.
 */
async function heldAtPublish<T>(
  call: () => Promise<T>,
  meanwhile: () => Promise<unknown>,
): Promise<T> {
  const registry = registryOf(engine);
  const seat = registry.acquire.bind(registry);
  const connected = deferred<undefined>();
  const gate = deferred<undefined>();
  acquire.mockImplementationOnce((id, factory, current) =>
    seat(
      id,
      async () => {
        const entry = await factory();
        connected.resolve(undefined);
        await gate.promise;
        return entry;
      },
      current,
    ),
  );
  const running = quiet(call());
  await Promise.race([
    connected.promise,
    running.then(() => Promise.reject(new Error("the call made no connect"))),
  ]);
  const ending = deferred<undefined>();
  const terminate = registry.terminate.bind(registry);
  vi.spyOn(registry, "terminate").mockImplementation((...args) => {
    const ended = terminate(...args);
    ending.resolve(undefined);
    return ended;
  });
  const written = quiet(meanwhile());
  await Promise.race([written, ending.promise]);
  gate.resolve(undefined);
  await running.catch(() => undefined);
  await written;
  return running;
}

/**
 * Runs the use, held ahead of its seat while `write` makes it the older side, then in the nth name
 * index its second judgement derives, where `meanwhile` runs.
 */
async function heldInSecondJudgement(
  nth: number,
  write: () => Promise<unknown>,
  meanwhile: () => Promise<unknown>,
  caller?: CallerContext,
): Promise<McpResult> {
  const { held, open } = holdNextAheadOfSeat("stdio");
  const running = quiet(use(caller));
  await Promise.race([held, running]);
  await write();
  const waiting = nameIndex.hold(nth);
  open();
  try {
    await Promise.race([waiting.entered, running]);
    await meanwhile();
  } finally {
    waiting.release();
  }
  return running;
}

/** The engine the write is made by: this one, or a second one on the same file, as another process is. */
const WRITERS = ["this engine", "another engine"] as const;
type Writer = (typeof WRITERS)[number];
const writerOf = (by: Writer): Promise<VaultEngine> =>
  by === "this engine" ? Promise.resolve(engine) : elsewhere(engine, opened);

interface Write {
  oauth?: true;
  strict?: true;
  make: (by: VaultEngine, to: Downstream) => Promise<unknown>;
  newer: Handed;
}

const WRITES = {
  rotation: {
    make: (by) => by.rotateSecret(HANDLE, bytes(NEWER)),
    newer: { credential: "newer", configuration: "first" },
  },
  refresh: {
    oauth: true,
    make: (by) => {
      vi.mocked(pinnedPost).mockResolvedValueOnce(
        answered({ access_token: NEWER, expires_in: 3600 }) as never,
      );
      return by.refreshOAuthToken(secretId);
    },
    newer: { credential: "newer", configuration: "first" },
  },
  configuration: {
    make: (by, to) => by.setMcpServerConfig(HANDLE, to.config("second")),
    newer: { credential: "older", configuration: "second" },
  },
  policy: {
    strict: true,
    make: (by, to) => by.setInjectionPolicy(HANDLE, to.policy, ACKNOWLEDGED),
    newer: { credential: "older", configuration: "first" },
  },
} satisfies Record<string, Write>;

const FIRST: Handed = { credential: "older", configuration: "first" };

const uses = () =>
  secretUseRows(engine, secretId)
    .reverse()
    .map((row) => ({ success: row.success, detail: row.detail }));
const succeeded = (): boolean[] => uses().map((row) => row.success);
const reasons = (): unknown[] =>
  engine
    .queryAudit({ eventType: AuditEventType.MCP_TERMINATE, secretId })
    .map((row) => row.detail?.["reason"]);
const spawns = (): number =>
  engine.queryAudit({ eventType: AuditEventType.MCP_SPAWN, secretId }).length;
const failed = (code: Code, detail: Record<string, unknown> = USE_DETAIL) => ({
  success: false,
  detail: { ...detail, error: code },
});
const openUses = (): number => internals<{ openUses: Set<unknown> }>(engine).openUses.size;

/** Two revoked secrets under the name, by another engine, whose revoke ends no use of this one. */
async function makeAmbiguous(): Promise<void> {
  const other = await elsewhere(engine, opened);
  await other.revokeSecret(HANDLE);
  await makeApiKey(other, "order", NEWER);
  await other.revokeSecret(HANDLE);
}

/** `name` registered and granted `use` on the secret; the grant's id. */
function grantUse(name: string): string {
  registerAgents(engine, name);
  return engine.grantPolicy(
    { secretId, principalType: "agent", principalId: name, permissions: ["use"] },
    "test",
  ).id;
}

async function expectEnded(to: Downstream, nth: number): Promise<void> {
  await vi.waitFor(() => expect(to.live(nth)).toBe(false), END_BUDGET_MS);
}

async function expectNothingLeft(to: Downstream): Promise<void> {
  expect(registryOf(engine).get(secretId) === undefined).toBe(true);
  for (const nth of to.connects().keys()) await expectEnded(to, nth);
}

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-order-"));
  opened = [];
  vi.mocked(wrapInJob).mockImplementation((...launch) => Promise.resolve(asJob(...launch)));
  engine = new VaultEngine({
    dbPath: join(dir, "test.vault.db"),
    sessionPath: join(dir, "session.json"),
  });
  await engine.initVault("password");
  decrypted = retainDecryptedValues(engine);
  acquire = vi.spyOn(registryOf(engine), "acquire");
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.mocked(pinnedPost).mockReset();
  vi.mocked(wrapInJob).mockReset();
  vi.mocked(validateUrl).mockReset().mockImplementation(actualValidator.validateUrl);
  try {
    for (const other of opened) await other.destroy();
    await engine.destroy();
    await downstream?.close();
  } finally {
    downstream = undefined;
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

describe("a revoke beside an mcp use that has not taken its seat", () => {
  const CASES = (["stdio", "http"] as const).flatMap((transport) =>
    WRITERS.map((by) => ({ transport, by })),
  );

  it.each(CASES)(
    "over $transport, by $by, between the read of the secret and the connect: no connect goes out under the revoked credential",
    async ({ transport, by }) => {
      const to = await prepared(transport);
      const writer = await writerOf(by);

      await expectVaultError(
        () =>
          heldAheadOfSeat(transport, use, async () => {
            expect(decrypted).toHaveLength(1);
            await writer.revokeSecret(HANDLE);
            expect(storeOf(engine).getSecret(secretId)?.status).toBe(SecretStatus.REVOKED);
          }),
        ErrorCode.SECRET_REVOKED,
      );

      expect(to.connects()).toStrictEqual([]);
      expect(registryOf(engine).get(secretId) === undefined).toBe(true);
      expect(spawns()).toBe(0);
      expect(uses()).toStrictEqual([failed(ErrorCode.SECRET_REVOKED)]);
    },
  );

  it.each(CASES)(
    "over $transport, by $by, while it connects: the connect is ended and nothing is called over it",
    async ({ transport, by }) => {
      const to = await prepared(transport);
      const writer = await writerOf(by);

      await expectVaultError(
        () => heldAtPublish(use, () => writer.revokeSecret(HANDLE)),
        ErrorCode.SECRET_REVOKED,
      );

      expect(to.connects()).toStrictEqual([FIRST]);
      await expectNothingLeft(to);
      expect(reasons()).toStrictEqual(by === "this engine" ? ["secret_revoked"] : []);
      expect(uses()).toStrictEqual([failed(ErrorCode.SECRET_REVOKED)]);
    },
  );
});

describe("a use a revoke has ended is never judged again", () => {
  const judgements = (): MockInstance =>
    vi.spyOn(
      internals<{ useSecretInner: (...args: unknown[]) => Promise<unknown> }>(engine),
      "useSecretInner",
    );

  /** Another secret under the name, as its administrator sets it up behind the revoke; its id. */
  async function replaced(to: Downstream): Promise<string> {
    await engine.revokeSecret(HANDLE);
    const id = await makeApiKey(engine, "order", NEWER);
    await engine.setInjectionPolicy(HANDLE, to.policy, ACKNOWLEDGED);
    await engine.setMcpServerConfig(HANDLE, to.config("second"));
    return id;
  }

  it.each(
    (["stdio", "http"] as const).flatMap((transport) => [
      { transport, where: "ahead of its seat" },
      { transport, where: "while it connects" },
    ]),
  )(
    "over $transport, $where: its ending answers, SECRET_REVOKED with the one row",
    async ({ transport, where }) => {
      await prepared(transport);
      const judged = judgements();
      const revoke = (): Promise<unknown> => engine.revokeSecret(HANDLE);

      const err = await expectVaultError(
        () =>
          where === "ahead of its seat"
            ? heldAheadOfSeat(transport, use, revoke)
            : heldAtPublish(use, revoke),
        ErrorCode.SECRET_REVOKED,
      );

      expect(err.message).toBe(`Secret revoked: ${HANDLE}`);
      expect(judged).toHaveBeenCalledTimes(1);
      expect(uses()).toStrictEqual([failed(ErrorCode.SECRET_REVOKED)]);
    },
  );

  it("another secret under the name by then is not used", async () => {
    const to = await prepared("stdio");

    await expectVaultError(
      () => heldAheadOfSeat("stdio", use, () => replaced(to)),
      ErrorCode.SECRET_REVOKED,
    );

    expect(to.connects()).toStrictEqual([]);
    expect(secretUseRows(engine)).toHaveLength(1);
    expect(uses()).toStrictEqual([failed(ErrorCode.SECRET_REVOKED)]);
  });

  it("nor where the revoke lands in the second judgement's first wait: another secret under the name is neither used nor ended at a mark of its own", async () => {
    const to = await prepared("stdio");
    let another = "";

    await expectVaultError(
      () =>
        heldInSecondJudgement(
          1,
          () => engine.rotateSecret(HANDLE, bytes(NEWER)),
          async () => {
            another = await replaced(to);
            storeOf(engine).claimBootstrapMark(another, "another process's claim", Date.now());
          },
        ),
      ErrorCode.SECRET_REVOKED,
    );

    expect(secretUseRows(engine)).toHaveLength(1);
    expect(uses()).toStrictEqual([failed(ErrorCode.SECRET_REVOKED)]);
    expect(storeOf(engine).getSecret(another)?.status).toBe(SecretStatus.ACTIVE);
  });

  it("nor where it lands between the second judgement's first wait and its registration: one row", async () => {
    await prepared("stdio");

    await expectVaultError(
      () =>
        heldAheadOfSeat("stdio", use, async () => {
          await engine.rotateSecret(HANDLE, bytes(NEWER));
          wipeDuring(engine, "refuseOnBootstrapMark", () => engine.revokeSecret(HANDLE).then());
        }),
      ErrorCode.SECRET_REVOKED,
    );

    expect(uses()).toStrictEqual([failed(ErrorCode.SECRET_REVOKED)]);
  });
});

it("a second judgement that meets a bootstrap mark: one row, written without the use's mark in the transaction that ends the secret, and that end stands", async () => {
  await prepared("stdio");
  const { auditLogger } = internals<{ auditLogger: AuditLogger }>(engine);
  const log = auditLogger.log.bind(auditLogger);
  const markedInTransaction: unknown[] = [];
  vi.spyOn(auditLogger, "log").mockImplementation((options) => {
    if (options.use !== undefined && storeOf(engine).db.inTransaction) {
      markedInTransaction.push(options.detail);
    }
    return log(options);
  });
  const markAt = Date.now();

  await expectVaultError(
    () =>
      heldAheadOfSeat("stdio", use, async () => {
        await engine.rotateSecret(HANDLE, bytes(NEWER));
        storeOf(engine).claimBootstrapMark(secretId, "another process's claim", markAt);
      }),
    ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
  );

  expect(uses()).toStrictEqual([
    failed(ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED, {
      ...USE_DETAIL,
      secret_ended: true,
      mark_at: markAt,
    }),
  ]);
  expect(markedInTransaction).toStrictEqual([]);
  expect(storeOf(engine).getSecret(secretId)?.status).toBe(SecretStatus.REVOKED);
  expect(storeOf(engine).readBootstrapMark(secretId)).toBeUndefined();
});

it("a signal that no arm turns is answered in the vault's words in the last judgement, with its row", async () => {
  await prepared("stdio");
  await engine.setInjectionPolicy(HANDLE, { url_allowlist: ["https://api.example.com/*"] });
  const sends = vi.fn(() => Promise.reject(new OlderStateSignal()));
  Object.assign(engine, { httpInjector: { executeWithSecret: sends } });

  const err = await expectVaultError(
    () =>
      engine.useSecret(HANDLE, {
        type: "http",
        method: "GET",
        url: "https://api.example.com/user",
        injection: { type: "bearer" },
      }),
    ErrorCode.INTERNAL_ERROR,
  );

  expect(err.message).toBe("the injection context failed unexpectedly");
  expect(sends).toHaveBeenCalledTimes(2);
  expect(uses()).toStrictEqual([
    failed(ErrorCode.INTERNAL_ERROR, { handle: HANDLE, context: "http" }),
  ]);
});

describe("two mcp uses around one write", () => {
  const CASES = (["rotation", "refresh", "configuration", "policy"] as const).flatMap((write) =>
    (write === "policy" ? (["stdio"] as const) : (["stdio", "http"] as const)).flatMap(
      (transport) => WRITERS.map((by) => ({ write, transport, by })),
    ),
  );

  it.each(CASES)(
    "a $write by $by, over $transport: the older use is judged again and served over the newer one's connection",
    async ({ write, transport, by }) => {
      const { make, newer, ...options }: Write = WRITES[write];
      const to = await prepared(transport, options);
      const writer = await writerOf(by);
      let kept: unknown;

      const answer = await heldAheadOfSeat(transport, use, async () => {
        await make(writer, to);
        expect(textOf(await use())).toBe(newer.configuration);
        kept = registryOf(engine).get(secretId);
      });

      expect(textOf(answer)).toBe(newer.configuration);
      expect(Object.is(registryOf(engine).get(secretId), kept)).toBe(true);
      expect(to.connects()).toStrictEqual([newer]);
      expect(reasons()).toStrictEqual([]);
      expect(succeeded()).toStrictEqual([true, true]);
    },
  );

  it.each(WRITERS)("an expiry moved by %s: the older use is judged again under it", async (by) => {
    await prepared("stdio");
    const writer = await writerOf(by);

    await heldAheadOfSeat("stdio", use, () =>
      storeOf(writer).updateSecret(secretId, { expires_at: Date.now() + 3_600_000 }),
    );

    expect(decrypted).toHaveLength(2);
    expect(succeeded()).toStrictEqual([true]);
  });
});

describe("a use whose pending connect a write cut", () => {
  it.each(
    (["stdio", "http"] as const).flatMap((transport) => WRITERS.map((by) => ({ transport, by }))),
  )(
    "over $transport, a configuration write by $by: the use is served by the new configuration",
    async ({ transport, by }) => {
      const to = await prepared(transport);
      const writer = await writerOf(by);

      const answer = await heldAtPublish(use, () => WRITES.configuration.make(writer, to));

      expect(textOf(answer)).toBe("second");
      expect(to.connects()).toStrictEqual([FIRST, WRITES.configuration.newer]);
      await expectEnded(to, 0);
      expect(reasons()).toStrictEqual(by === "this engine" ? ["config_changed"] : []);
      expect(succeeded()).toStrictEqual([true]);
    },
  );

  it.each(WRITERS)(
    "a rotation by %s, which ends no pending connect: the connect closes what it made, and the use and one that joined it are served under the new credential",
    async (by) => {
      const to = await prepared("stdio");
      const writer = await writerOf(by);
      let joined: Promise<McpResult> | undefined;

      await heldAtPublish(use, async () => {
        const registry = registryOf(engine);
        const seat = registry.acquire.bind(registry);
        const joining = deferred<undefined>();
        acquire.mockImplementationOnce((id, factory, current) => {
          const entry = seat(id, factory, current);
          joining.resolve(undefined);
          return entry;
        });
        joined = quiet(use());
        await joining.promise;
        await writer.rotateSecret(HANDLE, bytes(NEWER));
      });
      await joined;

      expect(to.connects()).toStrictEqual([FIRST, WRITES.rotation.newer]);
      await expectEnded(to, 0);
      expect(reasons()).toStrictEqual([]);
      expect(succeeded()).toStrictEqual([true, true]);
    },
  );

  it("an ending that changes nothing stored, a denied caller's: the use is judged again and served", async () => {
    const to = await prepared("stdio");
    registerAgents(engine, "stranger");

    await heldAtPublish(use, () =>
      expectVaultError(() => use(agent("stranger")), ErrorCode.SECRET_NOT_FOUND),
    );

    expect(to.connects()).toStrictEqual([FIRST, FIRST]);
    await expectEnded(to, 0);
    expect(reasons()).toStrictEqual(["use_denied"]);
    expect(succeeded()).toStrictEqual([false, true]);
  });
});

it("control: an OAuth refresh ends no kept connection by itself; the next use does", async () => {
  const to = await prepared("stdio", { oauth: true });
  await use();
  const kept = registryOf(engine).get(secretId);
  expect(kept === undefined).toBe(false);

  await WRITES.refresh.make(engine);

  expect(Object.is(registryOf(engine).get(secretId), kept)).toBe(true);
  expect(reasons()).toStrictEqual([]);

  await use();

  expect(reasons()).toStrictEqual(["credential_rotated"]);
  expect(to.connects()).toStrictEqual([FIRST, WRITES.refresh.newer]);
});

describe("the second judgement", () => {
  const clonesOf = (spy: MockInstance<typeof structuredClone>): number =>
    spy.mock.calls.filter(([value]) => (value as { type?: unknown }).type === "mcp").length;

  it("runs on the one copy of the action the call took: what the caller writes into its own action meanwhile reaches neither", async () => {
    const to = await prepared("stdio");
    const clone = vi.spyOn(globalThis, "structuredClone");
    const action = { ...USED };

    await heldAheadOfSeat(
      "stdio",
      () => engine.useSecret(HANDLE, action),
      async () => {
        action.server = "another-mcp";
        await engine.rotateSecret(HANDLE, bytes(NEWER));
      },
    );

    expect(clonesOf(clone)).toBe(1);
    expect(to.connects()).toStrictEqual([WRITES.rotation.newer]);
    expect(uses()).toStrictEqual([
      { success: true, detail: { ...CALL_DETAIL, is_error: false, truncated: false } },
    ]);
  });

  it("posts a refresh again that failed in the first while the token was still valid", async () => {
    const to = await prepared("stdio", { oauth: true, tokenEndsIn: 30_000 });
    vi.mocked(pinnedPost).mockResolvedValue({ status: 500, text: "{}" } as never);

    const answer = await heldAheadOfSeat("stdio", use, () => {
      expect(pinnedPost).toHaveBeenCalledTimes(1);
      return engine.setMcpServerConfig(HANDLE, to.config("second"));
    });

    expect(textOf(answer)).toBe("second");
    expect(pinnedPost).toHaveBeenCalledTimes(2);
    const refreshes = engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH, secretId });
    expect(refreshes.map((row) => row.success)).toStrictEqual([false, false]);
    expect(succeeded()).toStrictEqual([true]);
  });

  it("is the last: a use under a write ahead of each of its seats is refused, with one failed row and nothing connected", async () => {
    const to = await prepared("stdio");
    const clone = vi.spyOn(globalThis, "structuredClone");
    let writes = 0;
    vi.mocked(wrapInJob).mockImplementation(async (...launch) => {
      writes += 1;
      await engine.rotateSecret(HANDLE, bytes(`order-rotation-${String(writes)}`));
      return asJob(...launch);
    });

    const err = await expectVaultError(use, ErrorCode.MCP_CONNECT_FAILED);

    expect(err.message).toBe(
      "Failed to connect to MCP server 'order-mcp': superseded while connecting",
    );
    expect(err.details).toStrictEqual({ server: SERVER });
    expect(writes).toBe(2);
    expect(clonesOf(clone)).toBe(1);
    expect(decrypted.map(allZero)).toStrictEqual([true, true]);
    expect(to.connects()).toStrictEqual([]);
    expect(openUses()).toBe(0);
    expect(uses()).toStrictEqual([failed(ErrorCode.MCP_CONNECT_FAILED)]);
  });

  it("is the last at the publish too: both connects are ended, and the refusal leaves one failed row", async () => {
    const to = await prepared("stdio");
    const other = await elsewhere(engine, opened);
    const registry = registryOf(engine);
    const seat = registry.acquire.bind(registry);
    acquire.mockRestore();
    let writes = 0;
    vi.spyOn(registry, "acquire").mockImplementation((id, factory, current) =>
      seat(
        id,
        async () => {
          const entry = await factory();
          writes += 1;
          await other.rotateSecret(HANDLE, bytes(`order-rotation-${String(writes)}`));
          return entry;
        },
        current,
      ),
    );

    await expectVaultError(use, ErrorCode.MCP_CONNECT_FAILED);

    expect(writes).toBe(2);
    expect(to.connects()).toHaveLength(2);
    await expectNothingLeft(to);
    expect(uses()).toStrictEqual([failed(ErrorCode.MCP_CONNECT_FAILED)]);
  });

  describe("is the whole judgement, its refusal the use's one failed row", () => {
    const BOT = "bot";
    let caller: CallerContext;
    let policyId: string;

    interface Ended {
      what: string;
      meanwhile: (to: Downstream) => unknown;
      code: Code;
      detail?: Record<string, unknown>;
      error?: Code;
    }

    it.each<Ended>([
      {
        what: "a token revoked beside a rotation",
        meanwhile: async () => {
          engine.revokeToken(caller.token_id as string);
          await engine.rotateSecret(HANDLE, bytes(NEWER));
        },
        code: ErrorCode.TOKEN_REVOKED,
      },
      {
        what: "a grant revoked beside a rotation",
        meanwhile: async () => {
          engine.revokePolicy(policyId);
          await engine.rotateSecret(HANDLE, bytes(NEWER));
        },
        code: ErrorCode.SECRET_NOT_FOUND,
        detail: { ...USE_DETAIL, required_permission: "use" },
        error: ErrorCode.ACCESS_DENIED,
      },
      {
        what: "a command that left the allowlist",
        meanwhile: () => engine.setInjectionPolicy(HANDLE, { command_allowlist: [] }),
        code: ErrorCode.COMMAND_NOT_ALLOWED,
        detail: CALL_DETAIL,
      },
      {
        what: "a policy that asks a post-quantum key exchange",
        meanwhile: (to) =>
          engine.setInjectionPolicy(HANDLE, { ...to.policy, pq_key_exchange: true }, ACKNOWLEDGED),
        code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        detail: { ...USE_DETAIL, pq_key_exchange: true },
      },
      {
        what: "a configuration deleted",
        meanwhile: () => engine.deleteMcpServerConfig(HANDLE),
        code: ErrorCode.MCP_SERVER_NOT_CONFIGURED,
      },
      {
        what: "an expiry another read has noticed",
        meanwhile: async () => {
          storeOf(engine).updateSecret(secretId, { expires_at: Date.now() - 1000 });
          await expectVaultError(() => engine.getSecretValue(HANDLE), ErrorCode.SECRET_EXPIRED);
        },
        code: ErrorCode.SECRET_EXPIRED,
      },
    ])("$what: $code", async ({ meanwhile, code, detail = USE_DETAIL, error = code }) => {
      const to = await prepared("stdio");
      registerAgents(engine, BOT);
      policyId = engine.grantPolicy(
        { secretId, principalType: "agent", principalId: BOT, permissions: ["use"] },
        "test",
      ).id;
      caller = callerOf(engine.createToken(BOT, ["use"]));

      await expectVaultError(
        () =>
          heldAheadOfSeat(
            "stdio",
            () => use(caller),
            () => meanwhile(to),
          ),
        code,
      );

      expect(uses()).toStrictEqual([failed(error, { ...detail, interface: "rest" })]);
      expect(to.connects()).toStrictEqual([]);
      expect(openUses()).toBe(0);
    });
  });
});

describe("a seal under the second judgement", () => {
  const expectSealedAt = async (
    ...held: Parameters<typeof heldInSecondJudgement>
  ): Promise<void> => {
    await expectVaultError(() => heldInSecondJudgement(...held), ErrorCode.VAULT_LOCKED);
  };

  const rotate = (): Promise<unknown> => engine.rotateSecret(HANDLE, bytes(NEWER));

  it("a lock in its first wait: the use was in flight, so it has its one failed VAULT_LOCKED row", async () => {
    await prepared("stdio");

    await expectSealedAt(1, rotate, () => engine.lock());

    await engine.unlock("password");
    expect(uses()).toStrictEqual([failed(ErrorCode.VAULT_LOCKED)]);
  });

  it("a lock and the next unlock in it: nothing of the use is written into the new session", async () => {
    await prepared("stdio");

    await expectSealedAt(1, rotate, async () => {
      await engine.lock();
      await engine.unlock("password");
    });

    expect(uses()).toStrictEqual([failed(ErrorCode.VAULT_LOCKED)]);
    expect(spawns()).toBe(0);
  });

  // Revoked by another engine: a revoke of this one ends the use, and no second judgement runs.
  it.each<{ refusal: string; end: (grant: string) => Promise<unknown>; code: Code; row: object }>([
    {
      refusal: "a grant that is gone",
      end: async (grant) => {
        await engine.rotateSecret(HANDLE, bytes(NEWER));
        engine.revokePolicy(grant);
      },
      code: ErrorCode.SECRET_NOT_FOUND,
      row: { required_permission: "use", error: ErrorCode.ACCESS_DENIED },
    },
    {
      refusal: "a secret that is revoked",
      end: async () => (await elsewhere(engine, opened)).revokeSecret(HANDLE),
      code: ErrorCode.SECRET_REVOKED,
      row: { error: ErrorCode.SECRET_REVOKED },
    },
  ])(
    "a lock while its refusal ends the secret's connection ($refusal): the refusal's row stays the one",
    async ({ end, code, row }) => {
      await prepared("stdio");
      const grant = grantUse("bot");

      await expectVaultError(
        () =>
          heldAheadOfSeat(
            "stdio",
            () => use(agent("bot")),
            async () => {
              await end(grant);
              wipeDuring(registryOf(engine), "terminate", () => engine.lock());
            },
          ),
        code,
      );

      await engine.unlock("password");
      expect(uses()).toStrictEqual([
        { success: false, detail: { ...USE_DETAIL, ...row, interface: "rest" } },
      ]);
    },
  );

  it("a lock while it conceals a handle that has become ambiguous: the refusal's row stays the one", async () => {
    await prepared("stdio");
    grantUse("bot");

    await expectSealedAt(2, makeAmbiguous, () => engine.lock(), agent("bot"));

    await engine.unlock("password");
    expect(
      secretUseRows(engine).map((row) => ({ success: row.success, detail: row.detail })),
    ).toStrictEqual([failed(ErrorCode.AMBIGUOUS_HANDLE, { ...USE_DETAIL, interface: "rest" })]);
  });
});

describe("a wipe in the turns between a refusal of the second judgement's caller and the call's end", () => {
  /** The synchronous seal, landed right behind the next failed `secret.use` row: what a `lock()` begun earlier can reach there. */
  function sealBehindRefusal(): void {
    const store = storeOf(engine);
    const insert = store.insertAuditEvent.bind(store);
    vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
      const [row] = args;
      if (row.event_type === AuditEventType.SECRET_USE && !row.success) {
        queueMicrotask(() => internals<{ sealExpired: () => void }>(engine).sealExpired());
      }
      return insert(...args);
    });
  }

  it.each<{ at: string; write: () => Promise<unknown> }>([
    { at: "its handle resolved", write: () => engine.rotateSecret(HANDLE, bytes(NEWER)) },
    { at: "its handle ambiguous by then", write: makeAmbiguous },
  ])("$at: the refusal's row stays the one", async ({ write }) => {
    await prepared("stdio");
    grantUse("bot");
    const caller = callerOf(engine.createToken("bot", ["use"]));

    await expectVaultError(
      () =>
        heldAheadOfSeat(
          "stdio",
          () => use(caller),
          async () => {
            await write();
            engine.revokeToken(caller.token_id as string);
            sealBehindRefusal();
          },
        ),
      ErrorCode.TOKEN_REVOKED,
    );

    expect(engine.getState()).toBe(VaultState.SEALED);
    await engine.unlock("password");
    expect(
      secretUseRows(engine).map((row) => ({ success: row.success, detail: row.detail })),
    ).toStrictEqual([failed(ErrorCode.TOKEN_REVOKED, { ...USE_DETAIL, interface: "rest" })]);
  });
});

describe("a use that read what the store holds is judged once", () => {
  it("control: nothing written meanwhile", async () => {
    const to = await prepared("stdio");

    await heldAheadOfSeat("stdio", use, () => undefined);

    expect(decrypted).toHaveLength(1);
    expect(to.connects()).toStrictEqual([FIRST]);
  });

  it("a rotation ahead of its value's read: it holds the new value, so it is no older side", async () => {
    const to = await prepared("stdio");

    await heldAt(2, use, () => engine.rotateSecret(HANDLE, bytes(NEWER)));

    expect(decrypted).toHaveLength(1);
    expect(to.connects()).toStrictEqual([WRITES.rotation.newer]);
  });

  it("a token the use refreshed itself is what it read", async () => {
    const to = await prepared("stdio", { oauth: true, tokenEndsIn: 1_000 });
    const read = vi.spyOn(
      internals<{ getOAuthAccessToken: (...args: unknown[]) => Promise<string> }>(engine),
      "getOAuthAccessToken",
    );
    vi.mocked(pinnedPost).mockResolvedValueOnce(
      answered({ access_token: NEWER, expires_in: 3600 }) as never,
    );

    await use();

    expect(read).toHaveBeenCalledTimes(1);
    expect(to.connects()).toStrictEqual([WRITES.rotation.newer]);
  });
});

describe("the question's own read fails", () => {
  function failNextConfigRead(): void {
    vi.spyOn(storeOf(engine), "getMcpServer").mockImplementationOnce(() => {
      throw new Error("disk image is malformed");
    });
  }

  const expectRefused = async (run: () => Promise<unknown>): Promise<void> => {
    const err = await expectVaultError(run, ErrorCode.INTERNAL_ERROR);
    expect(err.message).toBe("the injection context failed unexpectedly");
    expect(uses()).toStrictEqual([failed(ErrorCode.INTERNAL_ERROR, CALL_DETAIL)]);
  };

  it("ahead of the seat: refused with one failed row, nothing connected, the fault's text in no answer", async () => {
    const to = await prepared("stdio");

    await expectRefused(() => heldAheadOfSeat("stdio", use, failNextConfigRead));

    expect(to.connects()).toStrictEqual([]);
  });

  it("at the publish: the connection just made is ended too", async () => {
    const to = await prepared("stdio");

    await expectRefused(() => heldAtPublish(use, async () => failNextConfigRead()));

    expect(to.connects()).toStrictEqual([FIRST]);
    await expectNothingLeft(to);
  });
});

it("the signal that starts a second judgement is no export of the package", () => {
  expect(Object.values<unknown>(core).includes(OlderStateSignal)).toBe(false);
});
