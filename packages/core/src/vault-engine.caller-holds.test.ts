import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AuditChainAnchor,
  CallerContext,
  McpServerConfigInput,
  OAuthProviderConfig,
  RenderEntry,
  UseSecretAction,
} from "@harpoc/shared";
import {
  agentSocketCaller,
  AuditEventType,
  ErrorCode,
  proxySocketCaller,
  SecretType,
  VaultError,
} from "@harpoc/shared";
import { allZero, expectVaultError } from "@harpoc/test-utils";
import { beforeTransaction, callerOf, elsewhere, heldAt } from "./__fixtures__/caller-ends.js";
import {
  installRenderSeam,
  makeApiKey,
  registerAgents,
  registryOf,
  retainDecryptedValues,
  sealAtNextCall,
  seedLiveStdioEntry,
  storeOf,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import { nameIndex } from "./__fixtures__/name-index-stub.js";
import { bytes, deferred, internals } from "./__fixtures__/render-suite.js";
import {
  buildUserauthRequest,
  fixtureKnownHostsLine,
  fixturePublicBlob,
  readSshFixture,
} from "./injection/__fixtures__/agent-client.js";
import {
  preferNativeSsh,
  resolveNativeSshClient,
} from "./injection/__fixtures__/native-ssh-client.js";
import { approval, ENTRY_ONE, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import { B0, BLOCK, BOOT } from "./injection/__fixtures__/ssh-public-keys.js";
import type { AgentSignRequest } from "./injection/ssh-agent/agent-connection.js";
import { pinnedPost } from "./injection/pinned-post.js";
import { sshKeyFingerprint } from "./injection/ssh-common-keys.js";
import type { BootstrapOutcome } from "./injection/ssh-injector-bootstrap.js";
import type { ProxyTarget, SshBootstrapSeam } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
  (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
);
vi.mock("./injection/pinned-post.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pinned-post.js")>();
  return { ...actual, pinnedPost: vi.fn(actual.pinnedPost) };
});

preferNativeSsh();
const SSH = resolveNativeSshClient("ssh");

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(CERTS, name), "utf8");

const BOT = "bot";
const CONSUMER = "consumer";
const DORMANT = "dormant";
const K = "secret://k";
const PENDING = "secret://pending";
const GONE = "secret://gone";
const USE: UseSecretAction = {
  type: "process",
  command: process.execPath,
  args: ["-e", "0"],
  env_var: "SECRET",
};
const TARGET: ProxyTarget = { method: "GET", origin: "https://api.example.com", path: "/user" };
const PROXIED = { handle: K, context: "proxy", ...TARGET };
const FLOW: OAuthProviderConfig = {
  provider: "github",
  grant_type: "authorization_code",
  token_endpoint: "https://8.8.8.8/token",
  auth_endpoint: "https://github.com/login/oauth/authorize",
  client_id: "cid",
  client_secret: "the-client-secret",
};
const AUTHORIZED = { provider: "github", grant_type: "authorization_code" };
const MCP_CONFIG = {
  server_name: "docs",
  transport: "http",
  protocol: "2025-11-25",
  url: "https://mcp.example.com/mcp",
} as const;
const MCP_LAUNCH: McpServerConfigInput = {
  server_name: "docs",
  transport: "stdio",
  protocol: "2025-11-25",
  command: "node",
  args: ["server.js"],
  env_var: "DOCS_TOKEN",
};
const SSH_KEY = fixturePublicBlob("ed25519_openssh");

let tempDir: string;
let dbPath: string;
let engine: VaultEngine;
let opened: VaultEngine[];
let ids: Record<"k" | "pending" | "oauth" | "flow" | "cert", string>;
let policyId: string;
let otherJti: string;

/** The failed row an ended caller's call leaves: its type, its detail without the code and the interface, and the secret it stands on. */
interface FailedRow {
  type: AuditEventType;
  detail?: () => Record<string, unknown>;
  on?: keyof typeof ids;
}

interface Asking {
  call: (caller: CallerContext) => unknown;
  row: FailedRow;
  /** A write: the row where the caller ends right before the transaction, the nth from the call on. */
  write?: { row?: FailedRow; nth?: number };
  /** A write whose transaction does not ask, and why. */
  unasked?: string;
  /** It derives a name index, a real wait, ahead of the judgement. */
  waits?: true;
  /** What it answers a caller who holds, where that is a refusal. */
  answers?: ErrorCode;
}

/** Each parameter by itself: in a union a caller would be lost beside one of type `unknown`. */
type CallerAmong<P extends unknown[]> = {
  [I in keyof P]-?: [Extract<P[I], CallerContext>] extends [never] ? false : true;
}[number];
type TakesCaller<M> = M extends (...args: infer P) => unknown
  ? true extends CallerAmong<P>
    ? true
    : false
  : false;
type CallerMethod = {
  [K in keyof VaultEngine]: TakesCaller<VaultEngine[K]> extends true ? K : never;
}[keyof VaultEngine];

const vaultRead = (operation: string): FailedRow => ({
  type: AuditEventType.VAULT_READ,
  detail: () => ({ operation }),
});
const secretRead = (detail: Record<string, unknown>, on: keyof typeof ids = "k"): FailedRow => ({
  type: AuditEventType.SECRET_READ,
  detail: () => detail,
  on,
});
const onHandle = (type: AuditEventType, detail: Record<string, unknown> = {}): FailedRow => ({
  type,
  detail: () => ({ handle: K, ...detail }),
  on: "k",
});

/** Every public method that asks whether its caller still holds. */
const ASKS = {
  createSecret: {
    call: (c) =>
      engine.createSecret({ name: "new", type: SecretType.API_KEY, value: bytes("v") }, c),
    row: { type: AuditEventType.SECRET_CREATE },
    write: {},
    waits: true,
  },
  getSecretInfo: {
    call: (c) => engine.getSecretInfo(K, c),
    row: secretRead({ handle: K }),
    waits: true,
  },
  getSecretValue: {
    call: (c) => engine.getSecretValue(K, c),
    row: secretRead({ handle: K, action: "get_value" }),
    waits: true,
  },
  listSecrets: {
    call: (c) => engine.listSecrets(undefined, c),
    row: vaultRead("list_secrets"),
  },
  setSecretValue: {
    call: (c) => engine.setSecretValue(PENDING, bytes("v"), c),
    row: {
      type: AuditEventType.SECRET_CREATE,
      detail: () => ({ handle: PENDING, action: "set_value" }),
      on: "pending",
    },
    write: {},
    waits: true,
  },
  rotateSecret: {
    call: (c) => engine.rotateSecret(K, bytes("w"), c),
    row: onHandle(AuditEventType.SECRET_ROTATE),
    write: {},
    waits: true,
  },
  secretNameTaken: {
    call: (c) => engine.secretNameTaken("k", undefined, c),
    row: vaultRead("name_taken"),
    waits: true,
  },
  refuseTakenSecretName: {
    call: (c) => engine.refuseTakenSecretName("k", c),
    row: { type: AuditEventType.SECRET_CREATE },
    answers: ErrorCode.DUPLICATE_SECRET,
  },
  assertRotateAllowed: {
    call: (c) => engine.assertRotateAllowed(K, c),
    row: onHandle(AuditEventType.SECRET_ROTATE),
    waits: true,
  },
  revokeSecret: {
    call: (c) => engine.revokeSecret(K, c),
    row: onHandle(AuditEventType.SECRET_REVOKE),
    write: {},
    waits: true,
  },
  useSecret: {
    call: (c) => engine.useSecret(K, USE, c),
    row: onHandle(AuditEventType.SECRET_USE, { context: "process" }),
    waits: true,
  },
  resolveForProxy: {
    call: async (c) =>
      (await engine.resolveForProxy(K, c, TARGET)).complete({ status: 200, sanitized: false }),
    row: { type: AuditEventType.SECRET_USE, detail: () => PROXIED, on: "k" },
    waits: true,
  },
  checkForProxy: {
    call: (c) => engine.checkForProxy(K, c, TARGET),
    row: { type: AuditEventType.SECRET_CHECK, detail: () => PROXIED, on: "k" },
    waits: true,
  },
  keptResponseHeaders: {
    call: (c) => engine.keptResponseHeaders(K, c),
    row: secretRead({ handle: K, kept: "response_headers" }),
    waits: true,
  },
  setInjectionPolicy: {
    call: (c) =>
      engine.setInjectionPolicy(K, { url_allowlist: ["https://a.example/*"] }, undefined, c),
    row: onHandle(AuditEventType.POLICY_GRANT, { policy: "injection" }),
    write: {},
    waits: true,
  },
  getInjectionPolicy: {
    call: (c) => engine.getInjectionPolicy(K, c),
    row: secretRead({ handle: K, config: "injection" }),
    waits: true,
  },
  setMcpServerConfig: {
    call: (c) => engine.setMcpServerConfig(K, { ...MCP_CONFIG, server_name: "other" }, c),
    row: onHandle(AuditEventType.POLICY_GRANT, { policy: "mcp_server" }),
    write: {},
    waits: true,
  },
  getMcpServerConfig: {
    call: (c) => engine.getMcpServerConfig(K, c),
    row: secretRead({ handle: K, config: "mcp_server" }),
    waits: true,
  },
  deleteMcpServerConfig: {
    call: (c) => engine.deleteMcpServerConfig(K, c),
    row: onHandle(AuditEventType.POLICY_REVOKE, { policy: "mcp_server" }),
    write: {},
    waits: true,
  },
  setConnectionConfig: {
    call: (c) => engine.setConnectionConfig(K, { database: { tls_mode: "disable" } }, c),
    row: onHandle(AuditEventType.POLICY_GRANT, { policy: "connection" }),
    write: {},
    waits: true,
  },
  getConnectionConfig: {
    call: (c) => engine.getConnectionConfig(K, c),
    row: secretRead({ handle: K, config: "connection" }),
    waits: true,
  },
  deleteConnectionConfig: {
    call: (c) => engine.deleteConnectionConfig(K, c),
    row: onHandle(AuditEventType.POLICY_REVOKE, { policy: "connection" }),
    write: {},
    waits: true,
  },
  createOAuthSecret: {
    call: (c) => engine.createOAuthSecret("new-flow", FLOW, undefined, c),
    row: {
      type: AuditEventType.OAUTH_AUTHORIZE,
      detail: () => ({ name: "new-flow", ...AUTHORIZED }),
    },
    write: {},
    waits: true,
  },
  refreshOAuthToken: {
    call: (c) => engine.refreshOAuthToken(ids.oauth, c),
    row: {
      type: AuditEventType.OAUTH_REFRESH,
      detail: () => ({ action: "refresh" }),
      on: "oauth",
    },
    unasked: "a refusal there would lose the refresh token the provider has rotated",
  },
  getOAuthTokenStatus: {
    call: (c) => engine.getOAuthTokenStatus(ids.oauth, c),
    row: secretRead({ config: "oauth_status" }, "oauth"),
  },
  getExpiringOAuthTokenStatuses: {
    call: (c) => engine.getExpiringOAuthTokenStatuses(86_400_000, c),
    row: vaultRead("expiring_oauth"),
  },
  assertCertificateImportable: {
    call: (c) => engine.assertCertificateImportable({ name: "new-cert" }, c),
    row: {
      type: AuditEventType.CERT_ISSUE,
      detail: () => ({ name: "new-cert", action: "acme_issue" }),
    },
    waits: true,
  },
  importCertificate: {
    call: (c) =>
      engine.importCertificate(
        "new-cert",
        fx("ec-key.pem"),
        { certificatePem: fx("ec-cert.pem") },
        undefined,
        c,
      ),
    row: {
      type: AuditEventType.CERT_ISSUE,
      detail: () => ({ name: "new-cert", action: "import_certificate" }),
    },
    write: {},
    waits: true,
  },
  assertCertificateUpdatable: {
    call: (c) => engine.assertCertificateUpdatable(ids.cert, {}, c),
    row: {
      type: AuditEventType.CERT_RENEW,
      detail: () => ({ action: "acme_renew" }),
      on: "cert",
    },
  },
  updateCertificate: {
    call: (c) =>
      engine.updateCertificate(ids.cert, fx("rsa-cert-renewed.pem"), undefined, undefined, c),
    row: {
      type: AuditEventType.CERT_ISSUE,
      detail: () => ({ action: "update_certificate" }),
      on: "cert",
    },
    // The first transaction is the row of the stored key's read.
    write: { nth: 2 },
  },
  getCertificateStatus: {
    call: (c) => engine.getCertificateStatus(ids.cert, c),
    row: secretRead({ config: "certificate_status" }, "cert"),
  },
  getCertificatePem: {
    call: (c) => engine.getCertificatePem(ids.cert, c),
    row: secretRead({ config: "certificate_pem" }, "cert"),
  },
  getCertificatePrivateKey: {
    call: (c) => engine.getCertificatePrivateKey(ids.cert, c),
    row: secretRead({ config: "certificate_private_key" }, "cert"),
  },
  getExpiringCertificateStatuses: {
    call: (c) => engine.getExpiringCertificateStatuses(c),
    row: vaultRead("expiring_certificates"),
  },
  getAcmeAccount: {
    call: (c) => engine.getAcmeAccount(ids.cert, c),
    row: secretRead({ config: "acme_account" }, "cert"),
  },
  registerAgent: {
    call: (c) => engine.registerAgent({ name: "new-bot" }, c),
    row: { type: AuditEventType.AGENT_REGISTER },
    write: {},
  },
  getAgent: { call: (c) => engine.getAgent(BOT, c), row: vaultRead("get_agent") },
  listAgents: { call: (c) => engine.listAgents("all", c), row: vaultRead("list_agents") },
  updateAgent: {
    call: (c) => engine.updateAgent(BOT, { description: "changed" }, c),
    row: { type: AuditEventType.AGENT_UPDATE },
    write: {},
  },
  activateAgent: {
    call: (c) => engine.activateAgent(DORMANT, c),
    row: { type: AuditEventType.AGENT_ACTIVATE },
    write: {},
  },
  deactivateAgent: {
    call: (c) => engine.deactivateAgent(BOT, c),
    row: { type: AuditEventType.AGENT_DEACTIVATE },
    write: {},
  },
  deleteAgent: {
    call: (c) => engine.deleteAgent(BOT, c),
    row: { type: AuditEventType.AGENT_DELETE },
    write: {},
  },
  grantPolicy: {
    call: (c) =>
      engine.grantPolicy(
        { secretId: ids.k, principalType: "agent", principalId: BOT, permissions: ["use"] },
        "test",
        c,
      ),
    row: { type: AuditEventType.POLICY_GRANT, detail: () => ({ policy: "access" }), on: "k" },
    write: {
      row: {
        type: AuditEventType.POLICY_GRANT,
        detail: () => ({ policy: "access", principal: `agent:${BOT}` }),
        on: "k",
      },
    },
  },
  revokePolicy: {
    call: (c) => engine.revokePolicy(policyId, c),
    row: { type: AuditEventType.POLICY_REVOKE, detail: () => ({ policy: "access" }), on: "k" },
    write: {
      row: {
        type: AuditEventType.POLICY_REVOKE,
        detail: () => ({ policy: "access", policy_id: policyId }),
        on: "k",
      },
    },
  },
  listPolicies: {
    call: (c) => engine.listPolicies(ids.k, c),
    row: secretRead({ config: "access_policies" }),
  },
  setAgentPermissions: {
    call: (c) => engine.setAgentPermissions(BOT, ids.k, ["use"], undefined, "test", c),
    row: {
      type: AuditEventType.POLICY_GRANT,
      detail: () => ({ policy: "access", via: "matrix" }),
      on: "k",
    },
    write: {
      row: {
        type: AuditEventType.POLICY_GRANT,
        detail: () => ({ policy: "access", principal: `agent:${BOT}`, via: "matrix" }),
        on: "k",
      },
    },
  },
  listAgentPolicies: {
    call: (c) => engine.listAgentPolicies(BOT, c),
    row: vaultRead("list_agent_policies"),
  },
  queryAudit: {
    call: (c) => engine.queryAudit({ limit: 1 }, undefined, c),
    row: vaultRead("audit_query"),
  },
  countAudit: {
    call: (c) => engine.countAudit({}, undefined, c),
    row: vaultRead("audit_count"),
  },
  getAuditChainTail: {
    call: (c) => engine.getAuditChainTail(c),
    row: vaultRead("audit_anchor"),
  },
  verifyAuditChain: {
    call: (c) => engine.verifyAuditChain(undefined, c),
    row: vaultRead("audit_verify"),
  },
  revokeToken: {
    call: (c) => engine.revokeToken(otherJti, c),
    row: { type: AuditEventType.TOKEN_REVOKE },
    write: {},
  },
  listIssuedTokens: {
    call: (c) => engine.listIssuedTokens(undefined, c),
    row: vaultRead("list_tokens"),
  },
  unlockKeyStatus: {
    call: (c) => engine.unlockKeyStatus(c),
    row: vaultRead("unlock_key_status"),
  },
  resolveSecretId: {
    call: (c) => engine.resolveSecretId(K, c),
    row: secretRead({ handle: K }),
    waits: true,
  },
} as const satisfies Partial<Record<CallerMethod, Asking>>;

/** The methods that take no token's caller: the step asks the registry gate alone, each in a row of its own below. */
const ASK_THE_REGISTRY = [
  "listAgentSocketIdentities",
  "signForAgentSocket",
] as const satisfies readonly CallerMethod[];

const EXEMPT = {
  lock: "it takes access away from everyone: a refusal would leave the vault open",
  auditGovernanceRefusal: "it records another judge's refusal",
  auditScopeRefusal: "it records another judge's refusal",
  auditProxyRefusal: "it records another judge's refusal",
  auditProxyPass: "it records what the proxy's own admission has judged",
  auditCertificateFailure:
    "it records an order that has failed already: a refusal here would lose the order's row",
  assertProxyConsumer: "it is the registry gate the step asks",
  proxyBrokersAuthority:
    "a step of the CONNECT the proxy has just admitted: a refusal here would leave as INTERNAL_ERROR",
} as const satisfies Partial<Record<CallerMethod, string>>;

type Unlisted = Exclude<
  CallerMethod,
  keyof typeof ASKS | (typeof ASK_THE_REGISTRY)[number] | keyof typeof EXEMPT
>;
/** Names, at the type check, a public method that takes a caller and stands in none of the three lists. */
const UNLISTED: [Unlisted] extends [never] ? "none" : Unlisted = "none";

const ASKING = Object.entries(ASKS).map(([name, asking]) => ({ name, ...(asking as Asking) }));
const WRITING = ASKING.flatMap(({ write, ...asking }) =>
  write === undefined ? [] : [{ ...asking, left: write.row ?? asking.row, nth: write.nth ?? 1 }],
);

/** The operator's token: a user-type administrator, whom no grant binds. */
function operator(ttlMs = 600_000): CallerContext {
  return callerOf(engine.createToken("operator", ["admin"], ttlMs, { principalType: "user" }));
}

/** An agent's token that nothing admits anywhere: no grant, a foreign project, a name scope. */
function stranger(ttlMs = 600_000): CallerContext {
  return callerOf(
    engine.createToken("stranger", ["read"], ttlMs, { project: "other", secrets: ["x-*"] }),
  );
}

const jtiOf = (caller: CallerContext): string => caller.token_id as string;

/** Every stored row but the trail's. */
function stored(): string {
  const { db } = storeOf(engine);
  const tables = db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT IN ('audit_log', 'sqlite_sequence') ORDER BY name",
    )
    .all() as { name: string }[];
  return JSON.stringify(
    tables.map(({ name }) => [name, db.prepare(`SELECT * FROM ${name} ORDER BY 1`).all()]),
  );
}

interface Mark {
  state: string;
  lastRow: number;
}

function mark(): Mark {
  const row = storeOf(engine).db.prepare("SELECT MAX(id) AS id FROM audit_log").get() as {
    id: number;
  };
  return { state: stored(), lastRow: row.id };
}

function rowsSince({ lastRow }: Mark) {
  return engine
    .queryAudit({})
    .filter((row) => row.id > lastRow)
    .reverse()
    .map(({ event_type, success, secret_id, principal_type, principal_id, detail }) => ({
      event_type,
      success,
      secret_id,
      principal: `${principal_type}:${principal_id}`,
      detail,
    }));
}

function failedRow(caller: CallerContext, code: ErrorCode, { type, detail, on }: FailedRow) {
  return {
    event_type: type,
    success: false,
    secret_id: on === undefined ? null : ids[on],
    principal: `${caller.principal_type}:${caller.principal_id}`,
    detail: { ...detail?.(), error: code, interface: "rest" },
  };
}

/** Since `since` the call has left this one failed row, stored nothing, and named the token's id nowhere. */
function expectOneFailedRow(
  since: Mark,
  caller: CallerContext,
  code: ErrorCode,
  row: FailedRow,
): void {
  const rows = rowsSince(since);
  expect(rows).toStrictEqual([failedRow(caller, code, row)]);
  expect(stored() === since.state).toBe(true);
  expect(JSON.stringify(rows).includes(jtiOf(caller))).toBe(false);
}

async function expectRefused(
  call: (caller: CallerContext) => unknown,
  caller: CallerContext,
  code: ErrorCode,
  row: FailedRow,
): Promise<void> {
  const since = mark();
  const err = await expectVaultError(() => Promise.resolve().then(() => call(caller)), code);
  expect(err.message.includes(jtiOf(caller))).toBe(false);
  expectOneFailedRow(since, caller, code, row);
}

const answered = (body: Record<string, unknown>) => ({ status: 200, text: JSON.stringify(body) });

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-holds-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  opened = [];
  engine = new VaultEngine({ dbPath, sessionPath: join(tempDir, "session.json") });
  await engine.initVault("password");
  registerAgents(engine, BOT, CONSUMER, DORMANT, "stranger");
  engine.deactivateAgent(DORMANT);

  const k = await makeApiKey(engine, "k", "the-value-of-k");
  await engine.setInjectionPolicy(
    K,
    {
      url_allowlist: ["https://api.example.com/*"],
      command_allowlist: [process.execPath],
      proxy: true,
    },
    { acknowledge_interpreters: true },
  );
  await engine.setMcpServerConfig(K, MCP_CONFIG);
  await engine.setConnectionConfig(K, { database: { tls_mode: "require" } });
  policyId = engine.grantPolicy(
    { secretId: k, principalType: "agent", principalId: BOT, permissions: ["use"] },
    "test",
  ).id;
  await engine.createSecret({ name: "pending", type: SecretType.API_KEY });
  const oauth = await engine.createOAuthSecret("oauth", FLOW);
  await engine.completeOAuthFlow(
    oauth.secretId,
    "the-access-token",
    "the-refresh-token",
    Date.now() + 3_600_000,
    oauth.flowMark,
  );
  const flow = await engine.createOAuthSecret("flow", FLOW);
  const cert = await engine.importCertificate("cert", fx("rsa-key.pem"), {
    certificatePem: fx("rsa-cert.pem"),
    acmeIssued: true,
    acmeAccountJson: "{}",
  });
  ids = {
    k,
    pending: await engine.resolveSecretId(PENDING),
    oauth: oauth.secretId,
    flow: flow.secretId,
    cert: cert.secretId,
  };
  engine.createToken(BOT, ["use"]);
  otherJti = (engine.listIssuedTokens()[0] as { jti: string }).jti;
});

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.mocked(pinnedPost).mockReset();
  for (const other of opened) await other.destroy();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("every public method that takes a caller — it asks whether the caller holds, or is exempt with its reason", () => {
  it("each stands in one list and is a method of the engine; the type check names one that stands in none", () => {
    const listed = [...Object.keys(ASKS), ...ASK_THE_REGISTRY, ...Object.keys(EXEMPT)];

    // `tsc` holds this one: at run time it cannot fail.
    expect(UNLISTED).toBe("none");
    expect(new Set(listed).size).toBe(listed.length);
    expect(
      listed.filter((name) => typeof Reflect.get(VaultEngine.prototype, name) !== "function"),
    ).toStrictEqual([]);
    expect(Object.values(EXEMPT).filter((reason) => reason.length === 0)).toStrictEqual([]);
  });

  it.each(ASKING)(
    "$name serves a token that holds, and stores something, and waits, where its entry says so",
    async ({ call, write, unasked, waits, answers }) => {
      vi.mocked(pinnedPost).mockResolvedValueOnce(answered({ access_token: "renewed" }));
      const caller = operator();
      const { state } = mark();
      const derived = nameIndex.started();

      const served = Promise.resolve().then(() => call(caller));
      if (answers === undefined) await served;
      else await expectVaultError(() => served, answers);

      expect(stored() !== state).toBe(write !== undefined || unasked !== undefined);
      expect(nameIndex.started() > derived).toBe(waits === true);
    },
  );
});

describe("a token that ended before the call", () => {
  it.each(ASKING)(
    "$name: revoked, then expired, an administrator's is answered the door's code with the method's one failed row, and stores nothing",
    async ({ call, row }) => {
      const revoked = operator();
      engine.revokeToken(jtiOf(revoked));
      await expectRefused(call, revoked, ErrorCode.TOKEN_REVOKED, row);

      await expectRefused(call, operator(0), ErrorCode.TOKEN_EXPIRED, row);
    },
  );

  it.each(ASKING)(
    "$name: revoked, then expired, an agent's that holds no grant and a foreign scope is answered the same, ahead of every other refusal",
    async ({ call, row }) => {
      const revoked = stranger();
      engine.revokeToken(jtiOf(revoked));
      await expectRefused(call, revoked, ErrorCode.TOKEN_REVOKED, row);

      await expectRefused(call, stranger(0), ErrorCode.TOKEN_EXPIRED, row);
    },
  );

  it.each([
    {
      operation: () => ({ kind: "issue" as const, name: "web" }),
      row: {
        type: AuditEventType.CERT_ISSUE,
        detail: () => ({ name: "web", action: "acme_issue" }),
      },
    },
    {
      operation: () => ({ kind: "renew" as const, secretId: ids.cert }),
      row: {
        type: AuditEventType.CERT_RENEW,
        detail: () => ({ action: "acme_renew" }),
        on: "cert" as const,
      },
    },
  ])(
    "auditCertificateFailure writes the $row.type row of an order that failed under it, asking neither the token nor a grant",
    ({ operation, row }) => {
      const revoked = stranger();
      engine.revokeToken(jtiOf(revoked));

      for (const caller of [revoked, stranger(0)]) {
        const since = mark();
        engine.auditCertificateFailure(operation(), VaultError.certAcmeFailed("no order"), caller);
        expectOneFailedRow(since, caller, ErrorCode.CERT_ACME_FAILED, row);
      }
    },
  );

  interface OtherRefusal extends Asking {
    name: string;
    answers: ErrorCode;
  }
  let foreignAnchor: AuditChainAnchor;
  const OTHER_REFUSALS: OtherRefusal[] = [
    {
      name: "createSecret of a taken name",
      call: (c) => engine.createSecret({ name: "k", type: SecretType.API_KEY }, c),
      row: ASKS.createSecret.row,
      answers: ErrorCode.DUPLICATE_SECRET,
    },
    {
      name: "createOAuthSecret of an active secret's name",
      call: (c) => engine.createOAuthSecret("oauth", FLOW, undefined, c),
      row: {
        type: AuditEventType.OAUTH_AUTHORIZE,
        detail: () => ({ name: "oauth", ...AUTHORIZED }),
      },
      answers: ErrorCode.DUPLICATE_SECRET,
    },
    {
      name: "importCertificate of no certificate",
      call: (c) => engine.importCertificate("new-cert", "no key", {}, undefined, c),
      row: ASKS.importCertificate.row,
      answers: ErrorCode.CERT_INVALID,
    },
    {
      name: "assertCertificateImportable of a taken name",
      call: (c) => engine.assertCertificateImportable({ name: "cert" }, c),
      row: {
        type: AuditEventType.CERT_ISSUE,
        detail: () => ({ name: "cert", action: "acme_issue" }),
      },
      answers: ErrorCode.DUPLICATE_SECRET,
    },
    {
      name: "assertCertificateImportable of renewBeforeDays out of range",
      call: (c) => engine.assertCertificateImportable({ name: "new-cert", renewBeforeDays: 0 }, c),
      row: ASKS.assertCertificateImportable.row,
      answers: ErrorCode.INVALID_INPUT,
    },
    {
      name: "assertCertificateUpdatable of a secret without a certificate, for a re-key",
      call: (c) => engine.assertCertificateUpdatable(ids.k, { rekey: true }, c),
      row: {
        type: AuditEventType.CERT_RENEW,
        detail: () => ({ action: "acme_renew", rekey: true }),
        on: "k",
      },
      answers: ErrorCode.CERT_NOT_CONFIGURED,
    },
    {
      name: "getSecretInfo of an unknown handle",
      call: (c) => engine.getSecretInfo(GONE, c),
      row: { type: AuditEventType.SECRET_READ, detail: () => ({ handle: GONE }) },
      answers: ErrorCode.SECRET_NOT_FOUND,
    },
    {
      name: "useSecret of an unknown handle",
      call: (c) => engine.useSecret(GONE, USE, c),
      row: {
        type: AuditEventType.SECRET_USE,
        detail: () => ({ handle: GONE, context: "process" }),
      },
      answers: ErrorCode.SECRET_NOT_FOUND,
    },
    {
      name: "resolveForProxy of an unknown handle",
      call: (c) => engine.resolveForProxy(GONE, c, TARGET),
      row: { type: AuditEventType.SECRET_USE, detail: () => ({ ...PROXIED, handle: GONE }) },
      answers: ErrorCode.SECRET_NOT_FOUND,
    },
    {
      name: "resolveSecretId of an unknown handle",
      call: (c) => engine.resolveSecretId(GONE, c),
      row: { type: AuditEventType.SECRET_READ, detail: () => ({ handle: GONE }) },
      answers: ErrorCode.SECRET_NOT_FOUND,
    },
    {
      name: "grantPolicy to an unknown agent",
      call: (c) =>
        engine.grantPolicy(
          { secretId: ids.k, principalType: "agent", principalId: "ghost", permissions: ["use"] },
          "test",
          c,
        ),
      row: ASKS.grantPolicy.row,
      answers: ErrorCode.AGENT_NOT_FOUND,
    },
    {
      name: "revokePolicy of an unknown id",
      call: (c) => engine.revokePolicy("no-policy", c),
      row: { type: AuditEventType.POLICY_REVOKE, detail: () => ({ policy: "access" }) },
      answers: ErrorCode.POLICY_NOT_FOUND,
    },
    {
      name: "revokePolicy of another secret's policy",
      call: (c) => engine.revokePolicy(policyId, c, ids.cert),
      row: ASKS.revokePolicy.row,
      answers: ErrorCode.POLICY_NOT_FOUND,
    },
    {
      name: "setAgentPermissions of an unknown agent",
      call: (c) => engine.setAgentPermissions("ghost", ids.k, ["use"], undefined, "test", c),
      row: ASKS.setAgentPermissions.row,
      answers: ErrorCode.AGENT_NOT_FOUND,
    },
    {
      name: "getAgent of an unknown agent",
      call: (c) => engine.getAgent("ghost", c),
      row: ASKS.getAgent.row,
      answers: ErrorCode.AGENT_NOT_FOUND,
    },
    {
      name: "revokeToken of an unknown jti",
      call: (c) => engine.revokeToken("no-token", c),
      row: ASKS.revokeToken.row,
      answers: ErrorCode.INVALID_INPUT,
    },
    {
      name: "verifyAuditChain against another vault's anchor",
      call: (c) => engine.verifyAuditChain({ anchor: foreignAnchor }, c),
      row: ASKS.verifyAuditChain.row,
      answers: ErrorCode.INVALID_INPUT,
    },
  ];

  it.each(OTHER_REFUSALS)(
    "$name: the door's code, not $answers",
    async ({ call, row, answers }) => {
      // Read here, not in its call: the read leaves a row of its own.
      foreignAnchor = {
        ...(engine.getAuditChainTail() as AuditChainAnchor),
        vault_id: "another-vault",
      };
      await expectVaultError(() => Promise.resolve().then(() => call(operator())), answers);

      const revoked = operator();
      engine.revokeToken(jtiOf(revoked));
      await expectRefused(call, revoked, ErrorCode.TOKEN_REVOKED, row);
    },
  );

  it.each([
    "createSecret",
    "createOAuthSecret",
    "assertCertificateImportable",
    "importCertificate",
  ] as const)("%s is refused ahead of its name-index derivation", async (name) => {
    const revoked = operator();
    engine.revokeToken(jtiOf(revoked));
    const derived = nameIndex.started();

    await expectRefused(ASKS[name].call, revoked, ErrorCode.TOKEN_REVOKED, ASKS[name].row);

    expect(nameIndex.started()).toBe(derived);
  });

  it("checkForProxy of an unknown handle throws the door's code, where a token that holds is given a verdict", async () => {
    expect(await engine.checkForProxy(GONE, operator(), TARGET)).toStrictEqual({
      allowed: false,
      error: ErrorCode.SECRET_NOT_FOUND,
    });

    const revoked = operator();
    engine.revokeToken(jtiOf(revoked));
    await expectRefused(
      (c) => engine.checkForProxy(GONE, c, TARGET),
      revoked,
      ErrorCode.TOKEN_REVOKED,
      { type: AuditEventType.SECRET_CHECK, detail: () => ({ ...PROXIED, handle: GONE }) },
    );
  });

  it("listPolicies without a secret: an administrator's and an agent's are answered the door's code with a failed vault.read row", async () => {
    for (const caller of [operator(), stranger()]) {
      engine.revokeToken(jtiOf(caller));
      await expectRefused(
        (c) => engine.listPolicies(undefined, c),
        caller,
        ErrorCode.TOKEN_REVOKED,
        vaultRead("list_policies"),
      );
    }
  });
});

describe("a token revoked while the call waits in its name-index derivation", () => {
  it.each(ASKING.filter(({ waits }) => waits))(
    "$name is answered TOKEN_REVOKED with its one failed row, and stores nothing",
    async ({ call, row }) => {
      const caller = operator();
      let since: Mark | undefined;

      await expectVaultError(
        () =>
          heldAt(
            1,
            () => call(caller),
            () => {
              engine.revokeToken(jtiOf(caller));
              since = mark();
            },
          ),
        ErrorCode.TOKEN_REVOKED,
      );

      expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, row);
    },
  );

  it("a grant whose handle a route resolves first is refused at the resolution, under the route's own type", async () => {
    const caller = operator();
    let since: Mark | undefined;

    await expectVaultError(
      () =>
        heldAt(
          1,
          async () => {
            const secretId = await engine.resolveSecretId(K, caller, AuditEventType.POLICY_GRANT);
            return engine.grantPolicy(
              { secretId, principalType: "agent", principalId: BOT, permissions: ["read"] },
              "test",
              caller,
            );
          },
          () => {
            engine.revokeToken(jtiOf(caller));
            since = mark();
          },
        ),
      ErrorCode.TOKEN_REVOKED,
    );

    expectOneFailedRow(
      since as Mark,
      caller,
      ErrorCode.TOKEN_REVOKED,
      onHandle(AuditEventType.POLICY_GRANT),
    );
  });

  it("createSecret under a token that expires in its derivation leaves one failed secret.create row and no secret", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const caller = operator(60_000);
    const since = mark();

    await expectVaultError(
      () =>
        heldAt(
          1,
          () => ASKS.createSecret.call(caller),
          () => {
            vi.setSystemTime(caller.token_expires_at as number);
          },
        ),
      ErrorCode.TOKEN_EXPIRED,
    );

    expectOneFailedRow(since, caller, ErrorCode.TOKEN_EXPIRED, ASKS.createSecret.row);
  });

  it.each([
    {
      name: "createSecret",
      call: (c: CallerContext) =>
        engine.createSecret({ name: "k", type: SecretType.API_KEY }, c) as Promise<unknown>,
      row: ASKS.createSecret.row as FailedRow,
    },
    {
      name: "assertCertificateImportable",
      call: (c: CallerContext) => engine.assertCertificateImportable({ name: "k" }, c),
      row: { type: AuditEventType.CERT_ISSUE, detail: () => ({ name: "k", action: "acme_issue" }) },
    },
  ])(
    "$name of a taken name under a token revoked in its derivation is not told that the name is taken",
    async ({ call, row }) => {
      const caller = operator();
      let since: Mark | undefined;

      await expectVaultError(
        () =>
          heldAt(
            1,
            () => call(caller),
            () => {
              engine.revokeToken(jtiOf(caller));
              since = mark();
            },
          ),
        ErrorCode.TOKEN_REVOKED,
      );

      expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, row);
    },
  );
});

describe("an engine sealed while the call waits in its name-index derivation", () => {
  it.each([
    { name: "resolveSecretId", call: (c: CallerContext) => engine.resolveSecretId(K, c) },
    {
      name: "resolveSecretId of an unknown handle",
      call: (c: CallerContext) => engine.resolveSecretId(GONE, c),
    },
    {
      name: "secretNameTaken",
      call: (c: CallerContext) => engine.secretNameTaken("k", undefined, c),
    },
    {
      name: "assertCertificateImportable",
      call: (c: CallerContext) => engine.assertCertificateImportable({ name: "new-cert" }, c),
    },
  ])(
    "$name, the engine destroyed: VAULT_LOCKED and no row, ahead of the ask of a token revoked in the same wait",
    async ({ call }) => {
      const other = await elsewhere(engine, opened);
      const caller = operator();
      const lastRow = () =>
        storeOf(other).db.prepare("SELECT MAX(id) AS id FROM audit_log").get() as { id: number };
      let sealed: unknown;

      await expectVaultError(
        () =>
          heldAt<unknown>(
            1,
            () => call(caller),
            async () => {
              engine.revokeToken(jtiOf(caller));
              await engine.destroy();
              sealed = lastRow();
            },
          ),
        ErrorCode.VAULT_LOCKED,
      );

      expect(lastRow()).toStrictEqual(sealed);
    },
  );

  it("resolveSecretId, the engine locked: VAULT_LOCKED under a token that holds, no id", async () => {
    const caller = operator();

    await expectVaultError(
      () =>
        heldAt(
          1,
          () => engine.resolveSecretId(K, caller),
          () => engine.lock(),
        ),
      ErrorCode.VAULT_LOCKED,
    );
  });

  it("assertCertificateImportable, the engine locked: VAULT_LOCKED under a token that holds, with neither its pass's row nor a failed one", async () => {
    const caller = operator();
    const since = mark();

    await expectVaultError(
      () =>
        heldAt(
          1,
          () => engine.assertCertificateImportable({ name: "new-cert" }, caller),
          () => engine.lock(),
        ),
      ErrorCode.VAULT_LOCKED,
    );

    await engine.unlock("password");
    expect(rowsSince(since).map((row) => [row.event_type, row.success])).toStrictEqual([
      [AuditEventType.VAULT_LOCK, true],
      [AuditEventType.VAULT_UNLOCK, true],
    ]);
  });
});

describe("a token revoked by a second engine on the same file between a write's judgement and its transaction", () => {
  it.each(WRITING)("$name rolls back with its one failed row", async ({ call, left, nth }) => {
    const other = await elsewhere(engine, opened);
    const caller = operator();
    let since: Mark | undefined;
    beforeTransaction(engine, nth, () => {
      other.revokeToken(jtiOf(caller));
      since = mark();
    });

    await expectVaultError(
      () => Promise.resolve().then(() => call(caller)),
      ErrorCode.TOKEN_REVOKED,
    );

    expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, left);
  });
});

describe("createOAuthSecret — the resume of a pending flow under a token that ends", () => {
  const RESUMED: FailedRow = {
    type: AuditEventType.OAUTH_AUTHORIZE,
    detail: () => ({ name: "flow", ...AUTHORIZED }),
    on: "flow",
  };
  const resume = (caller: CallerContext) =>
    engine.createOAuthSecret("flow", FLOW, undefined, caller);

  it("revoked while the resume resolves the name: the door's code, one failed row on the secret, the flow as it was", async () => {
    const caller = operator();
    let since: Mark | undefined;

    await expectVaultError(
      () =>
        heldAt(
          2,
          () => resume(caller),
          () => {
            engine.revokeToken(jtiOf(caller));
            since = mark();
          },
        ),
      ErrorCode.TOKEN_REVOKED,
    );

    expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, RESUMED);
  });

  it("revoked by a second engine right before the resume's own transaction: the same", async () => {
    const other = await elsewhere(engine, opened);
    const caller = operator();
    let since: Mark | undefined;
    // The first transaction is the creation that the taken name refuses.
    beforeTransaction(engine, 2, () => {
      other.revokeToken(jtiOf(caller));
      since = mark();
    });

    await expectVaultError(() => resume(caller), ErrorCode.TOKEN_REVOKED);

    expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, RESUMED);
  });

  it("a name an active secret holds, the token revoked while the resume resolves it, is not told taken", async () => {
    const caller = operator();
    let since: Mark | undefined;

    await expectVaultError(
      () =>
        heldAt(
          2,
          () => engine.createOAuthSecret("oauth", FLOW, undefined, caller),
          () => {
            engine.revokeToken(jtiOf(caller));
            since = mark();
          },
        ),
      ErrorCode.TOKEN_REVOKED,
    );

    expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, {
      type: AuditEventType.OAUTH_AUTHORIZE,
      detail: () => ({ name: "oauth", ...AUTHORIZED }),
    });
  });
});

describe("setMcpServerConfig — the second judgement, of a config that launches something else", () => {
  it("a token revoked behind the first judgement is refused ahead of the admin scope's refusal", async () => {
    engine.grantPolicy(
      { secretId: ids.k, principalType: "agent", principalId: BOT, permissions: ["rotate"] },
      "test",
    );
    const caller = callerOf(engine.createToken(BOT, ["rotate"]));
    const store = storeOf(engine);
    const read = store.getMcpServer.bind(store);
    let since: Mark | undefined;
    vi.spyOn(store, "getMcpServer").mockImplementationOnce((secretId) => {
      engine.revokeToken(jtiOf(caller));
      since = mark();
      return read(secretId);
    });

    await expectVaultError(
      () => engine.setMcpServerConfig(K, MCP_LAUNCH, caller),
      ErrorCode.TOKEN_REVOKED,
    );

    expectOneFailedRow(since as Mark, caller, ErrorCode.TOKEN_REVOKED, ASKS.setMcpServerConfig.row);
  });
});

describe("refreshOAuthToken — the write behind the provider's answer does not ask", () => {
  it("a token revoked while the provider answers stores the rotated refresh token, with its succeeded row", async () => {
    const caller = operator();
    let since: Mark | undefined;
    vi.mocked(pinnedPost).mockImplementationOnce(async () => {
      engine.revokeToken(jtiOf(caller));
      since = mark();
      return answered({ access_token: "renewed", refresh_token: "rotated", expires_in: 3600 });
    });

    await engine.refreshOAuthToken(ids.oauth, caller);

    expect(stored() !== (since as Mark).state).toBe(true);
    expect(rowsSince(since as Mark).map((row) => [row.event_type, row.success])).toStrictEqual([
      [AuditEventType.OAUTH_REFRESH, true],
    ]);
  });
});

describe("the step and the door read a token alike", () => {
  const doorAnswers = (token: string): string => {
    try {
      engine.verifyToken(token);
      return "holds";
    } catch (err) {
      return (err as { code: string }).code;
    }
  };
  const stepAnswers = (caller: CallerContext): string => {
    try {
      engine.listSecrets(undefined, caller);
      return "holds";
    } catch (err) {
      return (err as { code: string }).code;
    }
  };

  it.each([
    { what: "a token nobody revoked", revoke: false },
    { what: "a revoked one, its entry unpruned", revoke: true },
  ])("$what: one code at every instant around its expiry", ({ revoke }) => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const token = engine.createToken("operator", ["admin"], 60_000, { principalType: "user" });
    const caller = callerOf(token);
    const expiry = caller.token_expires_at as number;
    if (revoke) engine.revokeToken(jtiOf(caller));

    const answers = [-60_000, -1, 0, 1, 999, 1000].map((offset) => {
      vi.setSystemTime(expiry + offset);
      // The step first: the door prunes the entry the step has to read as absent.
      return { step: stepAnswers(caller), door: doorAnswers(token) };
    });

    const live = revoke ? ErrorCode.TOKEN_REVOKED : "holds";
    const ended = revoke ? ErrorCode.TOKEN_REVOKED : ErrorCode.TOKEN_EXPIRED;
    expect(answers.map(({ step }) => step)).toStrictEqual([
      live,
      live,
      ended,
      ErrorCode.TOKEN_EXPIRED,
      ErrorCode.TOKEN_EXPIRED,
      ErrorCode.TOKEN_EXPIRED,
    ]);
    expect(answers.map(({ door }) => door)).toStrictEqual(answers.map(({ step }) => step));
  });

  it("a token whose revocation stands in the registry's mirror alone holds for both: revoked_tokens is the truth", () => {
    const token = engine.createToken("operator", ["admin"], 600_000, { principalType: "user" });
    const caller = callerOf(token);
    storeOf(engine).markIssuedTokenRevoked(jtiOf(caller), Date.now());

    expect([stepAnswers(caller), doorAnswers(token)]).toStrictEqual(["holds", "holds"]);
  });

  it("a caller built by hand with a token's id and no expiry is judged on the revocation list alone", () => {
    const expired = operator(0);
    delete expired.token_expires_at;
    const revoked = operator();
    delete revoked.token_expires_at;
    engine.revokeToken(jtiOf(revoked));

    expect([stepAnswers(expired), stepAnswers(revoked)]).toStrictEqual([
      "holds",
      ErrorCode.TOKEN_REVOKED,
    ]);
  });

  it("a caller without a token, and the trusted path, are not asked", () => {
    const tokenless: CallerContext = {
      principal_type: "agent",
      principal_id: "nobody-registered",
      interface: "rest",
    };

    expect([stepAnswers(tokenless), engine.listSecrets().length > 0]).toStrictEqual([
      "holds",
      true,
    ]);
  });
});

describe("a caller without a token — the registry gate that admitted it is asked again", () => {
  const socketCaller = () => proxySocketCaller(CONSUMER, ["k"], "socket");
  const TOKENLESS = { interface: "proxy", tokenless: true, trusted_by: "socket" };
  const PRINCIPAL = `agent:${CONSUMER}`;

  beforeEach(() => {
    engine.grantPolicy(
      { secretId: ids.k, principalType: "agent", principalId: CONSUMER, permissions: ["use"] },
      "test",
    );
  });

  async function endedWhileHeld<T>(
    nth: number,
    call: () => Promise<T>,
    end: () => unknown = () => engine.deactivateAgent(CONSUMER),
  ) {
    let since: Mark | undefined;
    const answer = await heldAt(nth, call, () => {
      end();
      since = mark();
    }).then(
      (value) => ({ value }),
      (err: unknown) => ({ code: (err as { code?: string }).code }),
    );
    return { answer, rows: rowsSince(since as Mark) };
  }

  it("resolveForProxy: a consumer deactivated while the handle resolves is refused with one failed secret.use row, the secret's MCP child left up", async () => {
    const close = vi.fn(() => Promise.resolve());
    await seedLiveStdioEntry(engine, ids.k, close);

    const { answer, rows } = await endedWhileHeld(1, () =>
      engine.resolveForProxy(K, socketCaller(), TARGET),
    );

    expect(answer).toStrictEqual({ code: ErrorCode.AGENT_INACTIVE });
    expect(rows).toStrictEqual([
      {
        event_type: AuditEventType.SECRET_USE,
        success: false,
        secret_id: ids.k,
        principal: PRINCIPAL,
        detail: { ...PROXIED, error: ErrorCode.AGENT_INACTIVE, ...TOKENLESS },
      },
    ]);
    expect(close).toHaveBeenCalledTimes(0);
    expect(registryOf(engine).get(ids.k)).toBeDefined();
  });

  it("resolveForProxy: a consumer deleted while the handle resolves is refused by the gate, not for the grant that went with it", async () => {
    const { answer, rows } = await endedWhileHeld(
      1,
      () => engine.resolveForProxy(K, socketCaller(), TARGET),
      () => engine.deleteAgent(CONSUMER),
    );

    expect(answer).toStrictEqual({ code: ErrorCode.AGENT_NOT_FOUND });
    expect(rows).toStrictEqual([
      {
        event_type: AuditEventType.SECRET_USE,
        success: false,
        secret_id: ids.k,
        principal: PRINCIPAL,
        detail: { ...PROXIED, error: ErrorCode.AGENT_NOT_FOUND, ...TOKENLESS },
      },
    ]);
  });

  it("checkForProxy: the same consumer is given the verdict its gate gives, with one failed secret.check row", async () => {
    const { answer, rows } = await endedWhileHeld(1, () =>
      engine.checkForProxy(K, socketCaller(), TARGET),
    );

    expect(answer).toStrictEqual({
      value: { allowed: false, error: ErrorCode.AGENT_INACTIVE },
    });
    expect(rows).toStrictEqual([
      {
        event_type: AuditEventType.SECRET_CHECK,
        success: false,
        secret_id: ids.k,
        principal: PRINCIPAL,
        detail: { ...PROXIED, error: ErrorCode.AGENT_INACTIVE, ...TOKENLESS },
      },
    ]);
  });

  it("every other method that asks refuses the same consumer with its one failed row, and stores nothing", async () => {
    const PROXYS_OWN = ["resolveForProxy", "checkForProxy", "keptResponseHeaders"];
    const others = ASKING.filter(({ name }) => !PROXYS_OWN.includes(name));
    engine.deactivateAgent(CONSUMER);
    const before = stored();

    const left: Record<string, unknown> = {};
    for (const { name, call } of others) {
      const since = mark();
      const code = await Promise.resolve()
        .then(() => call(socketCaller()))
        .then(
          () => "served",
          (err: unknown) => (err as { code?: string }).code,
        );
      left[name] = { code, rows: rowsSince(since) };
    }

    expect(left).toStrictEqual(
      Object.fromEntries(
        others.map(({ name, row: { type, detail, on } }) => [
          name,
          {
            code: ErrorCode.AGENT_INACTIVE,
            rows: [
              {
                event_type: type,
                success: false,
                secret_id: on === undefined ? null : ids[on],
                principal: PRINCIPAL,
                detail: { ...detail?.(), error: ErrorCode.AGENT_INACTIVE, ...TOKENLESS },
              },
            ],
          },
        ]),
      ),
    );
    expect(stored() === before).toBe(true);
  });

  describe("on the agent socket", () => {
    let keyId: string;
    const signRequest = (): AgentSignRequest => ({
      keyBlob: SSH_KEY,
      data: Buffer.alloc(4),
      flags: 0,
      binding: null,
      forwarding: false,
    });

    beforeEach(async () => {
      keyId = await makeApiKey(engine, "ssh-key", readSshFixture("ed25519_openssh"));
      await engine.setInjectionPolicy("secret://ssh-key", { ssh_agent_socket: true });
      engine.grantPolicy(
        { secretId: keyId, principalType: "agent", principalId: CONSUMER, permissions: ["use"] },
        "test",
      );
    });

    it("listAgentSocketIdentities: a consumer deactivated while its keys are read is served nothing, with one failed vault.read row", async () => {
      const { answer, rows } = await endedWhileHeld(1, () =>
        engine.listAgentSocketIdentities(agentSocketCaller(CONSUMER), null),
      );

      expect(answer).toStrictEqual({ value: [] });
      expect(rows).toStrictEqual([
        {
          event_type: AuditEventType.VAULT_READ,
          success: false,
          secret_id: null,
          principal: PRINCIPAL,
          detail: {
            operation: "agent_socket_identities",
            bound: false,
            error: ErrorCode.AGENT_INACTIVE,
            interface: "ssh_agent",
          },
        },
      ]);
    });

    it("signForAgentSocket: a consumer deactivated while its keys are read is refused with one failed secret.use row, the secret's MCP child left up", async () => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, keyId, close);

      const { answer, rows } = await endedWhileHeld(1, () =>
        engine.signForAgentSocket(agentSocketCaller(CONSUMER), signRequest()),
      );

      expect(answer).toStrictEqual({ code: ErrorCode.AGENT_INACTIVE });
      expect(rows).toStrictEqual([
        {
          event_type: AuditEventType.SECRET_USE,
          success: false,
          secret_id: keyId,
          principal: PRINCIPAL,
          detail: {
            context: "ssh_agent",
            key_fingerprint: sshKeyFingerprint(SSH_KEY),
            error: ErrorCode.AGENT_INACTIVE,
            interface: "ssh_agent",
          },
        },
      ]);
      expect(close).toHaveBeenCalledTimes(0);
    });

    it("signForAgentSocket: a consumer deactivated while its keys are read is not told that no key of its own is the one sent", async () => {
      const { answer, rows } = await endedWhileHeld(1, () =>
        engine.signForAgentSocket(agentSocketCaller(CONSUMER), {
          ...signRequest(),
          keyBlob: fixturePublicBlob("rsa_openssh"),
        }),
      );

      expect(answer).toStrictEqual({ code: ErrorCode.AGENT_INACTIVE });
      expect(rows.map((row) => [row.secret_id, row.detail?.error])).toStrictEqual([
        [null, ErrorCode.AGENT_INACTIVE],
      ]);
    });
  });
});

describe("a token that ends at the grant's judgement leaves the secret's live MCP connection of another caller up", () => {
  const CALLS = [
    { name: "useSecret", call: (c: CallerContext) => engine.useSecret(K, USE, c) },
    { name: "resolveForProxy", call: (c: CallerContext) => engine.resolveForProxy(K, c, TARGET) },
  ];

  it.each(CALLS)(
    "$name: revoked while the handle resolves, though it holds no grant: no child ended, no mcp.terminate row",
    async ({ call }) => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, ids.k, close);
      const caller = callerOf(engine.createToken("stranger", ["use"]));

      await expectVaultError(
        () =>
          heldAt<unknown>(
            1,
            () => call(caller),
            () => engine.revokeToken(jtiOf(caller)),
          ),
        ErrorCode.TOKEN_REVOKED,
      );

      expect(close).toHaveBeenCalledTimes(0);
      expect(registryOf(engine).get(ids.k)).toBeDefined();
      expect(engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE })).toHaveLength(0);
    },
  );

  // A slot is judged after the render's client resolved: a host without a native one skips.
  describe.skipIf(SSH === null)("a render's slot", () => {
    const KEY = "secret://deploy-key";
    const SLOT = "secret://bot-token";
    const render = { type: "sftp", operation: "render", entry: ENTRY_ONE.name } as UseSecretAction;
    const slotRow = {
      handle: SLOT,
      context: "sftp",
      operation: "render",
      entry: ENTRY_ONE.name,
      key: KEY,
    };
    let slotId: string;
    let calls: ReturnType<typeof installRenderSeam>;

    beforeEach(async () => {
      const keyId = await makeApiKey(engine, "deploy-key", "the-key");
      slotId = await makeApiKey(engine, "bot-token", "the-slot");
      await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY_ONE]));
      await engine.setInjectionPolicy(SLOT, {
        render: { entries: [], approvals: [approval(keyId, ENTRY_ONE)] },
      });
      engine.grantPolicy(
        { secretId: keyId, principalType: "agent", principalId: BOT, permissions: ["use"] },
        "test",
      );
      calls = installRenderSeam(engine);
    });

    it("revoked while the slot's handle resolves, though it holds no grant on it: the door's code as itself, one failed row on the slot, its child left up, nothing rendered", async () => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, slotId, close);
      const caller = callerOf(engine.createToken(BOT, ["use"]));
      let since: Mark | undefined;

      await expectVaultError(
        () =>
          heldAt(
            2,
            () => engine.useSecret(KEY, render, caller),
            () => {
              engine.revokeToken(jtiOf(caller));
              since = mark();
            },
          ),
        ErrorCode.TOKEN_REVOKED,
      );

      expect(rowsSince(since as Mark)).toStrictEqual([
        {
          ...failedRow(caller, ErrorCode.TOKEN_REVOKED, {
            type: AuditEventType.SECRET_USE,
            detail: () => slotRow,
          }),
          secret_id: slotId,
        },
      ]);
      expect(close).toHaveBeenCalledTimes(0);
      expect(calls).toHaveLength(0);
    });

    // Built by hand: no interface brings a trusted socket's caller to `useSecret`.
    it("a consumer without a token deactivated while the slot's handle resolves is RENDER_SLOT_REFUSED, its gate's code on the slot's one failed row, its child left up", async () => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, slotId, close);
      for (const id of [slotId, await engine.resolveSecretId(KEY)]) {
        engine.grantPolicy(
          { secretId: id, principalType: "agent", principalId: CONSUMER, permissions: ["use"] },
          "test",
        );
      }
      const caller = proxySocketCaller(CONSUMER, ["deploy-key", "bot-token"], "socket");
      let since: Mark | undefined;

      const err = await expectVaultError(
        () =>
          heldAt(
            2,
            () => engine.useSecret(KEY, render, caller),
            () => {
              engine.deactivateAgent(CONSUMER);
              since = mark();
            },
          ),
        ErrorCode.RENDER_SLOT_REFUSED,
      );

      expect(err.message).toBe(VaultError.renderSlotRefused().message);
      expect(rowsSince(since as Mark)).toStrictEqual([
        {
          event_type: AuditEventType.SECRET_USE,
          success: false,
          secret_id: slotId,
          principal: `agent:${CONSUMER}`,
          detail: {
            ...slotRow,
            error: ErrorCode.AGENT_INACTIVE,
            interface: "proxy",
            tokenless: true,
            trusted_by: "socket",
          },
        },
      ]);
      expect(close).toHaveBeenCalledTimes(0);
      expect(calls).toHaveLength(0);
    });

    it("revoked while the handle of a slot no secret has resolves: the door's code, not RENDER_SLOT_REFUSED", async () => {
      await engine.revokeSecret(SLOT);
      storeOf(engine).deleteSecret(slotId);
      const caller = callerOf(engine.createToken(BOT, ["use"]));
      let since: Mark | undefined;

      await expectVaultError(
        () =>
          heldAt(
            2,
            () => engine.useSecret(KEY, render, caller),
            () => {
              engine.revokeToken(jtiOf(caller));
              since = mark();
            },
          ),
        ErrorCode.TOKEN_REVOKED,
      );

      expect(rowsSince(since as Mark)).toStrictEqual([
        failedRow(caller, ErrorCode.TOKEN_REVOKED, {
          type: AuditEventType.SECRET_USE,
          detail: () => slotRow,
        }),
      ]);
    });

    it("revoked behind the key's judgement, the slot outside its name scope: the door's code, not RENDER_SLOT_REFUSED", async () => {
      const caller = callerOf(engine.createToken(BOT, ["use"], 600_000, { secrets: ["deploy-*"] }));
      let since: Mark | undefined;
      installRenderSeam(engine, undefined, {
        refuseOldClient: async () => {
          engine.revokeToken(jtiOf(caller));
          since = mark();
        },
      });

      await expectVaultError(() => engine.useSecret(KEY, render, caller), ErrorCode.TOKEN_REVOKED);

      expect(rowsSince(since as Mark)).toStrictEqual([
        failedRow(caller, ErrorCode.TOKEN_REVOKED, {
          type: AuditEventType.SECRET_USE,
          detail: () => slotRow,
        }),
      ]);
    });
  });
});

describe("the whole judgement asked again behind a value path's wait: the step, then the grant", () => {
  const SIGNING = "secret://signing-key";
  const PASSWORD = "secret://pw";
  const DEPLOY = "secret://deploy-key";
  const SLOT_A = "secret://slot-a";
  const SLOT_B = "secret://slot-b";
  /** Its name reads as the base64 of six zero bytes, its value stands in its handle's scheme. */
  const WORDY = "secret://AAAAAAAA";
  const HOST_KEY_BLOB = fixturePublicBlob("ecdsa384_openssh");
  const SESSION = Buffer.alloc(32, 0x5a);
  const ENTRY_TWO: RenderEntry = {
    ...ENTRY_ONE,
    name: "two",
    template: `A={{${SLOT_A}}}\nB={{${SLOT_B}}}\n`,
  };
  const DONE: BootstrapOutcome = {
    kind: "done",
    key: "installed",
    sudoers: "not_asked",
    spawn: { exit_code: 0, timed_out: false, network_isolation: false, fs_isolation: false },
  };

  interface ValuePath {
    name: string;
    /** Which name-index derivation of the call the value's own read begins with. */
    nth: number;
    as: () => CallerContext;
    call: (caller: CallerContext) => Promise<unknown>;
    secret: () => string;
    type: AuditEventType;
    detail: Record<string, unknown>;
    permission: "use" | "read";
  }

  let injected: ReturnType<typeof vi.fn>;
  let signingId: string;

  const bot = (): CallerContext => callerOf(engine.createToken(BOT, ["read", "use"]));
  const socketConsumer = (): CallerContext => proxySocketCaller(CONSUMER, ["k"], "socket");
  const signRequest = (): AgentSignRequest => ({
    keyBlob: SSH_KEY,
    data: buildUserauthRequest({
      sessionId: SESSION,
      user: "git",
      algorithm: "ssh-ed25519",
      publicKeyBlob: SSH_KEY,
    }),
    flags: 0,
    binding: { hostKeyBlob: HOST_KEY_BLOB, sessionId: SESSION },
    forwarding: false,
  });

  const USED: ValuePath = {
    name: "useSecret",
    nth: 2,
    as: bot,
    call: (c) => engine.useSecret(K, USE, c),
    secret: () => ids.k,
    type: AuditEventType.SECRET_USE,
    detail: { handle: K, context: "process" },
    permission: "use",
  };
  const RESOLVED: ValuePath = {
    ...USED,
    name: "resolveForProxy",
    call: (c) => engine.resolveForProxy(K, c, TARGET),
    detail: PROXIED,
  };
  const READ: ValuePath = {
    ...USED,
    name: "getSecretValue",
    call: (c) => engine.getSecretValue(K, c),
    type: AuditEventType.SECRET_READ,
    detail: { handle: K, action: "get_value" },
    permission: "read",
  };
  const SIGNED: ValuePath = {
    name: "signForAgentSocket",
    // The key's public half is derived ahead, by a listing.
    nth: 1,
    as: () => agentSocketCaller(CONSUMER),
    call: (c) => engine.signForAgentSocket(c, signRequest()),
    secret: () => signingId,
    type: AuditEventType.SECRET_USE,
    detail: { handle: SIGNING, context: "ssh_agent", key_type: "ssh-ed25519" },
    permission: "use",
  };

  const grantOn = (
    secretId: string,
    principalId: string,
    permissions: ("use" | "read" | "list")[],
  ) => engine.grantPolicy({ secretId, principalType: "agent", principalId, permissions }, "test");

  function revokeGrants(secretId: string): void {
    for (const { id } of engine.listPolicies(secretId)) engine.revokePolicy(id);
  }

  const wayIn = (caller: CallerContext) => ({
    interface: caller.interface,
    ...(caller.tokenless ? { tokenless: true, trusted_by: caller.trusted_by } : {}),
  });

  const refusedRow = (
    { secret, type, detail }: ValuePath,
    caller: CallerContext,
    refusal: Record<string, unknown>,
  ) => ({
    event_type: type,
    success: false,
    secret_id: secret(),
    principal: `${caller.principal_type}:${caller.principal_id}`,
    detail: { ...detail, ...refusal, ...wayIn(caller) },
  });

  /** The path's call under `caller`, whose authority `end` ends while the value is read; its refusal and the rows since. */
  async function endedInWait(
    { nth, call }: Pick<ValuePath, "nth" | "call">,
    caller: CallerContext,
    code: ErrorCode,
    end: () => unknown,
  ) {
    const retained = retainDecryptedValues(engine);
    let since: Mark | undefined;
    const err = await expectVaultError(
      () =>
        heldAt(
          nth,
          () => call(caller),
          async () => {
            await end();
            since = mark();
          },
        ),
      code,
    );
    return {
      err,
      wiped: retained.map(allZero),
      rows: rowsSince(since as Mark),
      stood: stored() === (since as Mark).state,
    };
  }

  beforeEach(async () => {
    grantOn(ids.k, BOT, ["read"]);
    grantOn(ids.k, CONSUMER, ["use"]);
    signingId = await makeApiKey(engine, "signing-key", readSshFixture("ed25519_openssh"));
    await engine.setInjectionPolicy(SIGNING, {
      host_allowlist: ["github.test"],
      ssh_agent_socket: true,
    });
    await engine.setConnectionConfig(SIGNING, {
      ssh: { known_hosts: [fixtureKnownHostsLine("ecdsa384_openssh", "github.test")] },
    });
    grantOn(signingId, CONSUMER, ["use"]);
    await engine.listAgentSocketIdentities(agentSocketCaller(CONSUMER), null);

    const { processInjector } = internals<{
      processInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
    }>(engine);
    injected = vi.spyOn(processInjector, "executeWithSecret") as unknown as typeof injected;
  });

  const TOKEN_ENDS = [
    {
      ended: "is revoked",
      code: ErrorCode.TOKEN_REVOKED,
      end: (caller: CallerContext) => engine.revokeToken(jtiOf(caller)),
    },
    {
      ended: "expires",
      code: ErrorCode.TOKEN_EXPIRED,
      end: (caller: CallerContext) => {
        vi.useFakeTimers({ toFake: ["Date"] });
        vi.setSystemTime(caller.token_expires_at as number);
      },
    },
  ];
  /** What breaks the read of a principal's grants from here on: a fault of the store's, and a stored row that does not parse. */
  const GRANT_FAULTS = [
    {
      fault: "a raw fault of the grants' read",
      code: ErrorCode.INTERNAL_ERROR,
      breakRead: () => {
        vi.spyOn(internals(engine).policyEngine, "grantedPermissions").mockImplementation(() => {
          throw new Error("the read failed");
        });
      },
    },
    {
      fault: "a grant's row that does not parse",
      code: ErrorCode.VAULT_CORRUPTED,
      breakRead: (principalId: string) => {
        storeOf(engine)
          .db.prepare("UPDATE access_policies SET permissions = 'no list' WHERE principal_id = ?")
          .run(principalId);
      },
    },
  ];
  const shortBot = (): CallerContext => callerOf(engine.createToken(BOT, ["read", "use"], 60_000));

  it.each(
    [USED, RESOLVED, READ].flatMap((path) => TOKEN_ENDS.map((ends) => ({ ...path, ...ends }))),
  )(
    "$name: a token that $ended while the value is read is answered $code with the call's one failed row, the value wiped, nothing handed out",
    async ({ code, end, ...path }) => {
      const caller = shortBot();

      const { err, wiped, rows, stood } = await endedInWait(path, caller, code, () => end(caller));

      expect(wiped).toStrictEqual([true]);
      expect(rows).toStrictEqual([refusedRow(path, caller, { error: code })]);
      expect(stood).toBe(true);
      expect((JSON.stringify(rows) + err.message).includes(jtiOf(caller))).toBe(false);
      expect(injected).toHaveBeenCalledTimes(0);
    },
  );

  // An agent socket's caller carries no token: its registry gate stands in its place.
  it.each(
    [{ ...RESOLVED, as: socketConsumer }, SIGNED].flatMap((path) => [
      {
        ...path,
        ended: "deactivated",
        code: ErrorCode.AGENT_INACTIVE,
        end: () => engine.deactivateAgent(CONSUMER),
      },
      {
        ...path,
        ended: "deleted",
        code: ErrorCode.AGENT_NOT_FOUND,
        end: () => engine.deleteAgent(CONSUMER),
      },
    ]),
  )(
    "$name: a consumer without a token, $ended while the value is read, is refused $code by its gate with the call's one failed row, the secret's MCP child left up",
    async ({ code, end, ...path }) => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, path.secret(), close);
      const caller = path.as();

      const { wiped, rows } = await endedInWait(path, caller, code, end);

      expect(wiped).toStrictEqual([true]);
      expect(rows).toStrictEqual([refusedRow(path, caller, { error: code })]);
      expect(close).toHaveBeenCalledTimes(0);
    },
  );

  it.each(
    [USED, RESOLVED, READ, SIGNED].flatMap((path) => [
      { ...path, left: "nothing", keeps: [] as "list"[], code: ErrorCode.SECRET_NOT_FOUND },
      { ...path, left: "list", keeps: ["list"] as "list"[], code: ErrorCode.ACCESS_DENIED },
    ]),
  )(
    "$name: a grant revoked while the value is read, $left left, is refused $code as the first judgement refuses it, in its words, with one failed ACCESS_DENIED row",
    async ({ keeps, code, ...path }) => {
      const caller = path.as();

      const { err, wiped, rows } = await endedInWait(path, caller, code, () => {
        revokeGrants(path.secret());
        if (keeps.length > 0) grantOn(path.secret(), caller.principal_id, keeps);
      });

      expect(wiped).toStrictEqual([true]);
      expect(rows).toStrictEqual([
        refusedRow(path, caller, {
          required_permission: path.permission,
          error: ErrorCode.ACCESS_DENIED,
        }),
      ]);
      expect(injected).toHaveBeenCalledTimes(0);
      const first = await expectVaultError(() => path.call(caller), code);
      expect(err.message).toBe(first.message);
    },
  );

  it.each([
    { ...USED, ends: ["use_denied"] },
    { ...RESOLVED, ends: ["use_denied"] },
    { ...SIGNED, ends: ["use_denied"] },
    { ...READ, ends: [] },
  ])(
    "$name: a grant revoked while the value is read ends the secret's MCP child where the first judgement's denial does, an ended token none",
    async ({ ends, ...path }) => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, path.secret(), close);
      if (path.name !== SIGNED.name) {
        const ended = path.as();
        await endedInWait(path, ended, ErrorCode.TOKEN_REVOKED, () =>
          engine.revokeToken(jtiOf(ended)),
        );
        expect(close).toHaveBeenCalledTimes(0);
      }

      await endedInWait(path, path.as(), ErrorCode.SECRET_NOT_FOUND, () =>
        revokeGrants(path.secret()),
      );

      expect(close).toHaveBeenCalledTimes(ends.length);
      expect(
        engine
          .queryAudit({ eventType: AuditEventType.MCP_TERMINATE })
          .map((row) => row.detail?.reason),
      ).toStrictEqual(ends);
    },
  );

  it.each([USED, RESOLVED, SIGNED])(
    "$name: the value is wiped by the time a denied grant's MCP child is ended",
    async (path) => {
      const retained = retainDecryptedValues(engine);
      let whenEnded: boolean[] | undefined;
      await seedLiveStdioEntry(engine, path.secret(), () => {
        whenEnded = retained.map(allZero);
        return Promise.resolve();
      });

      await endedInWait(path, path.as(), ErrorCode.SECRET_NOT_FOUND, () =>
        revokeGrants(path.secret()),
      );

      expect(whenEnded).toStrictEqual([true]);
    },
  );

  it.each(
    [USED, RESOLVED, SIGNED].flatMap((path) => [
      {
        ...path,
        refused: "a denied grant",
        code: ErrorCode.SECRET_NOT_FOUND,
        end: () => revokeGrants(path.secret()),
        left: ErrorCode.ACCESS_DENIED,
      },
      ...GRANT_FAULTS.map(({ fault, code, breakRead }) => ({
        ...path,
        refused: fault,
        // A raw fault's row is the net's, behind the child's end: there the seal writes it, and answers.
        ...(code === ErrorCode.INTERNAL_ERROR
          ? { code: ErrorCode.VAULT_LOCKED, left: ErrorCode.VAULT_LOCKED }
          : { code, left: code }),
        end: () => breakRead(path.as().principal_id),
      })),
    ]),
  )(
    "$name: a seal that lands while $refused ends the MCP child finds the use's one row or writes it, never a second",
    async ({ code, end, left, ...path }) => {
      const other = await elsewhere(engine, opened);
      await seedLiveStdioEntry(engine, path.secret(), () => sealAtNextCall(engine));
      const caller = path.as();
      let lastRow = 0;

      await expectVaultError(
        () =>
          heldAt(
            path.nth,
            () => path.call(caller),
            () => {
              end();
              ({ lastRow } = mark());
            },
          ),
        code,
      );

      expect(
        other
          .queryAudit({ eventType: AuditEventType.SECRET_USE })
          .filter((row) => row.id > lastRow)
          .map((row) => row.detail?.error),
      ).toStrictEqual([left]);
    },
  );

  it.each(
    [USED, RESOLVED, SIGNED].flatMap((path) => [
      {
        ...path,
        refused: "a denied grant",
        code: ErrorCode.SECRET_NOT_FOUND,
        end: () => revokeGrants(path.secret()),
        left: ErrorCode.ACCESS_DENIED,
      },
      ...GRANT_FAULTS.map(({ fault, code, breakRead }) => ({
        ...path,
        refused: fault,
        // A raw fault has no row by then: the revoke ends the use, and the net's row is refused.
        ...(code === ErrorCode.INTERNAL_ERROR
          ? { code: ErrorCode.SECRET_REVOKED, left: ErrorCode.SECRET_REVOKED }
          : { code, left: code }),
        end: () => breakRead(path.as().principal_id),
      })),
    ]),
  )(
    "$name: a revoke that lands while $refused ends the MCP child finds the use's one row or writes it, never a second",
    async ({ code, end, left, ...path }) => {
      await seedLiveStdioEntry(engine, path.secret(), () =>
        engine.revokeSecret(path.detail.handle as string),
      );

      const { rows } = await endedInWait(path, path.as(), code, end);

      expect(
        rows
          .filter((row) => row.event_type === AuditEventType.SECRET_USE)
          .map((row) => row.detail?.error),
      ).toStrictEqual([left]);
    },
  );

  it.each([USED, RESOLVED, SIGNED])(
    "$name: the refusal is never scanned for the value, whose place in the handle a marker would tell",
    async (path) => {
      const name = WORDY.slice("secret://".length);
      const wordyId = await makeApiKey(engine, name, readSshFixture("ed25519_openssh"));
      await engine.setInjectionPolicy(
        WORDY,
        path.name === SIGNED.name
          ? { host_allowlist: ["github.test"], ssh_agent_socket: true }
          : { url_allowlist: ["https://api.example.com/*"], proxy: true },
      );
      await engine.setConnectionConfig(WORDY, {
        ssh: { known_hosts: [fixtureKnownHostsLine("ecdsa384_openssh", "github.test")] },
      });
      if (path.name === SIGNED.name) await engine.revokeSecret(SIGNING);
      grantOn(wordyId, BOT, ["use"]);
      grantOn(wordyId, CONSUMER, ["use"]);
      await engine.listAgentSocketIdentities(agentSocketCaller(CONSUMER), null);
      const calls: Record<string, ValuePath["call"]> = {
        [USED.name]: (c) =>
          engine.useSecret(
            WORDY,
            {
              type: "http",
              method: "GET",
              url: "https://api.example.com/user",
              injection: { type: "bearer" },
            },
            c,
          ),
        [RESOLVED.name]: (c) => engine.resolveForProxy(WORDY, c, TARGET),
        [SIGNED.name]: SIGNED.call,
      };

      const { err } = await endedInWait(
        { nth: path.nth, call: calls[path.name] as ValuePath["call"] },
        path.as(),
        ErrorCode.SECRET_NOT_FOUND,
        async () => {
          await engine.rotateSecret(WORDY, bytes("secret"));
          revokeGrants(wordyId);
        },
      );

      expect(err.message).toBe(`Secret not found: ${WORDY}`);
    },
  );

  it.each([USED, RESOLVED])(
    "$name: an ended token's refusal whose row cannot be written ends no MCP child, a denied grant's does; each is INTERNAL_ERROR, the value wiped",
    async (path) => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, path.secret(), close);
      const failNextRow = () =>
        vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementationOnce(() => {
          throw new Error("audit unavailable");
        });

      const caller = path.as();
      const ended = await endedInWait(path, caller, ErrorCode.INTERNAL_ERROR, () => {
        engine.revokeToken(jtiOf(caller));
        failNextRow();
      });
      expect(ended.wiped).toStrictEqual([true]);
      expect(close).toHaveBeenCalledTimes(0);

      const denied = await endedInWait(path, path.as(), ErrorCode.INTERNAL_ERROR, () => {
        revokeGrants(path.secret());
        failNextRow();
      });
      expect(denied.wiped).toStrictEqual([true]);
      expect(close).toHaveBeenCalledTimes(1);
    },
  );

  it.each([USED, RESOLVED])(
    "$name: a fault of the read of the token behind the wait is INTERNAL_ERROR with one failed row, the value wiped, the MCP child left up",
    async (path) => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, path.secret(), close);

      const { wiped, rows } = await endedInWait(path, path.as(), ErrorCode.INTERNAL_ERROR, () =>
        vi.spyOn(storeOf(engine), "isTokenRevoked").mockImplementationOnce(() => {
          throw new Error("the read failed");
        }),
      );

      expect(wiped).toStrictEqual([true]);
      expect(rows.map((row) => [row.event_type, row.success, row.detail?.error])).toStrictEqual([
        [AuditEventType.SECRET_USE, false, ErrorCode.INTERNAL_ERROR],
      ]);
      expect(injected).toHaveBeenCalledTimes(0);
      expect(close).toHaveBeenCalledTimes(0);
    },
  );

  it.each([USED, RESOLVED, SIGNED].flatMap((path) => GRANT_FAULTS.map((f) => ({ ...path, ...f }))))(
    "$name: $fault behind the wait answers and ends the MCP child as at the first judgement, with one failed $code row, the value wiped",
    async ({ code, breakRead, ...path }) => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, path.secret(), close);
      const caller = path.as();

      const { err, wiped, rows } = await endedInWait(path, caller, code, () =>
        breakRead(caller.principal_id),
      );

      expect(wiped).toStrictEqual([true]);
      const uses = rows.filter((row) => row.event_type === AuditEventType.SECRET_USE);
      expect(uses.map((row) => [row.success, row.secret_id, row.detail?.error])).toStrictEqual([
        [false, path.secret(), code],
      ]);
      if (code === ErrorCode.VAULT_CORRUPTED) {
        expect(uses[0]).toStrictEqual(refusedRow(path, caller, { error: code }));
      }
      expect(close).toHaveBeenCalledTimes(1);
      expect(injected).toHaveBeenCalledTimes(0);
      const first = await expectVaultError(() => path.call(caller), code);
      expect(err.message).toBe(first.message);
    },
  );

  it.each([
    {
      name: "useSecret",
      call: (c: CallerContext) =>
        engine.useSecret(
          "secret://stale",
          {
            type: "http",
            method: "GET",
            url: "https://api.example.com/user",
            injection: { type: "bearer" },
          },
          c,
        ),
    },
    {
      name: "resolveForProxy",
      call: (c: CallerContext) => engine.resolveForProxy("secret://stale", c, TARGET),
    },
  ])(
    "$name of an OAuth secret: a token revoked while the provider answers the refresh is refused TOKEN_REVOKED behind the refresh's own row, nothing sent",
    async ({ call }) => {
      const { secretId, flowMark } = await engine.createOAuthSecret("stale", FLOW);
      await engine.completeOAuthFlow(secretId, "old", "refresh", Date.now() + 1000, flowMark);
      await engine.setInjectionPolicy("secret://stale", {
        url_allowlist: ["https://api.example.com/*"],
        proxy: true,
      });
      grantOn(secretId, BOT, ["use"]);
      const { httpInjector } = internals<{
        httpInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
      }>(engine);
      const sent = vi.spyOn(httpInjector, "executeWithSecret").mockResolvedValue({});
      const caller = bot();
      let since: Mark | undefined;
      vi.mocked(pinnedPost).mockImplementationOnce(async () => {
        engine.revokeToken(jtiOf(caller));
        since = mark();
        return answered({ access_token: "renewed", refresh_token: "rotated", expires_in: 3600 });
      });

      await expectVaultError(() => call(caller), ErrorCode.TOKEN_REVOKED);

      expect(
        rowsSince(since as Mark).map((row) => [row.event_type, row.success, row.detail?.error]),
      ).toStrictEqual([
        [AuditEventType.OAUTH_REFRESH, true, undefined],
        [AuditEventType.SECRET_USE, false, ErrorCode.TOKEN_REVOKED],
      ]);
      expect(sent).toHaveBeenCalledTimes(0);
    },
  );

  it("getSecretValue: the grant is asked on the secret whose value was read: one created under the name meanwhile is refused, its value wiped", async () => {
    const caller = bot();
    const created: string[] = [];

    const { wiped, rows } = await endedInWait(
      READ,
      caller,
      ErrorCode.SECRET_NOT_FOUND,
      async () => {
        await engine.revokeSecret(K);
        created.push(await makeApiKey(engine, "k", "another secret's value"));
      },
    );

    expect(wiped).toStrictEqual([true]);
    expect(rows).toStrictEqual([
      {
        ...refusedRow(READ, caller, {
          required_permission: "read",
          error: ErrorCode.ACCESS_DENIED,
        }),
        secret_id: created[0],
      },
    ]);
  });

  it.each([
    { ...USED, succeeded: AuditEventType.SECRET_USE },
    { ...READ, succeeded: AuditEventType.SECRET_READ },
    { ...SIGNED, succeeded: AuditEventType.SECRET_USE },
    {
      ...RESOLVED,
      call: async (c: CallerContext) =>
        (await engine.resolveForProxy(K, c, TARGET)).complete({ status: 200, sanitized: false }),
      succeeded: AuditEventType.SECRET_USE,
    },
  ])(
    "$name: a held call whose caller still holds is served once, with one row",
    async ({ succeeded, ...path }) => {
      const caller = path.as();
      let since: Mark | undefined;

      await heldAt(
        path.nth,
        () => path.call(caller),
        () => {
          since = mark();
        },
      );

      expect(rowsSince(since as Mark).map((row) => [row.event_type, row.success])).toStrictEqual([
        [succeeded, true],
      ]);
      expect(injected).toHaveBeenCalledTimes(path.name === USED.name ? 1 : 0);
    },
  );

  /** What happens from the last read of the grants on: `asked`, `act`, and `turn` once the turn that read them has ended. */
  function turnOfTheLastAsk(): { log: string[]; act: () => void } {
    const log: string[] = [];
    const { policyEngine } = internals(engine);
    const read = policyEngine.grantedPermissions.bind(policyEngine);
    vi.spyOn(policyEngine, "grantedPermissions").mockImplementation((...args) => {
      log.length = 0;
      log.push("asked");
      queueMicrotask(() => log.push("turn"));
      return read(...args);
    });
    return {
      log,
      act: () => {
        log.push("act");
      },
    };
  }

  it.each([USED, RESOLVED, READ, SIGNED])(
    "$name: the act follows the second judgement in its own turn: nothing can end the caller between the two",
    async (path) => {
      const { log, act } = turnOfTheLastAsk();
      const store = storeOf(engine);
      const insert = store.insertAuditEvent.bind(store);
      vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
        act();
        return insert(...args);
      });
      injected.mockImplementation(async () => act());
      const leases = internals<{ openProxyLease: (...args: unknown[]) => unknown }>(engine);
      const open = leases.openProxyLease.bind(engine);
      vi.spyOn(leases, "openProxyLease").mockImplementation((...args) => {
        act();
        return open(...args);
      });

      await path.call(path.as());

      expect(log.slice(0, 2)).toStrictEqual(["asked", "act"]);
    },
  );

  it.each([
    {
      injector: "mcpInjector",
      method: "executeWithSecret",
      action: { type: "mcp", server: "docs", tool: "echo", arguments: {} },
    },
    {
      injector: "databaseInjector",
      method: "executeWithSecret",
      action: {
        type: "database",
        engine: "postgresql",
        host: "db.example.com",
        database: "app",
        query: "SELECT 1",
      },
    },
    {
      injector: "smtpInjector",
      method: "run",
      action: {
        type: "smtp",
        host: "smtp.example.com",
        security: "tls",
        from: "bot@example.com",
        to: ["ops@example.com"],
        subject: "s",
        text: "t",
      },
    },
  ])(
    "useSecret in the $action.type context under pq_key_exchange: the act follows the second judgement in its own turn, though the arm judges its stored configuration again ahead of it",
    async ({ injector, method, action }) => {
      await engine.setInjectionPolicy(K, { pq_key_exchange: true });
      const { log, act } = turnOfTheLastAsk();
      const target = internals<Record<string, Record<string, (...args: unknown[]) => unknown>>>(
        engine,
      )[injector] as Record<string, (...args: unknown[]) => unknown>;
      vi.spyOn(target, method).mockImplementation(async () => {
        act();
        throw new Error("nothing is sent here");
      });

      await expectVaultError(
        () => engine.useSecret(K, action as unknown as UseSecretAction, bot()),
        ErrorCode.INTERNAL_ERROR,
      );

      expect(log.slice(0, 2)).toStrictEqual(["asked", "act"]);
    },
  );

  const endCaller = (caller: CallerContext): void => {
    if (caller.token_id === undefined) engine.deactivateAgent(caller.principal_id);
    else engine.revokeToken(jtiOf(caller));
  };

  /** The codes on the `secret.*` rows a second engine finds behind `lastRow`. */
  const codesSince = (other: VaultEngine, lastRow: number): unknown[] =>
    other
      .queryAudit({})
      .filter((row) => row.id > lastRow && row.event_type.startsWith("secret."))
      .map((row) => row.detail?.error);

  /**
   * The call, answered `code`, where its caller ends and a lock begins while the value is read: the
   * engine is sealed at the lock's call, its keys and its store still there until the call has ended.
   */
  async function lockedInWait(
    { nth, call }: Pick<ValuePath, "nth" | "call">,
    caller: CallerContext,
    code: ErrorCode = ErrorCode.VAULT_LOCKED,
  ): Promise<{ other: VaultEngine; codes: unknown[] }> {
    const other = await elsewhere(engine, opened);
    const gate = deferred<undefined>();
    await seedLiveStdioEntry(engine, ids.cert, () => gate.promise);
    let locked: Promise<void> | undefined;
    let lastRow = 0;
    await expectVaultError(
      () =>
        heldAt(
          nth,
          () => call(caller),
          () => {
            endCaller(caller);
            ({ lastRow } = mark());
            locked = engine.lock();
          },
        ),
      code,
    );
    gate.resolve(undefined);
    await locked;
    return { other, codes: codesSince(other, lastRow) };
  }

  it.each([RESOLVED, SIGNED])(
    "$name: a caller that ends in the lock's window while the value is read: VAULT_LOCKED and no row, not the caller's refusal",
    async (path) => {
      expect((await lockedInWait(path, path.as())).codes).toStrictEqual([]);
    },
  );

  it.each([USED, READ])(
    "$name: a caller that ends in the lock's window while the value is read is answered its own code with its one row, until the seal reaches the call's logger",
    async (path) => {
      const { codes } = await lockedInWait(path, path.as(), ErrorCode.TOKEN_REVOKED);

      expect(codes).toStrictEqual([ErrorCode.TOKEN_REVOKED]);
    },
  );

  it("getSecretValue on an engine destroyed as the decrypt ends: VAULT_LOCKED and no row, not the closed store's error", async () => {
    const other = await elsewhere(engine, opened);
    const caller = bot();
    let lastRow = 0;
    wipeDuring(internals(engine).secretManager, "getSecretValue", async () => {
      endCaller(caller);
      ({ lastRow } = mark());
      await engine.destroy();
    });

    await expectVaultError(() => READ.call(caller), ErrorCode.VAULT_LOCKED);

    expect(codesSince(other, lastRow)).toStrictEqual([]);
  });

  // A bootstrap and a render resolve `ssh` ahead of their decrypts: a host without a native one skips.
  describe.skipIf(SSH === null)("a bootstrap, ahead of its claim", () => {
    let passwordId: string;
    let ran: ReturnType<typeof vi.fn>;
    const BOOTED: ValuePath = {
      ...USED,
      name: "a bootstrap",
      call: (c) => engine.useSecret(PASSWORD, BOOT, c),
      secret: () => passwordId,
      detail: B0,
    };

    beforeEach(async () => {
      // The value stands in the refusal's own words.
      passwordId = await makeApiKey(engine, "pw", "secret");
      await engine.setInjectionPolicy(PASSWORD, {
        command_allowlist: ["ssh"],
        ssh_bootstrap: BLOCK,
      });
      grantOn(passwordId, BOT, ["use"]);
      ran = vi.fn(() => Promise.resolve(DONE));
      internals<{ sshBootstrap: SshBootstrapSeam }>(engine).sshBootstrap = {
        refuseVaultHost: () => undefined,
        refuseOldClient: () => Promise.resolve(),
        refuseClassicalClient: () => Promise.resolve([]),
        refuseClientWithoutKeyType: () => Promise.resolve(),
        run: ran as unknown as SshBootstrapSeam["run"],
      };
    });

    it.each(TOKEN_ENDS)(
      "a token that $ended while the password is read is answered $code: no mark claimed, nothing run, the secret as it was, one failed row in the bootstrap's form, its MCP child left up",
      async ({ code, end }) => {
        const close = vi.fn(() => Promise.resolve());
        await seedLiveStdioEntry(engine, passwordId, close);
        const caller = shortBot();

        const { wiped, rows, stood } = await endedInWait(BOOTED, caller, code, () => end(caller));

        expect(wiped).toStrictEqual([true]);
        expect(rows).toStrictEqual([refusedRow(BOOTED, caller, { error: code })]);
        expect(stood).toBe(true);
        expect(storeOf(engine).readBootstrapMark(passwordId)).toBeUndefined();
        expect(ran).toHaveBeenCalledTimes(0);
        expect(close).toHaveBeenCalledTimes(0);
      },
    );

    it("a token revoked while the client's version is read is answered TOKEN_REVOKED behind the decrypt, no mark claimed", async () => {
      const caller = bot();
      let since: Mark | undefined;
      internals<{ sshBootstrap: SshBootstrapSeam }>(engine).sshBootstrap.refuseOldClient =
        async () => {
          engine.revokeToken(jtiOf(caller));
          since = mark();
        };

      await expectVaultError(() => BOOTED.call(caller), ErrorCode.TOKEN_REVOKED);

      expect(rowsSince(since as Mark)).toStrictEqual([
        refusedRow(BOOTED, caller, { error: ErrorCode.TOKEN_REVOKED }),
      ]);
      expect(storeOf(engine).readBootstrapMark(passwordId)).toBeUndefined();
      expect(ran).toHaveBeenCalledTimes(0);
    });

    it("a grant revoked while the password is read is refused as the first judgement refuses it, in its words, unscanned: no mark claimed, the MCP child ended", async () => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, passwordId, close);
      const caller = bot();

      const { err, wiped, rows, stood } = await endedInWait(
        BOOTED,
        caller,
        ErrorCode.SECRET_NOT_FOUND,
        () => revokeGrants(passwordId),
      );

      expect(err.message).toBe(`Secret not found: ${PASSWORD}`);
      expect(wiped).toStrictEqual([true]);
      expect(rows[0]).toStrictEqual(
        refusedRow(BOOTED, caller, { required_permission: "use", error: ErrorCode.ACCESS_DENIED }),
      );
      expect(rows.slice(1).map((row) => [row.event_type, row.detail?.reason])).toStrictEqual([
        [AuditEventType.MCP_TERMINATE, "use_denied"],
      ]);
      expect(stood).toBe(true);
      expect(ran).toHaveBeenCalledTimes(0);
      expect(close).toHaveBeenCalledTimes(1);
    });

    it.each(GRANT_FAULTS)(
      "$fault while the password is read answers and ends the MCP child as at the first judgement, with one failed $code row, no mark claimed",
      async ({ code, breakRead }) => {
        const close = vi.fn(() => Promise.resolve());
        await seedLiveStdioEntry(engine, passwordId, close);
        const caller = bot();

        const { err, wiped, rows } = await endedInWait(BOOTED, caller, code, () => breakRead(BOT));

        expect(wiped).toStrictEqual([true]);
        expect(
          rows
            .filter((row) => row.event_type === AuditEventType.SECRET_USE)
            .map((row) => [row.success, row.secret_id, row.detail?.error]),
        ).toStrictEqual([[false, passwordId, code]]);
        expect(close).toHaveBeenCalledTimes(1);
        expect(storeOf(engine).readBootstrapMark(passwordId)).toBeUndefined();
        expect(ran).toHaveBeenCalledTimes(0);
        const first = await expectVaultError(() => BOOTED.call(caller), code);
        expect(err.message).toBe(first.message);
      },
    );

    it("an ended token whose secret holds no ssh password is told of the token, not of the value's shape", async () => {
      const caller = bot();

      const { rows } = await endedInWait(BOOTED, caller, ErrorCode.TOKEN_REVOKED, async () => {
        await engine.rotateSecret(PASSWORD, bytes("two\nlines"));
        engine.revokeToken(jtiOf(caller));
      });

      expect(rows).toStrictEqual([refusedRow(BOOTED, caller, { error: ErrorCode.TOKEN_REVOKED })]);
    });

    it("a token revoked in the lock's window while the password is read: VAULT_LOCKED, no row, no mark", async () => {
      const { other, codes } = await lockedInWait(BOOTED, bot());

      expect(codes).toStrictEqual([]);
      expect(storeOf(other).readBootstrapMark(passwordId)).toBeUndefined();
      expect(ran).toHaveBeenCalledTimes(0);
    });

    it("the claim follows the second judgement in its own turn", async () => {
      const { log, act } = turnOfTheLastAsk();
      const store = storeOf(engine);
      const claim = store.claimBootstrapMark.bind(store);
      vi.spyOn(store, "claimBootstrapMark").mockImplementation((...args) => {
        act();
        return claim(...args);
      });

      await BOOTED.call(bot());

      expect(log.slice(0, 2)).toStrictEqual(["asked", "act"]);
    });

    it("a held bootstrap whose token stays valid runs once", async () => {
      const caller = bot();

      await heldAt(
        BOOTED.nth,
        () => BOOTED.call(caller),
        () => undefined,
      );

      expect(ran).toHaveBeenCalledTimes(1);
      expect(
        engine
          .queryAudit({ eventType: AuditEventType.SECRET_USE, secretId: passwordId })
          .map((row) => row.success),
      ).toStrictEqual([true, true]);
    });
  });

  describe.skipIf(SSH === null)("a render, behind its last slot's decrypt", () => {
    const WHERE = {
      host: ENTRY_TWO.host,
      port: ENTRY_TWO.port,
      user: ENTRY_TWO.user,
      remote_path: ENTRY_TWO.path,
    };
    const ISO = { network_isolation: false, fs_isolation: false };
    const FORM = { context: "sftp", operation: "render", entry: ENTRY_TWO.name };
    const DENIED = { required_permission: "use", error: ErrorCode.ACCESS_DENIED };
    // The key's handle and each slot's are resolved for their judgement, then each again for its value.
    const KEY_READ = 4;
    const LAST_SLOT_READ = 6;
    let owned: Record<"key" | "a" | "b", string>;
    let calls: ReturnType<typeof installRenderSeam>;
    let closed: (keyof typeof owned)[];
    /** Every value the render decrypted, zeroed or not, as each child was ended. */
    let wipedAtClose: boolean[][];

    const render = (c: CallerContext) =>
      engine.useSecret(
        DEPLOY,
        { type: "sftp", operation: "render", entry: ENTRY_TWO.name } as UseSecretAction,
        c,
      );

    /** The rows a render leaves from its first decrypt on: the key's, then each slot's. */
    function renderRows(
      caller: CallerContext,
      success: boolean,
      onKey: Record<string, unknown>,
      onSlot: Partial<Record<"a" | "b", Record<string, unknown>>> = {},
    ) {
      const common = {
        event_type: AuditEventType.SECRET_USE,
        success,
        principal: `${caller.principal_type}:${caller.principal_id}`,
      };
      return [
        {
          ...common,
          secret_id: owned.key,
          detail: {
            ...FORM,
            ...WHERE,
            slots: [SLOT_A, SLOT_B],
            written: success ? "yes" : "no",
            ...ISO,
            ...onKey,
            ...wayIn(caller),
          },
        },
        ...(["a", "b"] as const).map((slot) => ({
          ...common,
          secret_id: owned[slot],
          detail: { ...FORM, key: DEPLOY, ...WHERE, ...ISO, ...onSlot[slot], ...wayIn(caller) },
        })),
      ];
    }

    beforeEach(async () => {
      owned = {
        // The key's value stands in the refusal's own words.
        key: await makeApiKey(engine, "deploy-key", "secret"),
        a: await makeApiKey(engine, "slot-a", "the-value-a"),
        b: await makeApiKey(engine, "slot-b", "the-value-b"),
      };
      await engine.setInjectionPolicy(DEPLOY, keyPolicy([ENTRY_TWO]));
      for (const handle of [SLOT_A, SLOT_B]) {
        await engine.setInjectionPolicy(handle, {
          render: { entries: [], approvals: [approval(owned.key, ENTRY_TWO)] },
        });
      }
      closed = [];
      wipedAtClose = [];
      const retained = retainDecryptedValues(engine);
      for (const [slot, id] of Object.entries(owned)) {
        grantOn(id, BOT, ["use"]);
        await seedLiveStdioEntry(engine, id, () => {
          closed.push(slot as keyof typeof owned);
          wipedAtClose.push(retained.map(allZero));
          return Promise.resolve();
        });
      }
      calls = installRenderSeam(engine);
    });

    it.each(
      [
        { read: "the key", nth: KEY_READ },
        { read: "the last slot", nth: LAST_SLOT_READ },
      ].flatMap((wait) => TOKEN_ENDS.map((ends) => ({ ...wait, ...ends }))),
    )(
      "a token that $ended while $read is read is answered $code: nothing run, every value wiped, the key's row its code and each slot's a failure without one, no MCP child ended",
      async ({ nth, code, end }) => {
        const caller = shortBot();

        const { wiped, rows } = await endedInWait({ nth, call: render }, caller, code, () =>
          end(caller),
        );

        expect(wiped).toStrictEqual([true, true, true]);
        expect(rows).toStrictEqual(renderRows(caller, false, { error: code }));
        expect(calls).toHaveLength(0);
        expect(closed).toStrictEqual([]);
      },
    );

    it("the key's grant revoked while the last slot is read is refused as the first judgement refuses it, in its words, unscanned; its MCP child alone ends", async () => {
      const caller = bot();

      const { err, wiped, rows } = await endedInWait(
        { nth: LAST_SLOT_READ, call: render },
        caller,
        ErrorCode.SECRET_NOT_FOUND,
        () => revokeGrants(owned.key),
      );

      expect(err.message).toBe(`Secret not found: ${DEPLOY}`);
      expect(wiped).toStrictEqual([true, true, true]);
      expect(rows.slice(0, 3)).toStrictEqual(renderRows(caller, false, DENIED));
      expect(rows.slice(3).map((row) => [row.secret_id, row.detail?.reason])).toStrictEqual([
        [owned.key, "use_denied"],
      ]);
      expect(calls).toHaveLength(0);
      expect(closed).toStrictEqual(["key"]);
    });

    it.each(["a", "b"] as const)(
      "slot %s's grant revoked while the last slot is read is RENDER_SLOT_REFUSED, its real code on that slot's row alone; its MCP child alone ends",
      async (slot) => {
        const caller = bot();

        const { err, wiped, rows } = await endedInWait(
          { nth: LAST_SLOT_READ, call: render },
          caller,
          ErrorCode.RENDER_SLOT_REFUSED,
          () => revokeGrants(owned[slot]),
        );

        expect(err.message).toBe(VaultError.renderSlotRefused().message);
        expect(wiped).toStrictEqual([true, true, true]);
        expect(rows.slice(0, 3)).toStrictEqual(
          renderRows(caller, false, { error: ErrorCode.RENDER_SLOT_REFUSED }, { [slot]: DENIED }),
        );
        expect(rows.slice(3).map((row) => [row.secret_id, row.detail?.reason])).toStrictEqual([
          [owned[slot], "use_denied"],
        ]);
        expect(calls).toHaveLength(0);
        expect(closed).toStrictEqual([slot]);
      },
    );

    it.each(["key", "a"] as const)(
      "the key's value and every slot's are wiped by the time the MCP child of a denied grant is ended, %s's",
      async (which) => {
        await endedInWait(
          { nth: LAST_SLOT_READ, call: render },
          bot(),
          which === "key" ? ErrorCode.SECRET_NOT_FOUND : ErrorCode.RENDER_SLOT_REFUSED,
          () => revokeGrants(owned[which]),
        );

        expect(wipedAtClose).toStrictEqual([[true, true, true]]);
      },
    );

    it.each(GRANT_FAULTS)(
      "$fault while the last slot is read answers and ends the key's MCP child as at the first judgement, the key's row $code, each slot's a failure without one",
      async ({ code, breakRead }) => {
        const caller = bot();

        const { err, wiped, rows } = await endedInWait(
          { nth: LAST_SLOT_READ, call: render },
          caller,
          code,
          () => breakRead(BOT),
        );

        expect(wiped).toStrictEqual([true, true, true]);
        expect(rows.filter((row) => row.event_type === AuditEventType.SECRET_USE)).toStrictEqual(
          renderRows(caller, false, { error: code }),
        );
        expect(closed).toStrictEqual(["key"]);
        expect(calls).toHaveLength(0);
        if (code === ErrorCode.VAULT_CORRUPTED) {
          const first = await expectVaultError(() => render(caller), code);
          expect(err.message).toBe(first.message);
        }
      },
    );

    it("a raw fault of the read of a slot's grant behind the wait is RENDER_SLOT_REFUSED as at the first judgement, INTERNAL_ERROR on that slot's row alone, no MCP child ended", async () => {
      const caller = bot();
      const { policyEngine } = internals(engine);
      const read = policyEngine.grantedPermissions.bind(policyEngine);

      const { err, rows } = await endedInWait(
        { nth: LAST_SLOT_READ, call: render },
        caller,
        ErrorCode.RENDER_SLOT_REFUSED,
        () => {
          vi.spyOn(policyEngine, "grantedPermissions").mockImplementation(
            (secretId, principals) => {
              if (secretId === owned.b) throw new Error("the read failed");
              return read(secretId, principals);
            },
          );
        },
      );

      expect(err.message).toBe(VaultError.renderSlotRefused().message);
      expect(rows).toStrictEqual(
        renderRows(
          caller,
          false,
          { error: ErrorCode.RENDER_SLOT_REFUSED },
          { b: { error: ErrorCode.INTERNAL_ERROR } },
        ),
      );
      expect(closed).toStrictEqual([]);
      expect(calls).toHaveLength(0);
    });

    it("an ended token whose slot holds a value no template takes is told of the token, not of the value", async () => {
      const caller = bot();

      const { rows } = await endedInWait(
        { nth: LAST_SLOT_READ, call: render },
        caller,
        ErrorCode.TOKEN_REVOKED,
        async () => {
          await engine.rotateSecret(SLOT_B, bytes("two\nlines"));
          engine.revokeToken(jtiOf(caller));
        },
      );

      expect(rows).toStrictEqual(renderRows(caller, false, { error: ErrorCode.TOKEN_REVOKED }));
    });

    const SEALED = [ErrorCode.VAULT_LOCKED, ErrorCode.VAULT_LOCKED, ErrorCode.VAULT_LOCKED];

    it("a token revoked in the lock's window while the last slot is read: VAULT_LOCKED, the seal's rows alone", async () => {
      const { codes } = await lockedInWait({ nth: LAST_SLOT_READ, call: render }, bot());

      expect(codes).toStrictEqual(SEALED);
      expect(calls).toHaveLength(0);
    });

    // The last decrypt's own test of the seal has passed by then: the second judgement tests it again.
    it.each([2, 3])(
      "a lock and a revoke %i turns behind the last slot's decrypt: VAULT_LOCKED, the seal's rows alone",
      async (turns) => {
        const other = await elsewhere(engine, opened);
        const caller = bot();
        const { secretManager } = internals(engine);
        const decrypt = secretManager.getSecretValue.bind(secretManager);
        const gate = deferred<undefined>();
        await seedLiveStdioEntry(engine, ids.cert, () => gate.promise);
        let locked: Promise<void> | undefined;
        let lastRow = 0;
        vi.spyOn(secretManager, "getSecretValue").mockImplementation(async (handle, resolved) => {
          const value = await decrypt(handle, resolved);
          if (handle === SLOT_B) {
            let later = Promise.resolve();
            for (let turn = 1; turn < turns; turn += 1) later = later.then(() => undefined);
            void later.then(() => {
              endCaller(caller);
              ({ lastRow } = mark());
              locked = engine.lock();
            });
          }
          return value;
        });

        await expectVaultError(() => render(caller), ErrorCode.VAULT_LOCKED);
        gate.resolve(undefined);
        await locked;

        expect(codesSince(other, lastRow)).toStrictEqual(SEALED);
      },
    );

    it("the run follows the second judgement in its own turn", async () => {
      const { log, act } = turnOfTheLastAsk();
      calls = installRenderSeam(engine, act);

      await render(bot());

      expect(log.slice(0, 2)).toStrictEqual(["asked", "act"]);
    });

    it("a held render whose token stays valid runs once, with its one set of rows", async () => {
      const caller = bot();
      let since: Mark | undefined;

      await heldAt(
        LAST_SLOT_READ,
        () => render(caller),
        () => {
          since = mark();
        },
      );

      expect(calls).toHaveLength(1);
      expect(rowsSince(since as Mark)).toStrictEqual(renderRows(caller, true, {}));
      expect(closed).toStrictEqual([]);
    });
  });
});

describe("createToken — the agent is asked again in the transaction that records the token", () => {
  const MINTS = [
    { what: "a first mint", rotation: () => undefined, detail: {} },
    {
      what: "a re-mint",
      rotation: () => ({ previousJti: otherJti }),
      detail: { subject: BOT, principal_type: "agent", rotation: true },
    },
  ];
  const ENDS = [
    {
      ended: "deactivated",
      end: (other: VaultEngine) => other.deactivateAgent(BOT),
      code: ErrorCode.AGENT_INACTIVE,
    },
    {
      ended: "deleted",
      end: (other: VaultEngine) => other.deleteAgent(BOT),
      code: ErrorCode.AGENT_NOT_FOUND,
    },
    {
      ended: "deleted and registered again",
      end: (other: VaultEngine) => {
        other.deleteAgent(BOT);
        other.registerAgent({ name: BOT });
      },
      code: ErrorCode.AGENT_NOT_FOUND,
    },
  ];
  const registeredAgain = ENDS[2] as (typeof ENDS)[number];
  const refusals = () =>
    engine
      .queryAudit({ eventType: AuditEventType.TOKEN_CREATE, success: false })
      .map((row) => row.detail);

  it.each(MINTS.flatMap((mint) => ENDS.map((end) => ({ ...mint, ...end }))))(
    "$what for an agent a second engine $ended behind its judgement is refused $code, signs nothing and records no token",
    async ({ rotation, detail, end, code }) => {
      const other = await elsewhere(engine, opened);
      const sign = vi.spyOn(internals<{ signJwt: () => string }>(engine), "signJwt");
      let since: Mark | undefined;
      beforeTransaction(engine, 1, () => {
        end(other);
        since = mark();
      });

      await expectVaultError(
        () =>
          Promise.resolve().then(() =>
            engine.createToken(BOT, ["use"], 60_000, { rotation: rotation() }),
          ),
        code,
      );

      expect(sign).toHaveBeenCalledTimes(0);
      expect(stored() === (since as Mark).state).toBe(true);
      expect(refusals()).toStrictEqual([{ ...detail, error: code }]);
    },
  );

  it("a re-mint whose agent a second engine deleted and registered again right behind the replaced token's test is refused: that token was the old registration's", async () => {
    const other = await elsewhere(engine, opened);
    const { rotation, detail } = MINTS[1] as (typeof MINTS)[number];
    const store = storeOf(engine);
    const revoked = store.isTokenRevoked.bind(store);
    vi.spyOn(store, "isTokenRevoked").mockImplementationOnce((...args) => {
      const answer = revoked(...args);
      registeredAgain.end(other);
      return answer;
    });

    await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.createToken(BOT, ["use"], 60_000, { rotation: rotation() }),
        ),
      ErrorCode.AGENT_NOT_FOUND,
    );

    expect(engine.listIssuedTokens({ agent: BOT, status: "all" })).toStrictEqual([]);
    expect(refusals()).toStrictEqual([{ ...detail, error: ErrorCode.AGENT_NOT_FOUND }]);
  });
});
