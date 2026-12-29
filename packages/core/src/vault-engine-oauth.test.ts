import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from "vitest";
import {
  AAD_OAUTH_ACCESS_TOKEN,
  AAD_OAUTH_CLIENT_ID,
  AAD_OAUTH_CLIENT_SECRET,
  AAD_OAUTH_REFRESH_TOKEN,
  AuditEventType,
  ErrorCode,
  PrincipalType,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import type {
  CallerContext,
  InjectionPolicy,
  OAuthProviderConfig,
  Permission,
} from "@harpoc/shared";
import {
  allZero,
  copiesOf,
  dropOAuthAuthMethodConstraint,
  expectAbsent,
  expectVaultError,
  pqPeerOptions,
  sqliteErrorCode,
} from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import type { ProxyTarget } from "./vault-engine.js";
import { pinnedPost } from "./injection/pinned-post.js";
import { decryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import {
  TIMES_NO_DATE_HOLDS,
  dateMillisRefusal,
  registerAgents,
  registryOf,
  storeInjectionPolicyBlob,
  storeOf,
  useOutcomes,
} from "./__fixtures__/engine-seams.js";
import { deferred, internals, quiet } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

const BEARER_ACCESS_TOKEN = "bearer-token-value";
const REFRESHED_ACCESS_TOKEN = "refreshed-access-token";
const REFRESHED_REFRESH_TOKEN = "refreshed-refresh-token";
const EXPIRED_ACCESS_TOKEN = "old-access";
const EXPIRED_REFRESH_TOKEN = "old-refresh";
const VAULT_PASSWORD = "password";
const MARKER = "zq-foreign-text-marker";
const LABEL_CLIENT_SECRET = "zq-client-secret-label";
const LABEL_REFRESH_TOKEN = "zq-refresh-token-label";
const UPPER_HEX_SECRET = "ABCDEF0123456789";
const UPPER_HEX_SECRET_LOWER = "abcdef0123456789";
const MIXED_CASE_SECRET = "Zq-Mixed-Case-Label";
const MIXED_CASE_SECRET_LOWER = "zq-mixed-case-label";
const IDNA_SECRET = "zq-sécret-label";
const IDNA_SECRET_ASCII = "xn--zq-scret-label-ekb";
const NUMERIC_LABEL_SECRET = "Zq-Numeric-Label.7";
const NUMERIC_LABEL_SECRET_LOWER = "zq-numeric-label.7";
const URL_USER = "user";
const CREDENTIALED_ENDPOINT = `https://${URL_USER}:pw-${MARKER}@idp.invalid/token?key=${MARKER}`;

const lookupMock = vi.hoisted(() => vi.fn());

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

vi.mock("node:dns", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:dns")>();
  return { ...actual, promises: { ...actual.promises, lookup: lookupMock } };
});

vi.mock("./injection/pinned-post.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pinned-post.js")>();
  return { ...actual, pinnedPost: vi.fn(actual.pinnedPost) };
});

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;

// Token endpoint mock server
let tokenServer: Server;
let tokenServerUrl: string;
let tokenEndpointHandler: (req: IncomingMessage, res: ServerResponse) => void;

// Target HTTP server for useSecret
let targetServer: Server;
let targetServerUrl: string;

/** Expire a secret out of band — the lazy transition is what is under test. */
function expireSecret(secretId: string): void {
  const db = new Database(dbPath);
  try {
    db.prepare("UPDATE secrets SET expires_at = ? WHERE id = ?").run(Date.now() - 1000, secretId);
  } finally {
    db.close();
  }
}

function defaultProviderConfig(overrides?: Partial<OAuthProviderConfig>): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: tokenServerUrl,
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "my-client-id",
    client_secret: "my-client-secret",
    scopes: ["repo", "user"],
    ...overrides,
  };
}

function answerWith(answer: string): void {
  tokenEndpointHandler = (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(answer);
  };
}

beforeAll(async () => {
  // Token endpoint
  tokenServer = createServer((req, res) => {
    tokenEndpointHandler(req, res);
  });
  await new Promise<void>((resolve) => {
    tokenServer.listen(0, "127.0.0.1", () => resolve());
  });
  const tokenAddr = tokenServer.address() as { port: number };
  tokenServerUrl = `http://127.0.0.1:${tokenAddr.port}`;

  // Target server for useSecret
  targetServer = createServer((req, res) => {
    const auth = req.headers["authorization"] ?? "none";
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ authorization: auth, path: req.url }));
  });
  await new Promise<void>((resolve) => {
    targetServer.listen(0, "127.0.0.1", () => resolve());
  });
  const targetAddr = targetServer.address() as { port: number };
  targetServerUrl = `http://127.0.0.1:${targetAddr.port}`;
});

afterAll(() => {
  tokenServer.close();
  targetServer.close();
});

beforeEach(() => {
  resetDecrypted();
  vi.mocked(pinnedPost).mockReset();
  lookupMock.mockReset();
  lookupMock.mockRejectedValue(
    Object.assign(new Error("getaddrinfo ENOTFOUND"), { code: "ENOTFOUND" }),
  );
  tempDir = join(tmpdir(), `harpoc-oauth-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });

  // Default token endpoint handler: return success
  tokenEndpointHandler = (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        access_token: REFRESHED_ACCESS_TOKEN,
        refresh_token: REFRESHED_REFRESH_TOKEN,
        expires_in: 3600,
      }),
    );
  };
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

// ---------------------------------------------------------------------------
// createOAuthSecret
// ---------------------------------------------------------------------------

describe("createOAuthSecret", () => {
  beforeEach(async () => {
    await engine.initVault("password");
  });

  it("creates a PENDING OAuth secret with provider configuration", async () => {
    const config = defaultProviderConfig();
    const { handle, secretId } = await engine.createOAuthSecret("github-token", config);

    expect(handle).toBe("secret://github-token");
    expect(secretId).toBeTruthy();

    const info = await engine.getSecretInfo("secret://github-token");
    expect(info.type).toBe("oauth_token");
    expect(info.status).toBe("pending");

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.provider).toBe("github");
    expect(status.has_access_token).toBe(false);
    expect(status.has_refresh_token).toBe(false);
    expect(status.refresh_status).toBe("no_refresh_token");
  });

  it("works without client_secret", async () => {
    const config = defaultProviderConfig({ client_secret: undefined });
    const { secretId } = await engine.createOAuthSecret("no-secret", config);

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.provider).toBe("github");
    const db = new Database(dbPath, { readonly: true });
    const row = db
      .prepare(
        "SELECT client_secret_encrypted, client_secret_iv, client_secret_tag FROM oauth_tokens WHERE secret_id = ?",
      )
      .get(secretId);
    db.close();
    expect(row).toEqual({
      client_secret_encrypted: null,
      client_secret_iv: null,
      client_secret_tag: null,
    });
  });

  it("logs OAUTH_AUTHORIZE audit event", async () => {
    const config = defaultProviderConfig();
    await engine.createOAuthSecret("audit-test", config);

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(events.length).toBe(1);
    expect(events[0]?.detail).toMatchObject({
      provider: "github",
      grant_type: "authorization_code",
    });
  });

  it("resumes a PENDING OAuth secret of the same name with the fresh config", async () => {
    const first = await engine.createOAuthSecret("resume-me", defaultProviderConfig());
    // Pre-fix this threw DUPLICATE_SECRET — the printed "re-run 'oauth
    // connect'" recovery was dead.
    const second = await engine.createOAuthSecret(
      "resume-me",
      defaultProviderConfig({ provider: "google" }),
    );

    expect(second.secretId).toBe(first.secretId);
    expect(second.handle).toBe("secret://resume-me");
    expect(engine.getOAuthTokenStatus(second.secretId).provider).toBe("google");

    // queryAudit returns newest-first: [0] is the resume, [1] the original.
    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(events).toHaveLength(2);
    expect(events[0]?.detail?.resumed).toBe(true);
    expect(events[1]?.detail?.resumed).toBeUndefined();
  });

  it("the resumed flow completes against the reused secretId", async () => {
    await engine.createOAuthSecret("resume-complete", defaultProviderConfig());
    const second = await engine.createOAuthSecret("resume-complete", defaultProviderConfig());
    await engine.completeOAuthFlow(
      second.secretId,
      "resumed-access-token",
      undefined,
      undefined,
      second.flowMark,
    );

    const info = await engine.getSecretInfo("secret://resume-complete");
    expect(info.status).toBe("active");
  });

  it("completeOAuthFlow stores and audits before its first yield — the supersede guard's invariant", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "sync-complete",
      defaultProviderConfig(),
    );
    const completion = engine.completeOAuthFlow(
      secretId,
      "access-tok",
      undefined,
      undefined,
      flowMark,
    );
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.OAUTH_CALLBACK })
        .filter((r) => r.secret_id === secretId),
    ).toHaveLength(1);
    await completion;
  });

  it("an ACTIVE OAuth secret of the same name still collides (negative control)", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "active-col",
      defaultProviderConfig(),
    );
    await engine.completeOAuthFlow(secretId, "access-tok", undefined, undefined, flowMark);

    await expect(
      engine.createOAuthSecret("active-col", defaultProviderConfig()),
    ).rejects.toMatchObject({ code: ErrorCode.DUPLICATE_SECRET });
  });

  it("audits a raw non-VaultError failure of createOAuthSecret as INTERNAL_ERROR", async () => {
    const manager = internals<{ secretManager: { createSecret: unknown } }>(engine).secretManager;
    const spy = vi
      .spyOn(manager as { createSecret(): Promise<unknown> }, "createSecret")
      .mockRejectedValueOnce(new Error("disk on fire"));
    try {
      const err = await expectVaultError(
        () => engine.createOAuthSecret("raw-fail", defaultProviderConfig()),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe("the OAuth setup failed unexpectedly");
    } finally {
      spy.mockRestore();
    }

    const denied = engine
      .queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE })
      .filter((e) => !e.success);
    expect(denied).toHaveLength(1);
    expect(denied[0]?.detail).toMatchObject({
      name: "raw-fail",
      error: ErrorCode.INTERNAL_ERROR,
    });
  });

  it("a non-OAuth secret of the same name still collides (negative control)", async () => {
    await engine.createSecret({
      name: "api-col",
      type: "api_key",
      value: new Uint8Array(Buffer.from("plain-value", "utf8")),
    });

    await expect(
      engine.createOAuthSecret("api-col", defaultProviderConfig()),
    ).rejects.toMatchObject({ code: ErrorCode.DUPLICATE_SECRET });
  });
});

// ---------------------------------------------------------------------------
// createOAuthSecret — the requirement of a post-quantum key exchange
// ---------------------------------------------------------------------------

describe("createOAuthSecret — pq_key_exchange is written into the secret's policy", () => {
  const NAME = "asks";
  const HANDLE = "secret://asks";
  const REQUIRED_ALONE: InjectionPolicy = {
    url_allowlist: [],
    command_allowlist: [],
    env_allowlist: [],
    host_allowlist: [],
    response_mode: "filtered",
    response_header_allowlist: [],
    network_isolation: false,
    fs_isolation: false,
    smtp_recipient_allowlist: [],
    imap_read_only: false,
    strict_tree_exit: false,
    proxy: false,
    ssh_agent_socket: false,
    local_dirs: [],
    ssh_bootstrap: null,
    render: { entries: [], approvals: [] },
    kept_response_headers: [],
    proxy_path_prefix: null,
    pq_key_exchange: true,
  };
  const STORED: InjectionPolicy = {
    ...REQUIRED_ALONE,
    url_allowlist: ["https://api.example.test/*"],
    host_allowlist: ["api.example.test:443"],
    response_mode: "status_only",
    response_header_allowlist: ["x-request-id"],
    network_isolation: true,
    proxy: true,
    kept_response_headers: ["x-session"],
    pq_key_exchange: false,
  };
  const caller: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "tok-sub",
    interface: "rest",
  };

  beforeEach(async () => {
    await engine.initVault("password");
  });

  const asking = (overrides?: Partial<OAuthProviderConfig>): OAuthProviderConfig =>
    defaultProviderConfig({ pq_key_exchange: true, ...overrides });

  const NO_WRITES: readonly string[] = [
    AuditEventType.VAULT_UNLOCK,
    AuditEventType.VAULT_READ,
    AuditEventType.SECRET_READ,
  ];

  /** Every row of a write, a refused one's included, oldest first. */
  function rows() {
    return engine
      .queryAudit()
      .filter(({ event_type }) => !NO_WRITES.includes(event_type))
      .reverse()
      .map(({ event_type, success, secret_id }) => ({ event_type, success, secret_id }));
  }

  function grants() {
    return engine.queryAudit({ eventType: AuditEventType.POLICY_GRANT });
  }

  function policyRow(secretId: string) {
    return storeOf(engine).getInjectionPolicy(secretId);
  }

  function storedCounts() {
    const db = new Database(dbPath, { readonly: true });
    try {
      return db
        .prepare(
          "SELECT (SELECT count(*) FROM secrets) AS secrets, (SELECT count(*) FROM oauth_tokens) AS flows, (SELECT count(*) FROM injection_policies) AS policies",
        )
        .get();
    } finally {
      db.close();
    }
  }

  /** The `nth` audit row of what follows is not written, every other one is. */
  function failAuditInsert(nth: number): void {
    const store = storeOf(engine);
    const insert = store.insertAuditEvent.bind(store);
    let seen = 0;
    const spy = vi.spyOn(store, "insertAuditEvent").mockImplementation((event, rowHmac) => {
      seen += 1;
      if (seen === nth) throw new Error("audit unavailable");
      return insert(event, rowHmac);
    });
    onTestFinished(() => spy.mockRestore());
  }

  it("the field is written with the secret: the empty policy with pq_key_exchange, one policy.grant row beside oauth.authorize, both under the caller", async () => {
    const created = await engine.createOAuthSecret(NAME, asking(), undefined, caller);

    expect(created).toStrictEqual({
      handle: HANDLE,
      secretId: expect.any(String),
      flowMark: expect.any(String),
      pqKeyExchange: true,
    });
    const { secretId } = created;
    expect(rows()).toStrictEqual([
      { event_type: AuditEventType.OAUTH_AUTHORIZE, success: true, secret_id: secretId },
      { event_type: AuditEventType.POLICY_GRANT, success: true, secret_id: secretId },
    ]);
    const [grant] = grants();
    expect([grant?.principal_type, grant?.principal_id]).toEqual([PrincipalType.AGENT, "tok-sub"]);
    expect(grant?.detail).toStrictEqual({
      policy: "injection",
      url_count: 0,
      command_count: 0,
      env_count: 0,
      host_count: 0,
      response_mode: "filtered",
      response_header_count: 0,
      network_isolation: false,
      fs_isolation: false,
      recipient_count: 0,
      imap_read_only: false,
      strict_tree_exit: false,
      proxy: false,
      ssh_agent_socket: false,
      local_dir_count: 0,
      ssh_bootstrap: null,
      render: { entries: [], approvals: [] },
      kept_response_header_count: 0,
      proxy_path_prefix: null,
      pq_key_exchange: true,
      interface: "rest",
    });
    expect(await engine.getInjectionPolicy(HANDLE)).toStrictEqual(REQUIRED_ALONE);
    expect(engine.verifyAuditChain().valid).toBe(true);
  });

  it.each([
    { row: "oauth.authorize", nth: 1 },
    { row: "policy.grant", nth: 2 },
  ])(
    "a failed $row row write leaves no secret, no flow and no policy, one failed oauth.authorize row",
    async ({ nth }) => {
      failAuditInsert(nth);

      await expectUnwritten(() => engine.createOAuthSecret(NAME, asking()));

      expect(storedCounts()).toEqual({ secrets: 0, flows: 0, policies: 0 });
      expect(rows()).toStrictEqual([
        { event_type: AuditEventType.OAUTH_AUTHORIZE, success: false, secret_id: null },
      ]);
    },
  );

  it.each([{ asks: undefined }, { asks: false }])(
    "a start whose configuration has pq_key_exchange $asks writes no policy and answers false",
    async ({ asks }) => {
      const { secretId, pqKeyExchange } = await engine.createOAuthSecret(
        NAME,
        asking({ pq_key_exchange: asks }),
      );

      expect(pqKeyExchange).toBe(false);
      expect(policyRow(secretId)).toBeUndefined();
      expect(rows()).toStrictEqual([
        { event_type: AuditEventType.OAUTH_AUTHORIZE, success: true, secret_id: secretId },
      ]);
    },
  );

  it("the first refresh of a secret so created requires the exchange", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret(NAME, asking());
    await engine.completeOAuthFlow(
      secretId,
      EXPIRED_ACCESS_TOKEN,
      EXPIRED_REFRESH_TOKEN,
      Date.now() - 1000,
      flowMark,
    );

    await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(vi.mocked(pinnedPost)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(pinnedPost).mock.calls[0]?.[3]).toMatchObject({ pqKeyExchange: true });
  });

  describe("a restart of a PENDING flow", () => {
    let secretId: string;

    beforeEach(async () => {
      ({ secretId } = await engine.createOAuthSecret(NAME, defaultProviderConfig()));
    });

    function provider(): string {
      return engine.getOAuthTokenStatus(secretId).provider;
    }

    it.each([{ asks: undefined }, { asks: false }])(
      "without the option ($asks) keeps a stored requirement and answers pqKeyExchange: true",
      async ({ asks }) => {
        await engine.setInjectionPolicy(HANDLE, { ...STORED, pq_key_exchange: true });
        const before = policyRow(secretId);

        const restarted = await engine.createOAuthSecret(NAME, asking({ pq_key_exchange: asks }));

        expect([restarted.secretId, restarted.pqKeyExchange]).toEqual([secretId, true]);
        expect(policyRow(secretId)).toStrictEqual(before);
        expect(grants()).toHaveLength(1);
        expect(await engine.getInjectionPolicy(HANDLE)).toStrictEqual({
          ...STORED,
          pq_key_exchange: true,
        });
      },
    );

    it("without the option answers false where the stored policy does not hold it", async () => {
      await engine.setInjectionPolicy(HANDLE, STORED);

      const restarted = await engine.createOAuthSecret(NAME, defaultProviderConfig());

      expect(restarted.pqKeyExchange).toBe(false);
      expect(await engine.getInjectionPolicy(HANDLE)).toStrictEqual(STORED);
    });

    it("with it sets the field in the stored policy and changes nothing else, one policy.grant row beside its oauth.authorize", async () => {
      await engine.setInjectionPolicy(HANDLE, STORED);
      const begun = rows().length;

      const restarted = await engine.createOAuthSecret(NAME, asking());

      expect([restarted.secretId, restarted.pqKeyExchange]).toEqual([secretId, true]);
      expect(rows().slice(begun)).toStrictEqual([
        { event_type: AuditEventType.OAUTH_AUTHORIZE, success: true, secret_id: secretId },
        { event_type: AuditEventType.POLICY_GRANT, success: true, secret_id: secretId },
      ]);
      expect(grants()[0]?.detail).toMatchObject({
        url_count: 1,
        network_isolation: true,
        proxy: true,
        pq_key_exchange: true,
      });
      expect(await engine.getInjectionPolicy(HANDLE)).toStrictEqual({
        ...STORED,
        pq_key_exchange: true,
      });
    });

    it("with it on a policy that holds the field writes no policy", async () => {
      await engine.setInjectionPolicy(HANDLE, { ...STORED, pq_key_exchange: true });
      const before = policyRow(secretId);

      const restarted = await engine.createOAuthSecret(NAME, asking());

      expect(restarted.pqKeyExchange).toBe(true);
      expect(policyRow(secretId)).toStrictEqual(before);
      expect(grants()).toHaveLength(1);
    });

    it("with it merges into the policy as its own transaction finds it", async () => {
      await engine.setInjectionPolicy(HANDLE, { ...STORED, network_isolation: false });
      const store = storeOf(engine);
      const transaction = store.transaction.bind(store);
      const spy = vi
        .spyOn(store, "transaction")
        .mockImplementationOnce(transaction)
        .mockImplementationOnce((run) => {
          storeInjectionPolicyBlob(engine, secretId, STORED);
          return transaction(run);
        });
      onTestFinished(() => spy.mockRestore());

      await engine.createOAuthSecret(NAME, asking());

      expect(await engine.getInjectionPolicy(HANDLE)).toStrictEqual({
        ...STORED,
        pq_key_exchange: true,
      });
    });

    it.each([
      { row: "oauth.authorize", nth: 1 },
      { row: "policy.grant", nth: 2 },
    ])(
      "with it, where the $row row is not written, leaves the policy and the flow as they were",
      async ({ nth }) => {
        await engine.setInjectionPolicy(HANDLE, STORED);
        const before = policyRow(secretId);
        failAuditInsert(nth);

        await expectUnwritten(() => engine.createOAuthSecret(NAME, asking({ provider: "google" })));

        expect(policyRow(secretId)).toStrictEqual(before);
        expect(provider()).toBe("github");
        expect(rows().at(-1)).toStrictEqual({
          event_type: AuditEventType.OAUTH_AUTHORIZE,
          success: false,
          secret_id: secretId,
        });
      },
    );

    it("with it beside a stored ssh_agent_socket is refused as the policy's setter refuses the pair, nothing changed", async () => {
      await engine.setInjectionPolicy(HANDLE, { ssh_agent_socket: true });
      const before = policyRow(secretId);

      const refusal = await expectVaultError(
        () => engine.createOAuthSecret(NAME, asking({ provider: "google" })),
        ErrorCode.INVALID_INPUT,
      );

      expect(refusal.message).toBe("pq_key_exchange cannot stand beside ssh_agent_socket");
      expect(policyRow(secretId)).toStrictEqual(before);
      expect(provider()).toBe("github");
      const [denied] = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
      expect([denied?.success, denied?.secret_id, denied?.detail]).toStrictEqual([
        false,
        secretId,
        {
          name: NAME,
          provider: "google",
          grant_type: "authorization_code",
          error: ErrorCode.INVALID_INPUT,
        },
      ]);
    });

    it("over a stored policy that does not load is refused, asked or not, the flow as it was", async () => {
      storeInjectionPolicyBlob(engine, secretId, {}, { raw: "{" });

      for (const asks of [undefined, true]) {
        await expectVaultError(
          () =>
            engine.createOAuthSecret(NAME, asking({ provider: "google", pq_key_exchange: asks })),
          ErrorCode.VAULT_CORRUPTED,
        );
      }

      expect(provider()).toBe("github");
      expect(
        engine
          .queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE })
          .map(({ success, detail }) => [success, detail?.error]),
      ).toEqual([
        [false, ErrorCode.VAULT_CORRUPTED],
        [false, ErrorCode.VAULT_CORRUPTED],
        [true, undefined],
      ]);
    });

    it("that a caller without rotate asks for writes nothing into the policy", async () => {
      await engine.setInjectionPolicy(HANDLE, STORED);
      const before = policyRow(secretId);
      registerAgents(engine, "tok-sub");

      await expectVaultError(
        () => engine.createOAuthSecret(NAME, asking(), undefined, caller),
        ErrorCode.DUPLICATE_SECRET,
      );

      expect(policyRow(secretId)).toStrictEqual(before);
      expect(grants()).toHaveLength(1);
    });

    it("that a caller with rotate alone asks for sets the field, and names him on the policy.grant row", async () => {
      registerAgents(engine, "tok-sub");
      engine.grantPolicy(
        {
          secretId,
          principalType: PrincipalType.AGENT,
          principalId: "tok-sub",
          permissions: ["rotate"],
        },
        "test-setup",
      );

      const restarted = await engine.createOAuthSecret(NAME, asking(), undefined, caller);

      expect(restarted.pqKeyExchange).toBe(true);
      const [grant] = grants();
      expect([grant?.principal_id, grant?.detail?.interface, grant?.secret_id]).toEqual([
        "tok-sub",
        "rest",
        secretId,
      ]);
      expect(await engine.getInjectionPolicy(HANDLE)).toStrictEqual(REQUIRED_ALONE);
    });
  });
});

// ---------------------------------------------------------------------------
// createOAuthSecret — caller attribution
// ---------------------------------------------------------------------------

describe("createOAuthSecret — caller attribution", () => {
  const caller: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "tok-sub",
    interface: "rest",
  };

  beforeEach(async () => {
    await engine.initVault("password");
  });

  it("stamps the principal and interface on the oauth.authorize row", async () => {
    await engine.createOAuthSecret("attributed", defaultProviderConfig(), undefined, caller);

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(events).toHaveLength(1);
    expect(events[0]?.success).toBe(true);
    expect(events[0]?.principal_type).toBe(PrincipalType.AGENT);
    expect(events[0]?.principal_id).toBe("tok-sub");
    expect(events[0]?.detail).toMatchObject({ interface: "rest" });
  });

  it("attribution alone does not gate the create (create is not grantable per secret)", async () => {
    const { handle, secretId } = await engine.createOAuthSecret(
      "ungated",
      defaultProviderConfig(),
      undefined,
      caller,
    );

    expect(handle).toBe("secret://ungated");
    expect(engine.getOAuthTokenStatus(secretId).provider).toBe("github");
  });

  it("a rotate-granted caller's resume returns the same handle and attributes the resumed row", async () => {
    const first = await engine.createOAuthSecret("resume-attributed", defaultProviderConfig());
    registerAgents(engine, "tok-sub");
    engine.grantPolicy(
      {
        secretId: first.secretId,
        principalType: PrincipalType.AGENT,
        principalId: "tok-sub",
        permissions: ["rotate"] as Permission[],
      },
      "test-setup",
    );
    const second = await engine.createOAuthSecret(
      "resume-attributed",
      defaultProviderConfig(),
      undefined,
      caller,
    );

    expect(second.handle).toBe(first.handle);
    expect(second.secretId).toBe(first.secretId);

    // queryAudit returns newest-first: [0] is the attributed resume, [1] the
    // callerless original, whose NULL principal marks the trusted local path.
    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(events).toHaveLength(2);
    expect(events[0]?.principal_id).toBe("tok-sub");
    expect(events[0]?.detail).toMatchObject({ resumed: true, interface: "rest" });
    expect(events[1]?.principal_id).toBeNull();
  });

  it("audits the refusal under the caller when the name collides with an ACTIVE secret", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "denied-col",
      defaultProviderConfig(),
    );
    await engine.completeOAuthFlow(secretId, "access-tok", undefined, undefined, flowMark);

    await expect(
      engine.createOAuthSecret("denied-col", defaultProviderConfig(), undefined, caller),
    ).rejects.toMatchObject({ code: ErrorCode.DUPLICATE_SECRET });

    const denials = engine
      .queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE })
      .filter((e) => !e.success);
    expect(denials).toHaveLength(1);
    expect(denials[0]?.principal_id).toBe("tok-sub");
    expect(denials[0]?.detail).toMatchObject({
      error: ErrorCode.DUPLICATE_SECRET,
      interface: "rest",
    });
  });

  it("a callerless create still writes a NULL-principal row (trusted local path)", async () => {
    await engine.createOAuthSecret("local-path", defaultProviderConfig());

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(events[0]?.principal_id).toBeNull();
    expect(events[0]?.principal_type).toBeNull();
    expect(events[0]?.detail?.interface).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// completeOAuthFlow
// ---------------------------------------------------------------------------

describe("completeOAuthFlow", () => {
  let secretId: string;
  let flowMark: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const result = await engine.createOAuthSecret("flow-test", defaultProviderConfig());
    secretId = result.secretId;
    flowMark = result.flowMark;
  });

  it("transitions secret to ACTIVE and stores encrypted tokens", async () => {
    const expiresAt = Date.now() + 3600_000;
    await engine.completeOAuthFlow(
      secretId,
      "access-tok-123",
      "refresh-tok-456",
      expiresAt,
      flowMark,
    );

    const info = await engine.getSecretInfo("secret://flow-test");
    expect(info.status).toBe("active");

    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe("access-tok-123");

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.has_access_token).toBe(true);
    expect(status.has_refresh_token).toBe(true);
    expect(status.access_token_expires_at).toBe(expiresAt);
    expect(status.refresh_status).toBe("ok");
  });

  it("works without refresh token", async () => {
    await engine.completeOAuthFlow(secretId, "access-only", undefined, undefined, flowMark);

    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe("access-only");

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.has_access_token).toBe(true);
    expect(status.has_refresh_token).toBe(false);
    expect(status.refresh_status).toBe("no_refresh_token");
  });

  it("rejects non-existent secrets", async () => {
    await expect(
      engine.completeOAuthFlow("non-existent-id", "token", undefined, undefined, flowMark),
    ).rejects.toMatchObject({
      code: ErrorCode.SECRET_NOT_FOUND,
    });
  });

  it("rejects non-OAuth secrets", async () => {
    await engine.createSecret({
      name: "api-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("val")),
    });
    const apiKeyId = await engine.resolveSecretId("secret://api-key");

    await expect(
      engine.completeOAuthFlow(apiKeyId, "token", undefined, undefined, flowMark),
    ).rejects.toMatchObject({
      code: ErrorCode.OAUTH_NOT_CONFIGURED,
    });
  });

  it("logs OAUTH_CALLBACK audit event", async () => {
    await engine.completeOAuthFlow(secretId, "tok", "refresh", undefined, flowMark);

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_CALLBACK });
    expect(events.length).toBe(1);
    expect(events[0]?.detail).toMatchObject({ has_refresh_token: true });
  });

  it.each(TIMES_NO_DATE_HOLDS)(
    "refuses an expiresAt of %s INVALID_INPUT after its state tests: one failed oauth.callback row, the secret pending with no token",
    async (_kind, expiresAt) => {
      const err = await expectVaultError(
        () =>
          engine.completeOAuthFlow(
            secretId,
            BEARER_ACCESS_TOKEN,
            undefined,
            expiresAt as number,
            flowMark,
          ),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(dateMillisRefusal("expiresAt"));

      const rows = engine.queryAudit({ eventType: AuditEventType.OAUTH_CALLBACK });
      expect(rows.map(({ success, detail }) => ({ success, detail }))).toEqual([
        { success: false, detail: { status: "pending", error: ErrorCode.INVALID_INPUT } },
      ]);
      expect((await engine.getSecretInfo("secret://flow-test")).status).toBe("pending");
      expect(engine.getOAuthTokenStatus(secretId).has_access_token).toBe(false);
    },
  );
});

// ---------------------------------------------------------------------------
// refreshOAuthToken
// ---------------------------------------------------------------------------

describe("refreshOAuthToken", () => {
  let secretId: string;
  let flowMark: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const result = await engine.createOAuthSecret("refresh-test", defaultProviderConfig());
    secretId = result.secretId;
    flowMark = result.flowMark;
  });

  it("refreshes token via token endpoint", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    const newExpiry = await engine.refreshOAuthToken(secretId);
    expect(newExpiry).toBeGreaterThan(Date.now());

    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe(REFRESHED_ACCESS_TOKEN);
  });

  it("stores new refresh token if returned by endpoint", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    await engine.refreshOAuthToken(secretId);

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.has_refresh_token).toBe(true);
  });

  it("rejects when no refresh token is available", async () => {
    await engine.completeOAuthFlow(secretId, "access-only", undefined, undefined, flowMark);

    await expect(engine.refreshOAuthToken(secretId)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_REFRESH_FAILED,
    });
  });

  it("rejects when token endpoint returns error", async () => {
    tokenEndpointHandler = (_req, res) => {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_grant" }));
    };

    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    await expect(engine.refreshOAuthToken(secretId)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_REFRESH_FAILED,
    });
  });

  it("logs OAUTH_REFRESH audit event", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    await engine.refreshOAuthToken(secretId);

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH });
    expect(events.length).toBe(1);
    expect(events[0]?.detail).toHaveProperty("new_expires_at");
  });

  it("audits a failed refresh with success=false and the error code", async () => {
    tokenEndpointHandler = (_req, res) => {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_grant" }));
    };

    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    await expect(engine.refreshOAuthToken(secretId)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_REFRESH_FAILED,
    });

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH });
    const denied = events.find((e) => e.success === false);
    expect(denied).toBeDefined();
    expect(denied?.secret_id).toBe(secretId);
    expect(denied?.detail).toMatchObject({
      action: "refresh",
      error: ErrorCode.OAUTH_REFRESH_FAILED,
    });
  });

  it("a successful refresh logs no success=false OAUTH_REFRESH event", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    await engine.refreshOAuthToken(secretId);

    const events = engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH });
    expect(events.filter((e) => !e.success)).toHaveLength(0);
  });

  it("coalesces concurrent refreshes onto a single token-endpoint POST", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    let hits = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    tokenEndpointHandler = (_req, res) => {
      hits++;
      void gate.then(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: "coalesced-access-token",
            refresh_token: "rotated-refresh-token",
            expires_in: 3600,
          }),
        );
      });
    };

    const first = engine.refreshOAuthToken(secretId);
    const second = engine.refreshOAuthToken(secretId);
    release();
    const [expiryA, expiryB] = await Promise.all([first, second]);

    expect(hits).toBe(1);
    expect(expiryA).toBe(expiryB);
  });

  it("coalesces an on-use auto-refresh with an explicit refresh", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    let hits = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    tokenEndpointHandler = (_req, res) => {
      hits++;
      void gate.then(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: "coalesced-access-token",
            refresh_token: "rotated-refresh-token",
            expires_in: 3600,
          }),
        );
      });
    };

    const explicitRefresh = engine.refreshOAuthToken(secretId);
    const onUseRead = engine["getOAuthAccessToken"](secretId);
    release();
    const [, token] = await Promise.all([explicitRefresh, onUseRead]);

    expect(hits).toBe(1);
    expect(token).toBe("coalesced-access-token");
  });

  it("starts a fresh refresh once a prior one has settled", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    let hits = 0;
    const defaultHandler = tokenEndpointHandler;
    tokenEndpointHandler = (req, res) => {
      hits++;
      defaultHandler(req, res);
    };

    await engine.refreshOAuthToken(secretId);
    await engine.refreshOAuthToken(secretId);

    expect(hits).toBe(2);
  });

  it("a refresh that settles after a lock and a re-unlock leaves its successor in flight for a third caller to join", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    let hits = 0;
    const held: ServerResponse[] = [];
    let arrive: () => void = () => undefined;
    const nextPost = (): Promise<void> =>
      new Promise((resolve) => {
        arrive = resolve;
      });
    const answer = (res: ServerResponse): void => {
      if (res.writableEnded) return;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          access_token: REFRESHED_ACCESS_TOKEN,
          refresh_token: REFRESHED_REFRESH_TOKEN,
          expires_in: 3600,
        }),
      );
    };
    tokenEndpointHandler = (_req, res) => {
      hits++;
      if (hits > 2) {
        answer(res);
        return;
      }
      held.push(res);
      arrive();
    };

    try {
      let posted = nextPost();
      const first = quiet(engine.refreshOAuthToken(secretId));
      await posted;
      await engine.lock();
      await engine.unlock("password");
      posted = nextPost();
      const second = engine.refreshOAuthToken(secretId);
      await posted;

      answer(held[0] as ServerResponse);
      await expectVaultError(() => first, ErrorCode.VAULT_LOCKED);
      const third = engine.refreshOAuthToken(secretId);
      answer(held[1] as ServerResponse);
      const [expiry, joined] = await Promise.all([second, third]);

      expect(hits).toBe(2);
      expect(joined).toBe(expiry);
    } finally {
      held.forEach(answer);
    }
  });

  it.each([
    { what: "refresh token", aad: AAD_OAUTH_REFRESH_TOKEN },
    { what: "client id", aad: AAD_OAUTH_CLIENT_ID },
    { what: "client secret", aad: AAD_OAUTH_CLIENT_SECRET },
  ])("a refresh zeroes the $what it decrypted and copies none of it", async ({ aad }) => {
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    const from = vi.spyOn(Buffer, "from");
    try {
      await engine.refreshOAuthToken(secretId);

      const plaintexts = decryptedFor(aad(secretId));
      expect(plaintexts.length).toBe(1);
      expect(plaintexts.every(allZero)).toBe(true);
      expect(plaintexts.map((plaintext) => copiesOf(from, plaintext).length)).toEqual([0]);
    } finally {
      from.mockRestore();
    }
  });
});

// ---------------------------------------------------------------------------
// refreshOAuthToken — token-endpoint auth methods (migration 011)
// ---------------------------------------------------------------------------

describe("refreshOAuthToken token-endpoint auth methods", () => {
  interface CapturedTokenRequest {
    authorization: string | undefined;
    body: URLSearchParams;
  }

  let captured: CapturedTokenRequest[];

  /** Record every token-endpoint request (auth header + parsed form body), respond 200. */
  function captureTokenRequests(): void {
    captured = [];
    tokenEndpointHandler = (req, res) => {
      let data = "";
      req.on("data", (chunk: Buffer) => {
        data += chunk.toString("utf8");
      });
      req.on("end", () => {
        captured.push({
          authorization: req.headers.authorization,
          body: new URLSearchParams(data),
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: REFRESHED_ACCESS_TOKEN,
            refresh_token: REFRESHED_REFRESH_TOKEN,
            expires_in: 3600,
          }),
        );
      });
    };
  }

  async function createActiveOAuthSecret(
    name: string,
    overrides?: Partial<OAuthProviderConfig>,
  ): Promise<string> {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      name,
      defaultProviderConfig(overrides),
    );
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    return secretId;
  }

  beforeEach(async () => {
    await engine.initVault("password");
    captureTokenRequests();
  });

  it("client_secret_basic sends Authorization: Basic and keeps credentials out of the body", async () => {
    const secretId = await createActiveOAuthSecret("basic-refresh", {
      token_endpoint_auth_method: "client_secret_basic",
    });

    await engine.refreshOAuthToken(secretId);

    expect(captured).toHaveLength(1);
    const request = captured[0] as CapturedTokenRequest;
    // Expected header computed inline with the RFC 6749 §2.3.1 recipe — not
    // via the shared helper, which is the implementation under test.
    const expected = `Basic ${Buffer.from(
      `${encodeURIComponent("my-client-id")}:${encodeURIComponent("my-client-secret")}`,
      "utf8",
    ).toString("base64")}`;
    expect(request.authorization).toBe(expected);
    expect(request.body.get("grant_type")).toBe("refresh_token");
    expect(request.body.get("refresh_token")).toBe("old-refresh");
    expect(request.body.has("client_id")).toBe(false);
    expect(request.body.has("client_secret")).toBe(false);

    expect(await engine["getOAuthAccessToken"](secretId)).toBe(REFRESHED_ACCESS_TOKEN);
  });

  it("form-urlencodes credential halves through the full encrypt-store-refresh stack", async () => {
    const clientId = "cid:with/reserved%chars+";
    const clientSecret = "se:cret%20+/?";
    const secretId = await createActiveOAuthSecret("encoding-refresh", {
      client_id: clientId,
      client_secret: clientSecret,
      token_endpoint_auth_method: "client_secret_basic",
    });

    await engine.refreshOAuthToken(secretId);

    const authorization = (captured[0] as CapturedTokenRequest).authorization as string;
    const pair = Buffer.from(authorization.replace(/^Basic /, ""), "base64").toString("utf8");
    const separator = pair.indexOf(":");
    expect(decodeURIComponent(pair.slice(0, separator))).toBe(clientId);
    expect(decodeURIComponent(pair.slice(separator + 1))).toBe(clientSecret);
  });

  it("a defaulted method refreshes with credentials in the body (client_secret_post)", async () => {
    const secretId = await createActiveOAuthSecret("legacy-refresh");

    await engine.refreshOAuthToken(secretId);

    const request = captured[0] as CapturedTokenRequest;
    expect(request.authorization).toBeUndefined();
    expect(request.body.get("client_id")).toBe("my-client-id");
    expect(request.body.get("client_secret")).toBe("my-client-secret");
    expect(request.body.get("refresh_token")).toBe("old-refresh");
  });

  it("explicit client_secret_post refreshes with credentials in the body", async () => {
    const secretId = await createActiveOAuthSecret("post-refresh", {
      token_endpoint_auth_method: "client_secret_post",
    });

    await engine.refreshOAuthToken(secretId);

    const request = captured[0] as CapturedTokenRequest;
    expect(request.authorization).toBeUndefined();
    expect(request.body.get("client_id")).toBe("my-client-id");
    expect(request.body.get("client_secret")).toBe("my-client-secret");
  });

  it("a NULL column on a rebuilt table is corruption, not a degradation to client_secret_post", async () => {
    const secretId = await createActiveOAuthSecret("degrade-refresh", {
      token_endpoint_auth_method: "client_secret_basic",
    });

    const db = new Database(dbPath);
    dropOAuthAuthMethodConstraint(db);
    db.prepare("UPDATE oauth_tokens SET token_endpoint_auth_method = NULL WHERE secret_id = ?").run(
      secretId,
    );
    db.close();

    await expectVaultError(() => engine.refreshOAuthToken(secretId), ErrorCode.VAULT_CORRUPTED);
    expect(captured).toHaveLength(0);
    await expectVaultError(() => engine.getOAuthTokenStatus(secretId), ErrorCode.VAULT_CORRUPTED);
  });

  it("an unknown stored auth method refuses the refresh as VAULT_CORRUPTED instead of POSTing", async () => {
    const secretId = await createActiveOAuthSecret("bad-method");

    const db = new Database(dbPath);
    dropOAuthAuthMethodConstraint(db);
    db.prepare("UPDATE oauth_tokens SET token_endpoint_auth_method = ? WHERE secret_id = ?").run(
      "private_key_jwt",
      secretId,
    );
    db.close();

    await expectVaultError(() => engine.refreshOAuthToken(secretId), ErrorCode.VAULT_CORRUPTED);
    expect(captured).toHaveLength(0);
    await expectVaultError(() => engine.getOAuthTokenStatus(secretId), ErrorCode.VAULT_CORRUPTED);
  });

  it("the v1.5 table refuses a NULL and an unknown auth method outright", async () => {
    const secretId = await createActiveOAuthSecret("checked-column");
    const db = new Database(dbPath);
    expect(
      sqliteErrorCode(() =>
        db
          .prepare("UPDATE oauth_tokens SET token_endpoint_auth_method = NULL WHERE secret_id = ?")
          .run(secretId),
      ),
    ).toBe("SQLITE_CONSTRAINT_NOTNULL");
    expect(
      sqliteErrorCode(() =>
        db
          .prepare("UPDATE oauth_tokens SET token_endpoint_auth_method = ? WHERE secret_id = ?")
          .run("private_key_jwt", secretId),
      ),
    ).toBe("SQLITE_CONSTRAINT_CHECK");
    db.close();
    expect(engine.getOAuthTokenStatus(secretId).token_endpoint_auth_method).toBe(
      "client_secret_post",
    );
  });

  it("client_secret_basic without a stored secret falls back to client_id in the body", async () => {
    const secretId = await createActiveOAuthSecret("public-refresh", {
      client_secret: undefined,
      token_endpoint_auth_method: "client_secret_basic",
    });

    await engine.refreshOAuthToken(secretId);

    const request = captured[0] as CapturedTokenRequest;
    expect(request.authorization).toBeUndefined();
    expect(request.body.get("client_id")).toBe("my-client-id");
    expect(request.body.has("client_secret")).toBe(false);
  });

  it("createOAuthSecret persists the method to the row, defaulting to client_secret_post", async () => {
    const { secretId: basicId } = await engine.createOAuthSecret(
      "persist-basic",
      defaultProviderConfig({ token_endpoint_auth_method: "client_secret_basic" }),
    );
    const { secretId: defaultId } = await engine.createOAuthSecret(
      "persist-default",
      defaultProviderConfig(),
    );

    const db = new Database(dbPath, { readonly: true });
    const rows = db
      .prepare("SELECT secret_id, token_endpoint_auth_method FROM oauth_tokens")
      .all() as { secret_id: string; token_endpoint_auth_method: string }[];
    db.close();

    expect(rows.find((r) => r.secret_id === basicId)?.token_endpoint_auth_method).toBe(
      "client_secret_basic",
    );
    expect(rows.find((r) => r.secret_id === defaultId)?.token_endpoint_auth_method).toBe(
      "client_secret_post",
    );
  });
});

// ---------------------------------------------------------------------------
// getOAuthTokenStatus
// ---------------------------------------------------------------------------

describe("getOAuthTokenStatus", () => {
  let secretId: string;
  let flowMark: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const result = await engine.createOAuthSecret("status-test", defaultProviderConfig());
    secretId = result.secretId;
    flowMark = result.flowMark;
  });

  it("returns expiring_soon when token expires within 5 minutes", async () => {
    const expiresAt = Date.now() + 2 * 60 * 1000; // 2 minutes
    await engine.completeOAuthFlow(secretId, "tok", "refresh", expiresAt, flowMark);

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.refresh_status).toBe("expiring_soon");
  });

  it("surfaces the configured token-endpoint auth method, client_secret_post for a defaulted row", async () => {
    expect(engine.getOAuthTokenStatus(secretId).token_endpoint_auth_method).toBe(
      "client_secret_post",
    );

    const basic = await engine.createOAuthSecret(
      "status-basic",
      defaultProviderConfig({ token_endpoint_auth_method: "client_secret_basic" }),
    );
    expect(engine.getOAuthTokenStatus(basic.secretId).token_endpoint_auth_method).toBe(
      "client_secret_basic",
    );

    const post = await engine.createOAuthSecret(
      "status-post",
      defaultProviderConfig({ token_endpoint_auth_method: "client_secret_post" }),
    );
    expect(engine.getOAuthTokenStatus(post.secretId).token_endpoint_auth_method).toBe(
      "client_secret_post",
    );
  });

  it("returns expired when token has expired", async () => {
    await engine.completeOAuthFlow(secretId, "tok", "refresh", Date.now() - 1000, flowMark);

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.refresh_status).toBe("expired");
  });

  it("returns ok when token is valid and not expiring soon", async () => {
    const expiresAt = Date.now() + 60 * 60 * 1000; // 1 hour
    await engine.completeOAuthFlow(secretId, "tok", "refresh", expiresAt, flowMark);

    const status = engine.getOAuthTokenStatus(secretId);
    expect(status.refresh_status).toBe("ok");
  });
});

// ---------------------------------------------------------------------------
// getOAuthAccessToken
// ---------------------------------------------------------------------------

describe("getOAuthAccessToken", () => {
  let secretId: string;
  let flowMark: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const result = await engine.createOAuthSecret("access-test", defaultProviderConfig());
    secretId = result.secretId;
    flowMark = result.flowMark;
  });

  it("returns decrypted access token", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "my-secret-token",
      "refresh",
      Date.now() + 3600_000,
      flowMark,
    );

    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe("my-secret-token");
  });

  it("auto-refreshes when token is expired", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "expired-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );

    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe(REFRESHED_ACCESS_TOKEN);
  });

  it("a read of a stored token zeroes the access token it decrypted and copies none of it", async () => {
    await engine.completeOAuthFlow(
      secretId,
      BEARER_ACCESS_TOKEN,
      "refresh",
      Date.now() + 3600_000,
      flowMark,
    );
    const from = vi.spyOn(Buffer, "from");
    try {
      const token = await engine["getOAuthAccessToken"](secretId);

      expect(token).toBe(BEARER_ACCESS_TOKEN);
      const plaintexts = decryptedFor(AAD_OAUTH_ACCESS_TOKEN(secretId));
      expect(plaintexts.length).toBe(1);
      expect(plaintexts.every(allZero)).toBe(true);
      expect(plaintexts.map((plaintext) => copiesOf(from, plaintext).length)).toEqual([0]);
    } finally {
      from.mockRestore();
    }
  });

  it("a read after an auto-refresh zeroes the refreshed access token it decrypted and copies none of it", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "expired-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );
    const from = vi.spyOn(Buffer, "from");
    try {
      const token = await engine["getOAuthAccessToken"](secretId);

      expect(token).toBe(REFRESHED_ACCESS_TOKEN);
      const plaintexts = decryptedFor(AAD_OAUTH_ACCESS_TOKEN(secretId));
      expect(plaintexts.length).toBe(1);
      expect(plaintexts.every(allZero)).toBe(true);
      expect(plaintexts.map((plaintext) => copiesOf(from, plaintext).length)).toEqual([0]);
    } finally {
      from.mockRestore();
    }
  });

  it("an auto-refresh attributes its oauth.refresh row to the caller whose use triggered it", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "expired-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );

    const token = await engine["getOAuthAccessToken"](secretId, undefined, {
      principal_type: PrincipalType.AGENT,
      principal_id: "reader-1",
      interface: "mcp",
    });
    expect(token).toBe(REFRESHED_ACCESS_TOKEN);

    const rows = engine
      .queryAudit({ secretId, eventType: AuditEventType.OAUTH_REFRESH })
      .filter((row) => row.success);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.principal_type).toBe("agent");
    expect(rows[0]?.principal_id).toBe("reader-1");
    expect(rows[0]?.detail).toMatchObject({ interface: "mcp" });
  });

  it("a proxied use's auto-refresh for a caller served without a token marks its oauth.refresh row tokenless, the way it came in right after the mark", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "expired-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );
    await engine.setInjectionPolicy("secret://access-test", {
      url_allowlist: ["https://api.example.test/*"],
      proxy: true,
    });
    registerAgents(engine, "reader-1");
    engine.grantPolicy(
      { secretId, principalType: "agent", principalId: "reader-1", permissions: ["use"] },
      "test-admin",
    );

    const lease = await engine.resolveForProxy(
      "secret://access-test",
      proxySocketCaller("reader-1", ["access-test"], "uid"),
      { method: "GET", origin: "https://api.example.test", path: "/user" },
    );
    lease.complete({ status: 200, sanitized: false });

    const rows = engine
      .queryAudit({ secretId, eventType: AuditEventType.OAUTH_REFRESH })
      .filter((row) => row.success);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ principal_type: "agent", principal_id: "reader-1" });
    expect(rows[0]?.detail).toMatchObject({
      interface: "proxy",
      tokenless: true,
      trusted_by: "uid",
    });
    expect(Object.keys(rows[0]?.detail ?? {})).toEqual([
      "new_expires_at",
      "interface",
      "tokenless",
      "trusted_by",
    ]);
  });

  it("a failed auto-refresh attributes its oauth.refresh denial row to the caller whose use triggered it", async () => {
    tokenEndpointHandler = (_req, res) => {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "server_error" }));
    };
    await engine.completeOAuthFlow(
      secretId,
      "expired-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );

    await expectVaultError(
      () =>
        engine["getOAuthAccessToken"](secretId, undefined, {
          principal_type: PrincipalType.AGENT,
          principal_id: "reader-1",
          interface: "mcp",
        }),
      ErrorCode.OAUTH_REFRESH_FAILED,
    );

    const denied = engine
      .queryAudit({ secretId, eventType: AuditEventType.OAUTH_REFRESH })
      .filter((row) => row.success === false);
    expect(denied).toHaveLength(1);
    expect(denied[0]?.principal_type).toBe("agent");
    expect(denied[0]?.principal_id).toBe("reader-1");
  });

  it("control: a caller without rotate still auto-refreshes through the private read", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "expired-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );

    const token = await engine["getOAuthAccessToken"](secretId, undefined, {
      principal_type: PrincipalType.AGENT,
      principal_id: "unregistered-reader",
      interface: "mcp",
    });
    expect(token).toBe(REFRESHED_ACCESS_TOKEN);
  });

  it("auto-refreshes when token is within 60s of expiry", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "almost-expired",
      "refresh-tok",
      Date.now() + 30_000, // 30s — within 60s buffer
      flowMark,
    );

    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe(REFRESHED_ACCESS_TOKEN);
  });

  it("throws when token is expired and no refresh token", async () => {
    await engine.completeOAuthFlow(secretId, "expired-tok", undefined, Date.now() - 5000, flowMark);

    await expect(engine["getOAuthAccessToken"](secretId)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_REFRESH_FAILED,
    });
  });

  it("throws when OAuth flow not completed (PENDING)", async () => {
    // Secret is still PENDING — no completeOAuthFlow called
    await expect(engine["getOAuthAccessToken"](secretId)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_NOT_CONFIGURED,
    });
  });

  it("throws for non-OAuth secrets", async () => {
    await engine.createSecret({
      name: "regular-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("val")),
    });
    const apiKeyId = await engine.resolveSecretId("secret://regular-key");

    await expect(engine["getOAuthAccessToken"](apiKeyId)).rejects.toMatchObject({
      code: ErrorCode.OAUTH_NOT_CONFIGURED,
    });
  });

  // This method carried its own copy of the status ladder — no handle in
  // the expire row, no registry terminate, no handle in the messages — so a
  // downstream child kept an expired credential and `audit --secret` showed an
  // expire row that named nothing.
  it("a lazy expiry writes the handle into the expire row and ends the downstream child", async () => {
    await engine.completeOAuthFlow(secretId, "tok", "refresh", Date.now() + 3600_000, flowMark);
    expireSecret(secretId);
    const terminate = vi.spyOn(registryOf(engine), "terminate");

    const err = await expectVaultError(
      () => engine["getOAuthAccessToken"](secretId),
      ErrorCode.SECRET_EXPIRED,
    );
    expect(err.message).toBe("Secret expired: secret://access-test");

    const rows = engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.secret_id).toBe(secretId);
    expect(rows[0]?.detail).toMatchObject({ handle: "secret://access-test" });
    expect(terminate).toHaveBeenCalledTimes(1);
    expect(terminate).toHaveBeenCalledWith(secretId, "secret_expired");
    terminate.mockRestore();
  });

  it("uses the handle the caller passed instead of rebuilding one", async () => {
    await engine.completeOAuthFlow(secretId, "tok", "refresh", Date.now() + 3600_000, flowMark);
    expireSecret(secretId);

    const err = await expectVaultError(
      () => engine["getOAuthAccessToken"](secretId, "secret://passed-in"),
      ErrorCode.SECRET_EXPIRED,
    );
    expect(err.message).toBe("Secret expired: secret://passed-in");
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE })[0]?.detail).toMatchObject(
      { handle: "secret://passed-in" },
    );
  });

  it("a revoked secret refuses with the handle in the message", async () => {
    await engine.completeOAuthFlow(secretId, "tok", "refresh", Date.now() + 3600_000, flowMark);
    await engine.revokeSecret("secret://access-test");

    const err = await expectVaultError(
      () => engine["getOAuthAccessToken"](secretId),
      ErrorCode.SECRET_REVOKED,
    );
    expect(err.message).toBe("Secret revoked: secret://access-test");
  });
});

// ---------------------------------------------------------------------------
// useSecret with OAuth auto-refresh
// ---------------------------------------------------------------------------

describe("useSecret with OAuth", () => {
  let secretId: string;
  let flowMark: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const result = await engine.createOAuthSecret("use-test", defaultProviderConfig());
    secretId = result.secretId;
    flowMark = result.flowMark;
    await engine.setInjectionPolicy("secret://use-test", {
      url_allowlist: [`${targetServerUrl}/*`],
    });
  });

  it("uses OAuth access token for HTTP injection (bearer)", async () => {
    await engine.completeOAuthFlow(
      secretId,
      BEARER_ACCESS_TOKEN,
      "refresh",
      Date.now() + 3600_000,
      flowMark,
    );

    const response = await engine.useSecret("secret://use-test", {
      type: "http",
      method: "GET",
      url: `${targetServerUrl}/api/data`,
      injection: { type: "bearer" },
    });

    if (response.type !== "http") throw new Error("expected http result");
    expect(response.status).toBe(200);
    // Token is correctly redacted from response (server echoes Authorization header)
    const body = JSON.parse(response.body ?? "{}");
    expectAbsent(body.authorization, BEARER_ACCESS_TOKEN);
    expect(body.authorization).toBe("Bearer [REDACTED]");
  });

  it("a use on a PENDING OAuth secret writes exactly one failed row — the attributed secret.use", async () => {
    await expect(
      engine.useSecret("secret://use-test", {
        type: "http",
        method: "GET",
        url: `${targetServerUrl}/api/data`,
        injection: { type: "bearer" },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OAUTH_NOT_CONFIGURED });

    const failed = engine.queryAudit({}).filter((e) => !e.success);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.event_type).toBe(AuditEventType.SECRET_USE);
    expect(failed[0]?.secret_id).toBe(secretId);
    expect(failed[0]?.detail).toMatchObject({ error: ErrorCode.OAUTH_NOT_CONFIGURED });
  });

  // Deferred creation then use (thesis 04) — the same handle refuses while
  // pending and serves once completed.
  it("the deferred-then-use sequence: the pending handle refuses, and once the flow completes the same handle serves the token", async () => {
    await engine.setInjectionPolicy("secret://use-test", {
      url_allowlist: [`${targetServerUrl}/*`],
      response_mode: "full",
    });

    await expectVaultError(
      () =>
        engine.useSecret("secret://use-test", {
          type: "http",
          method: "GET",
          url: `${targetServerUrl}/api/data`,
          injection: { type: "bearer" },
        }),
      ErrorCode.OAUTH_NOT_CONFIGURED,
    );
    await engine.completeOAuthFlow(
      secretId,
      "deferred-access-token",
      "refresh",
      Date.now() + 3600_000,
      flowMark,
    );
    const response = await engine.useSecret("secret://use-test", {
      type: "http",
      method: "GET",
      url: `${targetServerUrl}/api/data`,
      injection: { type: "bearer" },
    });

    if (response.type !== "http") throw new Error("expected http result");
    expect(response.status).toBe(200);
    const body = JSON.parse(response.body ?? "{}") as { authorization?: string };
    expect(body.authorization).toBe("Bearer deferred-access-token");
    const uses = engine.queryAudit({ eventType: AuditEventType.SECRET_USE, secretId });
    expect(uses.filter((e) => !e.success).map((e) => e.detail?.error)).toEqual([
      ErrorCode.OAUTH_NOT_CONFIGURED,
    ]);
    expect(uses.filter((e) => e.success)).toHaveLength(1);
  });

  it("auto-refreshes expired OAuth token before HTTP injection", async () => {
    await engine.completeOAuthFlow(
      secretId,
      "old-token",
      "refresh-tok",
      Date.now() - 5000,
      flowMark,
    );

    const response = await engine.useSecret("secret://use-test", {
      type: "http",
      method: "GET",
      url: `${targetServerUrl}/api/data`,
      injection: { type: "bearer" },
    });

    if (response.type !== "http") throw new Error("expected http result");
    expect(response.status).toBe(200);
    // Refreshed token is used and redacted from response
    const body = JSON.parse(response.body ?? "{}");
    expectAbsent(body.authorization, REFRESHED_ACCESS_TOKEN);
    expect(body.authorization).toBe("Bearer [REDACTED]");

    // Verify the refresh actually happened by checking the stored token
    const token = await engine["getOAuthAccessToken"](secretId);
    expect(token).toBe(REFRESHED_ACCESS_TOKEN);
  });
});

// ---------------------------------------------------------------------------
// The SSRF floor on the refresh POST
// ---------------------------------------------------------------------------

describe("refreshOAuthToken — the SSRF floor on the token endpoint", () => {
  const PRIVATE_ENDPOINTS = ["https://10.0.0.1/token", "https://169.254.169.254/token"];

  /** A `pinnedPost` that would complete the refresh: a call to it is the failure under test. */
  function stubTokenPost() {
    return vi.mocked(pinnedPost).mockResolvedValue({
      status: 200,
      text: JSON.stringify({
        access_token: "private-endpoint-access-token",
        refresh_token: "private-endpoint-refresh-token",
        expires_in: 3600,
      }),
    });
  }

  async function activePrivateSecret(endpoint: string, expiresAt: number): Promise<string> {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "private-endpoint",
      defaultProviderConfig({ token_endpoint: endpoint }),
    );
    await engine.setInjectionPolicy("secret://private-endpoint", {
      url_allowlist: [`${targetServerUrl}/*`],
    });
    await engine.completeOAuthFlow(secretId, "current-access", "refresh-tok", expiresAt, flowMark);
    return secretId;
  }

  function useOnTarget() {
    return engine.useSecret("secret://private-endpoint", {
      type: "http",
      method: "GET",
      url: `${targetServerUrl}/api/data`,
      injection: { type: "bearer" },
    });
  }

  function expectOneRefusedRefresh(secretId: string): void {
    const rows = engine.queryAudit({ secretId, eventType: AuditEventType.OAUTH_REFRESH });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      success: false,
      detail: { action: "refresh", error: ErrorCode.SSRF_BLOCKED },
    });
  }

  beforeEach(async () => {
    await engine.initVault("password");
  });

  it.each(PRIVATE_ENDPOINTS)(
    "refuses an explicit refresh against %s before any POST",
    async (endpoint) => {
      const postSpy = stubTokenPost();
      const secretId = await activePrivateSecret(endpoint, Date.now() - 1000);

      await expectVaultError(() => engine.refreshOAuthToken(secretId), ErrorCode.SSRF_BLOCKED);

      expect(postSpy).toHaveBeenCalledTimes(0);
      expectOneRefusedRefresh(secretId);
    },
  );

  it.each(PRIVATE_ENDPOINTS)(
    "refuses the on-use auto-refresh of an expired token against %s: the use fails SSRF_BLOCKED",
    async (endpoint) => {
      const postSpy = stubTokenPost();
      const secretId = await activePrivateSecret(endpoint, Date.now() - 5000);

      await expectVaultError(useOnTarget, ErrorCode.SSRF_BLOCKED);

      expect(postSpy).toHaveBeenCalledTimes(0);
      expectOneRefusedRefresh(secretId);
      const useRows = engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_USE });
      expect(useRows).toHaveLength(1);
      expect(useRows[0]).toMatchObject({
        success: false,
        detail: { context: "http", error: ErrorCode.SSRF_BLOCKED },
      });
    },
  );

  it.each(PRIVATE_ENDPOINTS)(
    "a refused in-window auto-refresh against %s falls back to the unexpired token",
    async (endpoint) => {
      const postSpy = stubTokenPost();
      const secretId = await activePrivateSecret(endpoint, Date.now() + 30_000);

      const response = await useOnTarget();

      if (response.type !== "http") throw new Error("expected http result");
      expect(response.status).toBe(200);
      expect(postSpy).toHaveBeenCalledTimes(0);
      expectOneRefusedRefresh(secretId);
    },
  );
});

// ---------------------------------------------------------------------------
// A POST that fails: a code, nothing of fetch's message
// ---------------------------------------------------------------------------

describe("refreshOAuthToken — a POST that fails names a code", () => {
  let secretId: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const start = await engine.createOAuthSecret("unreachable", defaultProviderConfig());
    secretId = start.secretId;
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      start.flowMark,
    );
  });

  it.each([
    {
      what: "a refused connection",
      thrown: () =>
        Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } }),
      word: "ECONNREFUSED",
      absent: "fetch failed",
    },
    {
      what: "a code a TLS peer chooses",
      thrown: () =>
        Object.assign(new TypeError("fetch failed"), {
          cause: { code: "ERR_SSL_PACKET_LENGTH_TOO_LONG" },
        }),
      word: "unknown error",
      absent: "ERR_SSL",
    },
    {
      what: "the timeout",
      thrown: () => new DOMException("The operation was aborted due to timeout", "TimeoutError"),
      word: "timeout",
      absent: "aborted",
    },
    {
      what: "a URL fetch cannot parse",
      thrown: () => new TypeError("Failed to parse URL from https://stored"),
      word: "unknown error",
      absent: "stored",
    },
  ])("a failed refresh names a code — $what", async ({ thrown, word, absent }) => {
    vi.mocked(pinnedPost).mockRejectedValue(thrown());

    const err = await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.OAUTH_REFRESH_FAILED,
    );

    expect(err.message.includes(absent)).toBe(false);
    expect(err.message).toBe(
      `OAuth token refresh failed: the token endpoint could not be reached (${word})`,
    );
  });
});

// ---------------------------------------------------------------------------
// The policy's pq_key_exchange: the refresh and a use's own refresh
// ---------------------------------------------------------------------------

describe("refreshOAuthToken under the policy's pq_key_exchange", () => {
  const HANDLE = "secret://required";
  // The stand-in token endpoint speaks plain HTTP, which the requirement refuses before a dial.
  const REFUSAL = VaultError.pqKeyExchangeRequired("context").message;

  let posts: number;

  beforeEach(async () => {
    await engine.initVault("password");
    posts = 0;
    const answer = tokenEndpointHandler;
    tokenEndpointHandler = (req, res) => {
      posts += 1;
      answer(req, res);
    };
  });

  async function activeSecret(
    pqKeyExchange: boolean,
    expiresAt: number,
    config = defaultProviderConfig(),
  ): Promise<string> {
    const { secretId, flowMark } = await engine.createOAuthSecret("required", config);
    await engine.completeOAuthFlow(
      secretId,
      EXPIRED_ACCESS_TOKEN,
      config.grant_type === "client_credentials" ? undefined : EXPIRED_REFRESH_TOKEN,
      expiresAt,
      flowMark,
    );
    await engine.setInjectionPolicy(HANDLE, { pq_key_exchange: pqKeyExchange });
    return secretId;
  }

  function storedTokens(secretId: string): string {
    const db = new Database(dbPath, { readonly: true });
    try {
      const row = db
        .prepare(
          "SELECT hex(access_token_encrypted) AS a, hex(refresh_token_encrypted) AS r, access_token_expires_at AS e FROM oauth_tokens WHERE secret_id = ?",
        )
        .get(secretId);
      return JSON.stringify(row);
    } finally {
      db.close();
    }
  }

  function refreshRows(secretId: string) {
    return engine
      .queryAudit({ secretId, eventType: AuditEventType.OAUTH_REFRESH })
      .map(({ success, detail }) => ({ success, detail }));
  }

  const REFUSED_ROW = {
    success: false,
    detail: {
      action: "refresh",
      error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      pq_key_exchange: true,
    },
  };

  it("a refresh reads the stored policy: with the field the POST requires the exchange, its refusal leaves as itself and stores nothing", async () => {
    const secretId = await activeSecret(true, Date.now() - 1000);
    const before = storedTokens(secretId);

    const refusal = await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(REFUSAL);
    expect(vi.mocked(pinnedPost)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(pinnedPost).mock.calls[0]?.[3]).toMatchObject({ pqKeyExchange: true });
    expect(posts).toBe(0);
    expect(storedTokens(secretId)).toBe(before);
    expect(refreshRows(secretId)).toStrictEqual([REFUSED_ROW]);
  });

  it("a client-credentials refresh reads the stored policy too: its POST requires the exchange", async () => {
    const secretId = await activeSecret(
      true,
      Date.now() - 1000,
      defaultProviderConfig({ grant_type: "client_credentials" }),
    );
    const before = storedTokens(secretId);

    await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(vi.mocked(pinnedPost)).toHaveBeenCalledTimes(1);
    const form = new URLSearchParams(vi.mocked(pinnedPost).mock.calls[0]?.[1].body);
    expect(form.get("grant_type")).toBe("client_credentials");
    expect(vi.mocked(pinnedPost).mock.calls[0]?.[3]).toMatchObject({ pqKeyExchange: true });
    expect(posts).toBe(0);
    expect(storedTokens(secretId)).toBe(before);
    expect(refreshRows(secretId)).toStrictEqual([REFUSED_ROW]);
  });

  it("a refresh a brokered request starts reads the stored policy too: its POST requires the exchange", async () => {
    const secretId = await activeSecret(true, Date.now() - 1000);
    const before = storedTokens(secretId);
    await engine.setInjectionPolicy(HANDLE, {
      url_allowlist: ["https://api.example.test/*"],
      proxy: true,
      pq_key_exchange: true,
    });
    registerAgents(engine, "reader-1");
    engine.grantPolicy(
      { secretId, principalType: "agent", principalId: "reader-1", permissions: ["use"] },
      "test-admin",
    );

    const refusal = await expectVaultError(
      () =>
        engine.resolveForProxy(HANDLE, proxySocketCaller("reader-1", ["required"], "uid"), {
          method: "GET",
          origin: "https://api.example.test",
          path: "/user",
        }),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(REFUSAL);
    expect(vi.mocked(pinnedPost)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(pinnedPost).mock.calls[0]?.[3]).toMatchObject({ pqKeyExchange: true });
    expect(posts).toBe(0);
    expect(storedTokens(secretId)).toBe(before);
    expect(refreshRows(secretId)).toStrictEqual([
      {
        success: false,
        detail: {
          ...REFUSED_ROW.detail,
          interface: "proxy",
          tokenless: true,
          trusted_by: "uid",
        },
      },
    ]);
  });

  it("without the field the POST requires nothing and the row has no flag", async () => {
    const secretId = await activeSecret(false, Date.now() - 1000);

    const newExpiresAt = await engine.refreshOAuthToken(secretId);

    expect(vi.mocked(pinnedPost).mock.calls[0]?.[3]).toMatchObject({ pqKeyExchange: false });
    expect(posts).toBe(1);
    expect(refreshRows(secretId)).toStrictEqual([
      { success: true, detail: { new_expires_at: newExpiresAt } },
    ]);
  });

  it("a policy that does not load refuses the refresh: one failed row, no token decrypted, nothing posted", async () => {
    const secretId = await activeSecret(true, Date.now() - 1000);
    storeInjectionPolicyBlob(engine, secretId, undefined, { raw: "{not json" });
    resetDecrypted();

    await expectVaultError(() => engine.refreshOAuthToken(secretId), ErrorCode.VAULT_CORRUPTED);

    expect(decryptedFor(AAD_OAUTH_REFRESH_TOKEN(secretId))).toHaveLength(0);
    expect(vi.mocked(pinnedPost)).toHaveBeenCalledTimes(0);
    expect(refreshRows(secretId)).toStrictEqual([
      { success: false, detail: { action: "refresh", error: ErrorCode.VAULT_CORRUPTED } },
    ]);
  });

  it("a revoked secret keeps SECRET_REVOKED, judged ahead of the policy's read: its row has no flag", async () => {
    const secretId = await activeSecret(true, Date.now() - 1000);
    await engine.revokeSecret(HANDLE);

    await expectVaultError(() => engine.refreshOAuthToken(secretId), ErrorCode.SECRET_REVOKED);

    expect(refreshRows(secretId)).toStrictEqual([
      { success: false, detail: { action: "refresh", error: ErrorCode.SECRET_REVOKED } },
    ]);
  });

  describe("a use's own refresh", () => {
    const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
    const CERT = readFileSync(join(CERTS, "second-ca-cert.pem"), "utf8");
    const KEY = readFileSync(join(CERTS, "second-ca-key.pem"), "utf8");
    const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };

    let target: Server;
    let url: string;
    const tokensCame: string[] = [];

    beforeAll(async () => {
      target = createHttpsServer(
        { cert: CERT, key: KEY, ...pqPeerOptions("hybrid-only") },
        (req, res) => {
          const bearer = req.headers.authorization;
          tokensCame.push(
            bearer === `Bearer ${EXPIRED_ACCESS_TOKEN}`
              ? "old"
              : bearer === `Bearer ${REFRESHED_ACCESS_TOKEN}`
                ? "refreshed"
                : "another",
          );
          res.end("{}");
        },
      );
      await new Promise<void>((resolve) => target.listen(0, "127.0.0.1", resolve));
      url = `https://127.0.0.1:${(target.address() as AddressInfo).port}/`;
    });

    afterAll(async () => {
      target.closeAllConnections();
      await new Promise<void>((resolve) => target.close(() => resolve()));
    });

    beforeEach(() => {
      tokensCame.length = 0;
    });

    const useOnTarget = (): Promise<unknown> =>
      engine.useSecret(HANDLE, {
        type: "http",
        method: "GET",
        url,
        injection: { type: "bearer" },
      });

    async function use(secretId: string): Promise<unknown> {
      await engine.setInjectionPolicy(HANDLE, {
        url_allowlist: [`${url}*`],
        pq_key_exchange: true,
      });
      await engine.setConnectionConfig(HANDLE, { http: { ca_pem: CERT } });
      expect(refreshRows(secretId)).toHaveLength(0);
      return useOnTarget();
    }

    it("a use whose own refresh is refused inside the last minute of a live token runs on that token", async () => {
      const secretId = await activeSecret(true, Date.now() + 30_000);

      const result = await use(secretId);

      expect(result).toMatchObject({ type: "http", status: 200 });
      expect(tokensCame).toStrictEqual(["old"]);
      expect(posts).toBe(0);
      expect(refreshRows(secretId)).toStrictEqual([REFUSED_ROW]);
      expect(useOutcomes(engine)).toMatchObject([
        { success: true, detail: { status: 200, ...HYBRID, pq_key_exchange: true } },
      ]);
    });

    it.each([
      ["looks its endpoint up", "lookup"],
      ["waits for its POST's answer", "post"],
    ])(
      "the field set while a refresh begun without it %s: the POST is the one it began with, and a use under the field joins it and is served",
      async (_what, heldAt) => {
        const secretId = await activeSecret(
          false,
          Date.now() - 1000,
          defaultProviderConfig({ token_endpoint: "https://idp.example.test/token" }),
        );
        await engine.setConnectionConfig(HANDLE, { http: { ca_pem: CERT } });
        const reached = deferred<undefined>();
        const gate = deferred<undefined>();
        const passes = async (step: string): Promise<void> => {
          if (step !== heldAt) return;
          reached.resolve(undefined);
          await gate.promise;
        };
        lookupMock.mockImplementationOnce(async () => {
          await passes("lookup");
          return [{ address: "93.184.216.34", family: 4 }];
        });
        const required: unknown[] = [];
        vi.mocked(pinnedPost).mockImplementationOnce(async (_validated, _request, _ms, tls) => {
          required.push(tls?.pqKeyExchange);
          await passes("post");
          return {
            status: 200,
            text: JSON.stringify({ access_token: REFRESHED_ACCESS_TOKEN, expires_in: 3600 }),
          };
        });
        const seam = internals<{
          joinOrStartRefresh(...args: unknown[]): Promise<number | null>;
        }>(engine);
        const joinOrStart = seam.joinOrStartRefresh.bind(engine);
        const joined = deferred<undefined>();
        const asked = vi.spyOn(seam, "joinOrStartRefresh").mockImplementation((...args) => {
          const answer = joinOrStart(...args);
          if (asked.mock.calls.length === 2) joined.resolve(undefined);
          return answer;
        });

        const refresh = quiet(engine.refreshOAuthToken(secretId));
        await reached.promise;
        const other = new VaultEngine({
          dbPath,
          sessionPath: join(tempDir, "other-session.json"),
        });
        try {
          await other.unlock("password");
          await other.setInjectionPolicy(HANDLE, {
            url_allowlist: [`${url}*`],
            pq_key_exchange: true,
          });
        } finally {
          await other.destroy();
        }
        const used = quiet(useOnTarget());
        await Promise.race([joined.promise, used]);
        gate.resolve(undefined);

        expect(await used).toMatchObject({ type: "http", status: 200 });
        expect(required).toStrictEqual([false]);
        expect(tokensCame).toStrictEqual(["refreshed"]);
        expect(refreshRows(secretId)).toStrictEqual([
          { success: true, detail: { new_expires_at: await refresh } },
        ]);
        expect(useOutcomes(engine)).toMatchObject([
          { success: true, detail: { status: 200, ...HYBRID, pq_key_exchange: true } },
        ]);
      },
    );

    it("a use whose own refresh is refused behind the token's expiry leaves with the refusal", async () => {
      const secretId = await activeSecret(true, Date.now() - 1000);

      const refusal = await expectVaultError(
        () => use(secretId),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(refusal.message).toBe(REFUSAL);
      expect(tokensCame).toStrictEqual([]);
      expect(posts).toBe(0);
      expect(refreshRows(secretId)).toStrictEqual([REFUSED_ROW]);
      expect(useOutcomes(engine)).toStrictEqual([
        {
          success: false,
          detail: {
            handle: HANDLE,
            context: "http",
            error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
            pq_key_exchange: true,
          },
        },
      ]);
    });
  });
});

describe("refreshOAuthToken — a stored or answered value that does not parse has a code of its own", () => {
  beforeEach(async () => {
    await engine.initVault("password");
  });

  function failedRefreshErrors(): unknown[] {
    return engine
      .queryAudit({ eventType: AuditEventType.OAUTH_REFRESH, success: false })
      .map((row) => row.detail?.error);
  }

  it("a stored scope list that does not parse answers VAULT_CORRUPTED, its failed oauth.refresh row the same", async () => {
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "bad-scopes",
      defaultProviderConfig({ grant_type: "client_credentials" }),
    );
    await engine.completeOAuthFlow(secretId, "old-access", undefined, Date.now() - 1000, flowMark);
    const db = new Database(dbPath);
    try {
      db.prepare("UPDATE oauth_tokens SET scopes = ? WHERE secret_id = ?").run(
        "{not json",
        secretId,
      );
    } finally {
      db.close();
    }

    const err = await expectVaultError(
      () => engine.refreshOAuthToken(secretId),
      ErrorCode.VAULT_CORRUPTED,
    );

    expect(err.message).toBe("Vault corrupted: the stored OAuth scopes do not parse");
    expect(failedRefreshErrors()).toEqual([ErrorCode.VAULT_CORRUPTED]);
  });

  it.each(["null", '"x"', '{"length":1}', "[7]"])(
    "a stored scope list that parses to no list of strings (%s) answers VAULT_CORRUPTED, its failed oauth.refresh row the same",
    async (stored) => {
      const { secretId, flowMark } = await engine.createOAuthSecret(
        "odd-scopes",
        defaultProviderConfig({ grant_type: "client_credentials" }),
      );
      await engine.completeOAuthFlow(
        secretId,
        "old-access",
        undefined,
        Date.now() - 1000,
        flowMark,
      );
      const db = new Database(dbPath);
      try {
        db.prepare("UPDATE oauth_tokens SET scopes = ? WHERE secret_id = ?").run(stored, secretId);
      } finally {
        db.close();
      }

      const err = await expectVaultError(
        () => engine.refreshOAuthToken(secretId),
        ErrorCode.VAULT_CORRUPTED,
      );

      expect(err.message).toBe("Vault corrupted: the stored OAuth scopes do not parse");
      expect(failedRefreshErrors()).toEqual([ErrorCode.VAULT_CORRUPTED]);
    },
  );

  it.each([
    { what: "an access token that is no string", answer: '{"access_token": 7}' },
    {
      what: "a refresh token that is no string",
      answer: '{"access_token": "fresh-access", "refresh_token": {}}',
    },
  ])(
    "$what answers OAUTH_REFRESH_FAILED, its failed oauth.refresh row the same",
    async ({ answer }) => {
      answerWith(answer);
      const { secretId, flowMark } = await engine.createOAuthSecret(
        "bad-answer",
        defaultProviderConfig(),
      );
      await engine.completeOAuthFlow(
        secretId,
        "old-access",
        "old-refresh",
        Date.now() - 1000,
        flowMark,
      );

      const err = await expectVaultError(
        () => engine.refreshOAuthToken(secretId),
        ErrorCode.OAUTH_REFRESH_FAILED,
      );

      expect(err.message).toBe(
        "OAuth token refresh failed: the token endpoint's answer holds no usable token",
      );
      expect(failedRefreshErrors()).toEqual([ErrorCode.OAUTH_REFRESH_FAILED]);
    },
  );

  it.each(["null", "7", '"x"', "[]", "true"])(
    "a token answer of %s, which is no JSON object, answers OAUTH_REFRESH_FAILED Invalid JSON response from token endpoint, its failed oauth.refresh row the same",
    async (answer) => {
      answerWith(answer);
      const { secretId, flowMark } = await engine.createOAuthSecret(
        "no-object",
        defaultProviderConfig(),
      );
      await engine.completeOAuthFlow(
        secretId,
        "old-access",
        "old-refresh",
        Date.now() - 1000,
        flowMark,
      );

      const err = await expectVaultError(
        () => engine.refreshOAuthToken(secretId),
        ErrorCode.OAUTH_REFRESH_FAILED,
      );

      expect(err.message).toBe(
        "OAuth token refresh failed: Invalid JSON response from token endpoint",
      );
      expect(failedRefreshErrors()).toEqual([ErrorCode.OAUTH_REFRESH_FAILED]);
    },
  );

  it("a use whose token is past its expiry and whose refresh answers null leaves the same failed oauth.refresh row", async () => {
    answerWith("null");
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "no-object",
      defaultProviderConfig(),
    );
    await engine.setInjectionPolicy("secret://no-object", {
      url_allowlist: [`${targetServerUrl}/*`],
    });
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );

    await expectVaultError(
      () =>
        engine.useSecret("secret://no-object", {
          type: "http",
          method: "GET",
          url: `${targetServerUrl}/api/data`,
          injection: { type: "bearer" },
        }),
      ErrorCode.OAUTH_REFRESH_FAILED,
    );

    expect(failedRefreshErrors()).toEqual([ErrorCode.OAUTH_REFRESH_FAILED]);
  });
});

describe("refreshOAuthToken — the answer's expires_in", () => {
  beforeEach(async () => {
    await engine.initVault(VAULT_PASSWORD);
  });

  async function expiredSecretAnswering(raw: string): Promise<string> {
    answerWith(`{"access_token":"${REFRESHED_ACCESS_TOKEN}","expires_in":${raw}}`);
    const { secretId, flowMark } = await engine.createOAuthSecret(
      "expiry",
      defaultProviderConfig(),
    );
    await engine.completeOAuthFlow(
      secretId,
      EXPIRED_ACCESS_TOKEN,
      EXPIRED_REFRESH_TOKEN,
      Date.now() - 1000,
      flowMark,
    );
    return secretId;
  }

  it.each(["-1", "0.5", "2147483648", "1e400", '"abc"', "{}", "true"])(
    "an expires_in of %s keeps no expiry: the refresh answers null, stores the new token and its row reads null",
    async (raw) => {
      const secretId = await expiredSecretAnswering(raw);

      await expect(engine.refreshOAuthToken(secretId)).resolves.toBeNull();

      expect(engine.getOAuthTokenStatus(secretId).access_token_expires_at).toBeNull();
      expect(
        engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH, success: true })[0]?.detail,
      ).toMatchObject({ new_expires_at: null });
      const token = await engine["getOAuthAccessToken"](secretId);
      expect(token).toBe(REFRESHED_ACCESS_TOKEN);
    },
  );

  it.each([
    ["3600.5", 3600],
    ["3599.9999", 3599],
    ['"3600"', 3600],
  ] as const)("an expires_in of %s is kept as %i whole seconds", async (raw, seconds) => {
    const secretId = await expiredSecretAnswering(raw);
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);
    try {
      await expect(engine.refreshOAuthToken(secretId)).resolves.toBe(now + seconds * 1000);
    } finally {
      clock.mockRestore();
    }

    expect(engine.getOAuthTokenStatus(secretId).access_token_expires_at).toBe(now + seconds * 1000);
  });
});

// ---------------------------------------------------------------------------
// The leg's texts: its own list, the stored endpoint's host alone, no redirect
// ---------------------------------------------------------------------------

describe.each(["refreshOAuthToken", "a use whose token has expired", "resolveForProxy"] as const)(
  "the refresh leg's texts, through %s",
  (route) => {
    const HANDLE = "secret://leg";
    const PROXY_TARGET: ProxyTarget = {
      method: "GET",
      origin: "https://api.example.test",
      path: "/user",
    };
    const PROXY_CALLER: CallerContext = {
      principal_type: PrincipalType.AGENT,
      principal_id: "proxy-agent",
      interface: "proxy",
    };

    let beyond: Server;
    let beyondUrl: string;
    let beyondRequests: number;

    beforeAll(async () => {
      beyond = createServer((_req, res) => {
        beyondRequests += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: REFRESHED_ACCESS_TOKEN, expires_in: 3600 }));
      });
      await new Promise<void>((resolve) => {
        beyond.listen(0, "127.0.0.1", () => resolve());
      });
      beyondUrl = `http://127.0.0.1:${(beyond.address() as { port: number }).port}/token`;
    });

    afterAll(() => {
      beyond.closeAllConnections();
      beyond.close();
    });

    beforeEach(async () => {
      beyondRequests = 0;
      await engine.initVault("password");
    });

    async function legSecret(
      setup: {
        clientSecret?: string;
        refreshToken?: string;
        endpoint?: string;
        authMethod?: string;
      } = {},
    ): Promise<void> {
      const { secretId, flowMark } = await engine.createOAuthSecret(
        "leg",
        defaultProviderConfig({ client_secret: setup.clientSecret ?? "my-client-secret" }),
      );
      await engine.completeOAuthFlow(
        secretId,
        "old-access",
        setup.refreshToken ?? "old-refresh",
        Date.now() - 1000,
        flowMark,
      );
      await engine.setInjectionPolicy(HANDLE, {
        url_allowlist: [`${targetServerUrl}/*`, "https://api.example.test/*"],
        proxy: true,
      });
      registerAgents(engine, "proxy-agent");
      engine.grantPolicy(
        { secretId, principalType: "agent", principalId: "proxy-agent", permissions: ["use"] },
        "test-admin",
      );
      const db = new Database(dbPath);
      try {
        if (setup.endpoint !== undefined) {
          db.prepare("UPDATE oauth_tokens SET token_endpoint = ? WHERE secret_id = ?").run(
            setup.endpoint,
            secretId,
          );
        }
        if (setup.authMethod !== undefined) {
          dropOAuthAuthMethodConstraint(db);
          db.prepare(
            "UPDATE oauth_tokens SET token_endpoint_auth_method = ? WHERE secret_id = ?",
          ).run(setup.authMethod, secretId);
        }
      } finally {
        db.close();
      }
    }

    async function legFailure(code: ErrorCode) {
      const secretId = await engine.resolveSecretId(HANDLE);
      switch (route) {
        case "refreshOAuthToken":
          return expectVaultError(() => engine.refreshOAuthToken(secretId), code);
        case "a use whose token has expired":
          return expectVaultError(
            () =>
              engine.useSecret(HANDLE, {
                type: "http",
                method: "GET",
                url: `${targetServerUrl}/api/data`,
                injection: { type: "bearer" },
              }),
            code,
          );
        case "resolveForProxy":
          return expectVaultError(
            () => engine.resolveForProxy(HANDLE, PROXY_CALLER, PROXY_TARGET),
            code,
          );
      }
    }

    it("a stored endpoint whose host spells the client secret is named with the marker in its place", async () => {
      await legSecret({
        clientSecret: LABEL_CLIENT_SECRET,
        endpoint: `https://${LABEL_CLIENT_SECRET}.invalid/token`,
      });

      const err = await legFailure(ErrorCode.DNS_RESOLUTION_FAILED);

      expectAbsent(err.message, LABEL_CLIENT_SECRET);
      expect(err.message).toBe("DNS resolution failed for [REDACTED].invalid: ENOTFOUND");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    });

    it("a stored endpoint whose host spells the refresh token is named with the marker in its place", async () => {
      await legSecret({
        refreshToken: LABEL_REFRESH_TOKEN,
        endpoint: `https://${LABEL_REFRESH_TOKEN}.invalid/token`,
      });

      const err = await legFailure(ErrorCode.DNS_RESOLUTION_FAILED);

      expectAbsent(err.message, LABEL_REFRESH_TOKEN);
      expect(err.message).toBe("DNS resolution failed for [REDACTED].invalid: ENOTFOUND");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    });

    it.each([
      {
        what: "upper-case hex",
        secret: UPPER_HEX_SECRET,
        forms: [UPPER_HEX_SECRET, UPPER_HEX_SECRET_LOWER],
      },
      {
        what: "mixed case",
        secret: MIXED_CASE_SECRET,
        forms: [MIXED_CASE_SECRET, MIXED_CASE_SECRET_LOWER],
      },
      {
        what: "a non-ASCII letter",
        secret: IDNA_SECRET,
        forms: [IDNA_SECRET, IDNA_SECRET_ASCII],
      },
      {
        what: "mixed case that no host parse takes alone",
        secret: NUMERIC_LABEL_SECRET,
        forms: [NUMERIC_LABEL_SECRET, NUMERIC_LABEL_SECRET_LOWER],
      },
    ])(
      "a client secret of $what that the stored host spells is marked in the host's parsed form",
      async ({ secret, forms }) => {
        await legSecret({ clientSecret: secret, endpoint: `https://${secret}.invalid/token` });

        const err = await legFailure(ErrorCode.DNS_RESOLUTION_FAILED);

        for (const form of forms) expectAbsent(err.message, form);
        expect(err.message).toBe("DNS resolution failed for [REDACTED].invalid: ENOTFOUND");
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
      },
    );

    it("a stored endpoint with a user, a password, a path and a query is named by its host alone", async () => {
      await legSecret({ endpoint: CREDENTIALED_ENDPOINT });

      const err = await legFailure(ErrorCode.DNS_RESOLUTION_FAILED);

      expectAbsent(err.message, URL_USER);
      expectAbsent(err.message, MARKER);
      expect(err.message).toBe("DNS resolution failed for idp.invalid: ENOTFOUND");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    });

    it("a stored endpoint that is no URL answers URL_INVALID in fixed words", async () => {
      await legSecret({ endpoint: `${MARKER} is no URL` });

      const err = await legFailure(ErrorCode.URL_INVALID);

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe("the stored token endpoint does not parse");
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      expect(lookupMock).toHaveBeenCalledTimes(0);
    });

    it("a stored auth method that spells the client secret is named as the marker", async () => {
      await legSecret({ clientSecret: LABEL_CLIENT_SECRET, authMethod: LABEL_CLIENT_SECRET });

      const err = await legFailure(ErrorCode.VAULT_CORRUPTED);

      expectAbsent(err.message, LABEL_CLIENT_SECRET);
      expect(err.message).toBe('Vault corrupted: unknown token_endpoint_auth_method "[REDACTED]"');
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    });

    it("a token endpoint that answers 307 is not followed: the refresh fails in fixed words", async () => {
      tokenEndpointHandler = (_req, res) => {
        res.writeHead(307, { Location: beyondUrl });
        res.end();
      };
      await legSecret();

      const err = await legFailure(ErrorCode.OAUTH_REFRESH_FAILED);

      expect(err.message).toBe(
        "OAuth token refresh failed: the token endpoint answered with a redirect",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      expect(beyondRequests).toBe(0);
    });
  },
);

// ---------------------------------------------------------------------------
// Caller policy enforcement on the OAuth entry points
// ---------------------------------------------------------------------------

describe("OAuth entry points — caller policy enforcement (token-cli-parity)", () => {
  let secretId: string;
  let flowMark: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const result = await engine.createOAuthSecret("refresh-policy", defaultProviderConfig());
    secretId = result.secretId;
    flowMark = result.flowMark;
    await engine.completeOAuthFlow(
      secretId,
      "old-access",
      "old-refresh",
      Date.now() - 1000,
      flowMark,
    );
    // Presence-gates the secret: any caller now needs a matching grant.
    registerAgents(engine, "deploy-bot", "auditor");
    engine.grantPolicy(
      {
        secretId,
        principalType: PrincipalType.AGENT,
        principalId: "deploy-bot",
        permissions: ["rotate"] as Permission[],
      },
      "test-setup",
    );
    engine.grantPolicy(
      {
        secretId,
        principalType: PrincipalType.AGENT,
        principalId: "auditor",
        permissions: ["read"] as Permission[],
      },
      "test-setup",
    );
  });

  it("refreshOAuthToken refuses an ungranted caller before any token-endpoint call", async () => {
    let hits = 0;
    tokenEndpointHandler = (_req, res) => {
      hits += 1;
      res.writeHead(500);
      res.end();
    };
    await expect(
      engine.refreshOAuthToken(secretId, {
        principal_type: PrincipalType.AGENT,
        principal_id: "other-agent",
        interface: "cli",
      }),
    ).rejects.toMatchObject({ code: ErrorCode.SECRET_NOT_FOUND });
    expect(hits).toBe(0);
    const denials = engine
      .queryAudit({ eventType: AuditEventType.OAUTH_REFRESH })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.principal_id).toBe("other-agent");
  });

  it("refreshOAuthToken refreshes for a rotate-granted caller and attributes the success row", async () => {
    const newExpiry = await engine.refreshOAuthToken(secretId, {
      principal_type: PrincipalType.AGENT,
      principal_id: "deploy-bot",
      interface: "cli",
    });
    expect(newExpiry).toBeGreaterThan(Date.now());
    const success = engine
      .queryAudit({ eventType: AuditEventType.OAUTH_REFRESH })
      .filter((e) => e.success);
    expect(success[0]?.principal_id).toBe("deploy-bot");
  });

  it("refreshOAuthToken without a caller stays the trusted path", async () => {
    await expect(engine.refreshOAuthToken(secretId)).resolves.toBeGreaterThan(Date.now());
  });

  it("getOAuthTokenStatus refuses an ungranted caller and allows a read-granted one", async () => {
    await expectVaultError(
      () =>
        engine.getOAuthTokenStatus(secretId, {
          principal_type: PrincipalType.AGENT,
          principal_id: "other-agent",
          interface: "cli",
        }),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const status = engine.getOAuthTokenStatus(secretId, {
      principal_type: PrincipalType.AGENT,
      principal_id: "auditor",
      interface: "cli",
    });
    expect(status.provider).toBe("github");
    expect(engine.getOAuthTokenStatus(secretId).provider).toBe("github");
  });

  it("names the handle the interface resolved with, byte-identical to an unknown handle", async () => {
    const err = await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.getOAuthTokenStatus(
            secretId,
            { principal_type: PrincipalType.AGENT, principal_id: "other-agent" },
            "secret://gated-oauth",
          ),
        ),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(err.message).toBe("Secret not found: secret://gated-oauth");

    const bare = await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.getOAuthTokenStatus(secretId, {
            principal_type: PrincipalType.AGENT,
            principal_id: "other-agent",
          }),
        ),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(bare.message).toBe("Secret not found");
  });
});
