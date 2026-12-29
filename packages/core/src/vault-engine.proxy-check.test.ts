import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  CallerContext,
  InjectionPolicyInput,
  OAuthProviderConfig,
  Permission,
  ProxyUseCheck,
} from "@harpoc/shared";
import {
  AAD_CONNECTION_CONFIG,
  AAD_INJECTION_POLICY,
  AuditEventType,
  ErrorCode,
  proxySocketCaller,
  SecretStatus,
  SecretType,
  VaultError,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import type { ProxyTarget } from "./vault-engine.js";
import type { DecryptedAuditEvent } from "./audit/audit-query.js";
import { encrypt } from "./crypto/aes-gcm.js";
import { decryptedAads, decryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import {
  makeApiKey,
  registerAgents,
  registryOf,
  secretUseRows,
  seedLiveStdioEntry,
  storeInjectionPolicyBlob,
  storeOf,
} from "./__fixtures__/engine-seams.js";
import { proxyCaller, throwingField } from "./__fixtures__/proxy-suite.js";
import { internals } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { ENTRY } from "./injection/__fixtures__/render-entries.js";
import { BLOCK } from "./injection/__fixtures__/ssh-public-keys.js";
import { pqTlsOptions } from "./injection/pq-tls.js";
import type { SecretManager } from "./secrets/secret-manager.js";
import type { InjectionPolicyRow } from "./storage/sqlite-store.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);
vi.mock("./injection/pq-tls.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pq-tls.js")>();
  return { ...actual, pqTlsOptions: vi.fn(actual.pqTlsOptions) };
});

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");

const PLAINTEXT = "ghp-proxy-check-credential";
const NAME = "gh";
const HANDLE = `secret://${NAME}`;
const TARGET: ProxyTarget = { method: "GET", origin: "https://api.github.com", path: "/user" };
const PLAIN: ProxyTarget = {
  method: "GET",
  origin: "https://127.0.0.1:9000",
  path: "/x",
  plainOrigin: "http://127.0.0.1:9000",
};
const ELSEWHERE: ProxyTarget = {
  method: "POST",
  origin: "https://evil.example.com",
  path: "/collect",
};
const ALLOWLIST = ["https://api.github.com/*", "http://127.0.0.1:9000/*"];
const POLICY: InjectionPolicyInput = { url_allowlist: ALLOWLIST, proxy: true };
/** A placeholder in a path segment behind `pathPrefix`, on `base`'s origin. */
const inPath = (pathPrefix: string, base: ProxyTarget = TARGET): ProxyTarget => ({
  ...base,
  path: "/botharpoc:gh/x",
  pathPrefix,
});
const REQUEST = { context: "proxy", ...TARGET };
const CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
const MARK_AT = 1_700_000_000_000;
const POLICY_AT = 1_700_000_000_123;
const CHECK_FAILED = "the proxy check failed unexpectedly";
const CHECK_NO_CALLER = "checkForProxy needs the caller of the request";
const USE_NO_CALLER = "resolveForProxy needs the token caller of the request";
const MALFORMED_TARGET =
  "Invalid proxy target: an https origin and a path without query or fragment";

interface Vault {
  engine: VaultEngine;
  dir: string;
  secretId: string;
}

const opened: Vault[] = [];

const alice = (): CallerContext => proxyCaller("alice");
const aliceSocket = (): CallerContext => proxySocketCaller("alice", [NAME], "socket");

function grant(
  v: Vault,
  principalId: string,
  permissions: Permission[],
  secretId = v.secretId,
): void {
  registerAgents(v.engine, principalId);
  v.engine.grantPolicy(
    { secretId, principalType: "agent", principalId, permissions },
    "test-admin",
  );
}

/** A fresh vault: `secret://gh` opted in to the proxy for `ALLOWLIST`, alice granted `use`. */
async function openVault(): Promise<Vault> {
  const dir = join(
    tmpdir(),
    `harpoc-proxy-check-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
  mkdirSync(dir, { recursive: true });
  const engine = new VaultEngine({
    dbPath: join(dir, "test.vault.db"),
    sessionPath: join(dir, "session.json"),
  });
  const v: Vault = { engine, dir, secretId: "" };
  opened.push(v);
  await engine.initVault("password");
  v.secretId = await makeApiKey(engine, NAME, PLAINTEXT);
  await engine.setInjectionPolicy(HANDLE, POLICY);
  grant(v, "alice", ["use"]);
  return v;
}

afterEach(async () => {
  vi.restoreAllMocks();
  vi.mocked(pqTlsOptions).mockReset();
  for (const v of opened.splice(0)) {
    await v.engine.destroy();
    rmSync(v.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

function checkRows(engine: VaultEngine): DecryptedAuditEvent[] {
  return engine.queryAudit({ eventType: AuditEventType.SECRET_CHECK });
}

/** `text` stored as `secret://gh`'s connection config past `setConnectionConfig`, its tag broken where `broken`, so it does not decrypt. */
function storeConnectionConfig(v: Vault, text: string, broken = false): void {
  const { kek } = internals<{ kek: Uint8Array }>(v.engine);
  const enc = encrypt(
    kek,
    new Uint8Array(Buffer.from(text, "utf8")),
    AAD_CONNECTION_CONFIG(v.secretId),
  );
  const now = Date.now();
  storeOf(v.engine).upsertConnectionConfig({
    secret_id: v.secretId,
    config_encrypted: enc.ciphertext,
    config_iv: enc.iv,
    config_tag: broken ? enc.tag.map((byte) => byte ^ 0xff) : enc.tag,
    created_at: now,
    updated_at: now,
  });
}

const undecryptableConfig = (v: Vault): void => storeConnectionConfig(v, "{}", true);
const unparseableConfig = (v: Vault): void => storeConnectionConfig(v, "not json");

/** `secret://gh`'s stored policy with its tag broken, so it does not decrypt. */
function undecryptablePolicy(v: Vault): void {
  const store = storeOf(v.engine);
  const row = store.getInjectionPolicy(v.secretId) as InjectionPolicyRow;
  store.upsertInjectionPolicy({ ...row, policy_tag: row.policy_tag.map((byte) => byte ^ 0xff) });
}

/** The policy row's `updated_at` set to `at`, so a verdict's time can only be read from the row. */
function stampPolicy(v: Vault, at: number): void {
  const store = storeOf(v.engine);
  const row = store.getInjectionPolicy(v.secretId) as InjectionPolicyRow;
  store.upsertInjectionPolicy({ ...row, updated_at: at });
}

const expire = (v: Vault): void => {
  storeOf(v.engine).updateSecret(v.secretId, { expires_at: Date.now() - 1000 });
};

const markOther = (v: Vault): void => {
  storeOf(v.engine).claimBootstrapMark(v.secretId, "claim-other", MARK_AT);
};

/** `secret://gh`'s policy with `prefix` as its `proxy_path_prefix`, its proxy opt-in as `proxy`. */
const pathOptIn =
  (prefix: string | null, proxy = true) =>
  async (v: Vault): Promise<void> => {
    await v.engine.setInjectionPolicy(HANDLE, { ...POLICY, proxy, proxy_path_prefix: prefix });
  };

const underPqKeyExchange = async (v: Vault): Promise<void> => {
  await v.engine.setInjectionPolicy(HANDLE, { ...POLICY, pq_key_exchange: true });
};

/** The field on a Node without the groups, for the vault's TLS connections alike. */
const underPqWithoutGroups = async (v: Vault): Promise<void> => {
  await underPqKeyExchange(v);
  vi.mocked(pqTlsOptions).mockImplementation(() => {
    throw VaultError.pqKeyExchangeRequired("node");
  });
};

const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

interface State {
  name: string;
  code: ErrorCode | "allowed";
  /** Whether the check's answer carries `policy_updated_at`. */
  timed: boolean;
  /** A fault both throw, after one failed row, in place of a verdict. */
  fault?: true;
  arrange?: (v: Vault) => Promise<void> | void;
  caller?: () => CallerContext;
  handle?: string;
  target?: ProxyTarget;
}

function oauthConfig(): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: "https://github.com/login/oauth/access_token",
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "check-client-id",
    client_secret: "check-client-secret",
    scopes: ["repo"],
  };
}

/**
 * Every refusing state of the proxy's judgement, and the admitted ones. A state added here is
 * judged by the use and the check alike.
 */
const STATES: State[] = [
  {
    name: "an unknown agent behind a trusted socket",
    code: ErrorCode.AGENT_NOT_FOUND,
    timed: false,
    caller: () => proxySocketCaller("ghost", [NAME], "socket"),
  },
  {
    name: "an inactive agent behind a trusted socket",
    code: ErrorCode.AGENT_INACTIVE,
    timed: false,
    arrange: (v) => {
      v.engine.deactivateAgent("alice");
    },
    caller: aliceSocket,
  },
  {
    name: "a handle that is no handle",
    code: ErrorCode.INVALID_HANDLE,
    timed: false,
    handle: "nope",
  },
  {
    name: "an unknown handle",
    code: ErrorCode.SECRET_NOT_FOUND,
    timed: false,
    handle: "secret://nope",
  },
  {
    name: "a handle two revoked secrets share, for a reader of one of them",
    code: ErrorCode.AMBIGUOUS_HANDLE,
    timed: false,
    arrange: async (v) => {
      grant(v, "alice", ["read"]);
      await v.engine.revokeSecret(HANDLE);
      await makeApiKey(v.engine, NAME);
      await v.engine.revokeSecret(HANDLE);
    },
  },
  {
    name: "a caller without the grant",
    code: ErrorCode.SECRET_NOT_FOUND,
    timed: false,
    caller: () => proxyCaller("mallory"),
  },
  {
    name: "a caller holding read and not use",
    code: ErrorCode.ACCESS_DENIED,
    timed: false,
    arrange: (v) => grant(v, "reader", ["read"]),
    caller: () => proxyCaller("reader"),
  },
  {
    name: "a vault-managed certificate",
    code: ErrorCode.CERT_VALUE_UNSUPPORTED,
    timed: true,
    arrange: async (v) => {
      const { secretId } = await v.engine.importCertificate("web-cert", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      });
      await v.engine.setInjectionPolicy("secret://web-cert", POLICY);
      grant(v, "alice", ["use"], secretId);
    },
    handle: "secret://web-cert",
  },
  { name: "an expired secret", code: ErrorCode.SECRET_EXPIRED, timed: true, arrange: expire },
  {
    name: "a revoked secret",
    code: ErrorCode.SECRET_REVOKED,
    timed: true,
    arrange: async (v) => {
      await v.engine.revokeSecret(HANDLE);
    },
  },
  {
    name: "a pending secret",
    code: ErrorCode.SECRET_VALUE_REQUIRED,
    timed: true,
    arrange: async (v) => {
      await v.engine.createSecret({ name: "pending", type: SecretType.API_KEY });
      const id = await v.engine.resolveSecretId("secret://pending");
      await v.engine.setInjectionPolicy("secret://pending", POLICY);
      grant(v, "alice", ["use"], id);
    },
    handle: "secret://pending",
  },
  {
    name: "an OAuth token whose flow has not completed",
    code: ErrorCode.OAUTH_NOT_CONFIGURED,
    timed: true,
    arrange: async (v) => {
      const { secretId } = await v.engine.createOAuthSecret("oauth-pending", oauthConfig());
      await v.engine.setInjectionPolicy("secret://oauth-pending", POLICY);
      grant(v, "alice", ["use"], secretId);
    },
    handle: "secret://oauth-pending",
  },
  {
    name: "a render-only key",
    code: ErrorCode.RENDER_ONLY_KEY,
    timed: true,
    arrange: async (v) => {
      await v.engine.setInjectionPolicy(HANDLE, {
        url_allowlist: ALLOWLIST,
        host_allowlist: ["h1.example"],
        render: { entries: [ENTRY], approvals: [] },
      });
    },
  },
  {
    name: "a bootstrap block",
    code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    timed: true,
    arrange: async (v) => {
      await v.engine.setInjectionPolicy(HANDLE, { url_allowlist: ALLOWLIST, ssh_bootstrap: BLOCK });
    },
  },
  {
    name: "a bootstrap mark",
    code: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
    timed: true,
    arrange: markOther,
  },
  {
    name: "a bootstrap mark this engine's running bootstrap holds",
    code: ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT,
    timed: true,
    arrange: (v) => {
      markOther(v);
      internals<{ bootstrapHolds: Map<string, string> }>(v.engine).bootstrapHolds.set(
        v.secretId,
        "claim-other",
      );
    },
  },
  {
    name: "no proxy opt-in",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    arrange: async (v) => {
      await v.engine.setInjectionPolicy(HANDLE, { url_allowlist: ALLOWLIST });
    },
  },
  {
    name: "a granted secret without a stored policy",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: false,
    arrange: async (v) => {
      grant(v, "alice", ["use"], await makeApiKey(v.engine, "bare"));
    },
    handle: "secret://bare",
  },
  {
    name: "policy null, path prefix bot: no path opt-in refuses it",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    target: inPath("bot"),
  },
  {
    name: 'policy "", path prefix bot: a whole segment admits no prefix',
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    arrange: pathOptIn(""),
    target: inPath("bot"),
  },
  {
    name: 'policy bot, path prefix "": bot admits no whole segment',
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    arrange: pathOptIn("bot"),
    target: inPath(""),
  },
  {
    name: "policy bot, path prefix Bot: the comparison counts case",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    arrange: pathOptIn("bot"),
    target: inPath("Bot"),
  },
  {
    name: "policy bot without proxy, path prefix bot: the proxy opt-in refuses it",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    arrange: pathOptIn("bot", false),
    target: inPath("bot"),
  },
  {
    name: "policy bot, no path prefix: the path opt-in admits the path alone",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    arrange: pathOptIn("bot"),
  },
  {
    name: "policy bot, path prefix bot outside the allowlist: the opt-in admits, the allowlist refuses",
    code: ErrorCode.URL_NOT_ALLOWED,
    timed: true,
    arrange: pathOptIn("bot"),
    target: inPath("bot", ELSEWHERE),
  },
  {
    name: "policy null, path prefix bot on the plain reading: refused before it",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    timed: true,
    target: inPath("bot", PLAIN),
  },
  {
    name: "an allowlist miss",
    code: ErrorCode.URL_NOT_ALLOWED,
    timed: true,
    target: ELSEWHERE,
  },
  {
    name: "a plain reading under an --http-ca pin, kept on TLS and missing the allowlist",
    code: ErrorCode.URL_NOT_ALLOWED,
    timed: true,
    arrange: async (v) => {
      await v.engine.setConnectionConfig(HANDLE, { http: { ca_pem: CA_PEM } });
    },
    target: PLAIN,
  },
  { name: "the plain reading", code: "allowed", timed: true, target: PLAIN },
  { name: "the TLS reading", code: "allowed", timed: true },
  {
    name: 'policy "", path prefix "": admitted',
    code: "allowed",
    timed: true,
    arrange: pathOptIn(""),
    target: inPath(""),
  },
  {
    name: "policy bot, path prefix bot: admitted",
    code: "allowed",
    timed: true,
    arrange: pathOptIn("bot"),
    target: inPath("bot"),
  },
  {
    name: "policy bot, path prefix bot on the plain reading: admitted",
    code: "allowed",
    timed: true,
    arrange: pathOptIn("bot"),
    target: inPath("bot", PLAIN),
  },
  {
    name: "the TLS reading for a trusted socket's caller",
    code: "allowed",
    timed: true,
    caller: aliceSocket,
  },
  {
    name: "the plain reading under pq_key_exchange, which no exchange can reach",
    code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    timed: true,
    arrange: underPqKeyExchange,
    target: PLAIN,
  },
  {
    name: "the TLS reading under pq_key_exchange on a Node without the groups",
    code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    timed: true,
    arrange: underPqWithoutGroups,
  },
  {
    name: "the TLS reading under pq_key_exchange",
    code: "allowed",
    timed: true,
    arrange: underPqKeyExchange,
  },
  {
    name: "an allowlist miss under pq_key_exchange",
    code: ErrorCode.URL_NOT_ALLOWED,
    timed: true,
    arrange: underPqKeyExchange,
    target: ELSEWHERE,
  },
  {
    name: "an expired secret under pq_key_exchange",
    code: ErrorCode.SECRET_EXPIRED,
    timed: true,
    arrange: async (v) => {
      await underPqKeyExchange(v);
      expire(v);
    },
  },
  {
    name: "undecryptable stored connection config, read for the TLS reading's CA pin",
    code: ErrorCode.ENCRYPTION_ERROR,
    timed: false,
    fault: true,
    arrange: undecryptableConfig,
  },
  {
    name: "unparseable stored connection config, read for the TLS reading's CA pin",
    code: ErrorCode.VAULT_CORRUPTED,
    timed: false,
    fault: true,
    arrange: unparseableConfig,
  },
  {
    name: "a stored policy that does not decrypt",
    code: ErrorCode.ENCRYPTION_ERROR,
    timed: false,
    fault: true,
    arrange: undecryptablePolicy,
  },
  {
    name: "a stored policy that does not parse",
    code: ErrorCode.VAULT_CORRUPTED,
    timed: false,
    fault: true,
    arrange: (v) => {
      storeInjectionPolicyBlob(v.engine, v.secretId, null, { raw: "not json" });
    },
  },
];

/** What the use answers in `state`: `allowed` for a lease, which it completes, else the code it throws. */
async function useAnswer(v: Vault, state: State): Promise<ErrorCode | "allowed"> {
  let thrown: unknown;
  try {
    const lease = await v.engine.resolveForProxy(
      state.handle ?? HANDLE,
      (state.caller ?? alice)(),
      state.target ?? TARGET,
    );
    lease.complete({ status: 200, sanitized: false });
    return "allowed";
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(VaultError);
  return (thrown as VaultError).code;
}

/** What the check gives in `state`: its verdict, or what it throws. */
async function checkOutcome(
  v: Vault,
  state: State,
): Promise<{ verdict: ProxyUseCheck } | { thrown: VaultError }> {
  let thrown: unknown;
  try {
    const verdict = await v.engine.checkForProxy(
      state.handle ?? HANDLE,
      (state.caller ?? alice)(),
      state.target ?? TARGET,
    );
    return { verdict };
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(VaultError);
  return { thrown: thrown as VaultError };
}

function outcomeCode(outcome: { verdict: ProxyUseCheck } | { thrown: VaultError }) {
  if ("thrown" in outcome) return outcome.thrown.code;
  return outcome.verdict.allowed ? "allowed" : outcome.verdict.error;
}

/** A row as both methods write it: its outcome, whether it names a secret, its principal and its detail, entry by entry in order. */
function rowOf(row: DecryptedAuditEvent | undefined) {
  return {
    success: row?.success,
    onSecret: row === undefined ? undefined : row.secret_id !== null,
    principal: [row?.principal_type, row?.principal_id, row?.ip_address],
    detail: Object.entries(row?.detail ?? {}),
  };
}

/**
 * The check's row where the use's row is `row`: the same, the event type aside, but for what the
 * four differences order — no exchange's `status`, and at a mark `secret_ended: false`.
 */
function asCheckRow(row: DecryptedAuditEvent | undefined) {
  const own = rowOf(row);
  return {
    ...own,
    detail: own.detail
      .filter(([key]) => key !== "status")
      .map(([key, value]) => [key, key === "secret_ended" ? false : value]),
  };
}

describe("checkForProxy — one table through both: every state judged by the use and by the check, each on fresh state", () => {
  it.each(STATES)("$name: the check answers what the use answers ($code)", async (state) => {
    const used = await openVault();
    await state.arrange?.(used);
    const answered = await useAnswer(used, state);

    const checked = await openVault();
    await state.arrange?.(checked);
    const outcome = await checkOutcome(checked, state);

    expect(outcomeCode(outcome)).toBe(answered);
    expect(answered).toBe(state.code);
    expect("thrown" in outcome).toBe(state.fault === true);
    expect("verdict" in outcome && "policy_updated_at" in outcome.verdict).toBe(state.timed);
    expect(secretUseRows(used.engine)).toHaveLength(1);
    expect(checkRows(checked.engine)).toHaveLength(1);
    expect(secretUseRows(checked.engine)).toHaveLength(0);
    expect(rowOf(checkRows(checked.engine)[0])).toStrictEqual(
      asCheckRow(secretUseRows(used.engine)[0]),
    );
  });

  it.each(STATES.filter((state) => state.fault))(
    "$name: the fault's one failed row, the use's and the check's, holds the request and its code alone ($code)",
    async (state) => {
      const v = await openVault();
      await state.arrange?.(v);

      await useAnswer(v, state);
      await checkOutcome(v, state);

      const written = (rows: DecryptedAuditEvent[]): unknown[] =>
        rows.map((row) => [
          row.success,
          row.secret_id,
          row.principal_type,
          row.principal_id,
          row.detail,
        ]);
      const row = [
        false,
        v.secretId,
        "agent",
        "alice",
        { ...REQUEST, error: state.code, interface: "proxy" },
      ];
      expect(written(secretUseRows(v.engine))).toStrictEqual([row]);
      expect(written(checkRows(v.engine))).toStrictEqual([row]);
    },
  );
});

describe("checkForProxy — what the check does not do", () => {
  it("decrypts no value: every AAD its checks decrypt under, admitted on both readings or refused, is the secret's injection policy or connection config", async () => {
    const v = await openVault();
    resetDecrypted();

    await v.engine.checkForProxy(HANDLE, alice(), TARGET);
    await v.engine.checkForProxy(HANDLE, alice(), PLAIN);
    await v.engine.checkForProxy(HANDLE, alice(), ELSEWHERE);
    await v.engine.checkForProxy(HANDLE, proxyCaller("mallory"), TARGET);

    const read = [AAD_INJECTION_POLICY(v.secretId), AAD_CONNECTION_CONFIG(v.secretId)];
    expect(decryptedFor(AAD_INJECTION_POLICY(v.secretId)).length).toBeGreaterThan(0);
    expect(decryptedAads().filter((aad) => !read.includes(aad))).toEqual([]);
  });

  it("an expired secret: the check answers SECRET_EXPIRED and stamps nothing — the status stays active, no secret.expire row", async () => {
    const v = await openVault();
    expire(v);

    const verdict = await v.engine.checkForProxy(HANDLE, alice(), TARGET);

    expect(verdict).toMatchObject({ allowed: false, error: ErrorCode.SECRET_EXPIRED });
    expect(storeOf(v.engine).getSecret(v.secretId)?.status).toBe(SecretStatus.ACTIVE);
    expect(v.engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE })).toHaveLength(0);
  });

  it("a bootstrap mark: the check answers SSH_BOOTSTRAP_UNCONFIRMED and ends nothing — the mark and the secret stand, no secret.revoke row, its row reporting the mark", async () => {
    const v = await openVault();
    markOther(v);

    const verdict = await v.engine.checkForProxy(HANDLE, alice(), TARGET);

    expect(verdict).toMatchObject({ allowed: false, error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED });
    expect(storeOf(v.engine).getSecret(v.secretId)?.status).toBe(SecretStatus.ACTIVE);
    expect(storeOf(v.engine).readBootstrapMark(v.secretId)).toEqual({
      claim: "claim-other",
      at: MARK_AT,
    });
    expect(v.engine.queryAudit({ eventType: AuditEventType.SECRET_REVOKE })).toHaveLength(0);
    expect(checkRows(v.engine).map((row) => [row.success, row.secret_id, row.detail])).toEqual([
      [
        false,
        v.secretId,
        {
          ...REQUEST,
          error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
          secret_ended: false,
          mark_at: MARK_AT,
          interface: "proxy",
        },
      ],
    ]);
  });

  it.each<{
    refusal: string;
    arrange: (v: Vault) => Promise<void> | void;
    caller: () => CallerContext;
    target?: ProxyTarget;
    code: ErrorCode;
  }>([
    {
      refusal: "a caller without the grant",
      arrange: () => undefined,
      caller: () => proxyCaller("mallory"),
      code: ErrorCode.SECRET_NOT_FOUND,
    },
    {
      refusal: "an expired secret",
      arrange: expire,
      caller: alice,
      code: ErrorCode.SECRET_EXPIRED,
    },
    {
      refusal: "a bootstrap mark",
      arrange: markOther,
      caller: alice,
      code: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
    },
    {
      refusal: "the plain reading under pq_key_exchange",
      arrange: underPqKeyExchange,
      caller: alice,
      target: PLAIN,
      code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    },
    {
      refusal: "pq_key_exchange on a Node without the groups",
      arrange: underPqWithoutGroups,
      caller: alice,
      code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    },
  ])(
    "$refusal: a seeded stdio child lives through the check — no terminate, no mcp.terminate row",
    async ({ arrange, caller, target = TARGET, code }) => {
      const v = await openVault();
      await arrange(v);
      await seedLiveStdioEntry(v.engine, v.secretId);
      const terminate = vi.spyOn(registryOf(v.engine), "terminate");

      const verdict = await v.engine.checkForProxy(HANDLE, caller(), target);
      await flushed();

      expect(verdict).toMatchObject({ allowed: false, error: code });
      expect(terminate).toHaveBeenCalledTimes(0);
      expect(registryOf(v.engine).get(v.secretId)).toBeDefined();
      expect(v.engine.queryAudit({ eventType: AuditEventType.MCP_TERMINATE })).toHaveLength(0);
    },
  );
});

describe("checkForProxy — its rows", () => {
  it.each([
    {
      reading: "the TLS reading, a token's caller",
      caller: alice,
      target: TARGET,
      ip: "127.0.0.1",
      detail: { ...REQUEST, interface: "proxy" },
    },
    {
      reading: "the TLS reading, a trusted socket's caller",
      caller: aliceSocket,
      target: TARGET,
      ip: null,
      detail: { ...REQUEST, interface: "proxy", tokenless: true, trusted_by: "socket" },
    },
    {
      reading: "the plain reading",
      caller: alice,
      target: PLAIN,
      ip: "127.0.0.1",
      detail: {
        context: "proxy",
        method: "GET",
        origin: "http://127.0.0.1:9000",
        path: "/x",
        plain_http: true,
        interface: "proxy",
      },
    },
  ])(
    "an admitted check on $reading writes one succeeded secret.check row with the request's detail, and no secret.use row",
    async ({ caller, target, ip, detail }) => {
      const v = await openVault();

      const verdict = await v.engine.checkForProxy(HANDLE, caller(), target);

      expect(verdict.allowed).toBe(true);
      expect(
        checkRows(v.engine).map((row) => [
          row.success,
          row.secret_id,
          row.principal_type,
          row.principal_id,
          row.ip_address,
          row.detail,
        ]),
      ).toStrictEqual([[true, v.secretId, "agent", "alice", ip, detail]]);
      expect(secretUseRows(v.engine)).toHaveLength(0);
    },
  );

  it.each([
    { outcome: "an admitted check", target: TARGET },
    { outcome: "a refused check", target: ELSEWHERE },
  ])("$outcome whose row cannot be written gives no verdict", async ({ target }) => {
    const v = await openVault();
    const insert = vi.spyOn(storeOf(v.engine), "insertAuditEvent").mockImplementation(() => {
      throw new Error("audit unavailable");
    });

    let verdict: unknown;
    await expectUnwritten(async () => {
      verdict = await v.engine.checkForProxy(HANDLE, alice(), target);
    });

    expect(verdict).toBeUndefined();
    insert.mockRestore();
    expect(checkRows(v.engine)).toHaveLength(0);
  });
});

describe("checkForProxy — policy_updated_at", () => {
  it("is the policy row's own updated_at once the use grant has passed: on an admitted verdict and on a refusal after the grant", async () => {
    const v = await openVault();
    stampPolicy(v, POLICY_AT);

    expect(await v.engine.checkForProxy(HANDLE, alice(), TARGET)).toStrictEqual({
      allowed: true,
      policy_updated_at: POLICY_AT,
    });
    expect(await v.engine.checkForProxy(HANDLE, alice(), ELSEWHERE)).toStrictEqual({
      allowed: false,
      error: ErrorCode.URL_NOT_ALLOWED,
      policy_updated_at: POLICY_AT,
    });
    expire(v);
    expect(await v.engine.checkForProxy(HANDLE, alice(), TARGET)).toStrictEqual({
      allowed: false,
      error: ErrorCode.SECRET_EXPIRED,
      policy_updated_at: POLICY_AT,
    });
  });

  it("is absent for a caller without the grant and for a holder of read alone, though a policy row stands", async () => {
    const v = await openVault();
    grant(v, "reader", ["read"]);

    expect(await v.engine.checkForProxy(HANDLE, proxyCaller("mallory"), TARGET)).toStrictEqual({
      allowed: false,
      error: ErrorCode.SECRET_NOT_FOUND,
    });
    expect(await v.engine.checkForProxy(HANDLE, proxyCaller("reader"), TARGET)).toStrictEqual({
      allowed: false,
      error: ErrorCode.ACCESS_DENIED,
    });
  });
});

describe("checkForProxy — what it throws instead of a verdict", () => {
  it.each([
    {
      input: "an absent caller",
      caller: () => undefined as unknown as CallerContext,
      target: TARGET,
      checkText: CHECK_NO_CALLER,
      useText: USE_NO_CALLER,
    },
    {
      input: "a null caller",
      caller: () => null as unknown as CallerContext,
      target: TARGET,
      checkText: CHECK_NO_CALLER,
      useText: USE_NO_CALLER,
    },
    {
      input: "a target with a query",
      caller: alice,
      target: { ...TARGET, path: "/user?token=harpoc:gh" },
      checkText: MALFORMED_TARGET,
      useText: MALFORMED_TARGET,
    },
    {
      input: "a null target",
      caller: alice,
      target: null as unknown as ProxyTarget,
      checkText: MALFORMED_TARGET,
      useText: MALFORMED_TARGET,
    },
    {
      input: "a caller marked tokenless that is no trusted socket's",
      caller: (): CallerContext => ({ ...alice(), tokenless: true }),
      target: TARGET,
      checkText: "checkForProxy needs a trusted socket's caller",
      useText: "resolveForProxy needs a trusted socket's caller",
    },
    {
      input: "a caller whose tokenless getter throws",
      caller: () => throwingField(alice(), "tokenless"),
      target: TARGET,
      checkText: "checkForProxy needs a caller whose fields can be read",
      useText: MALFORMED_TARGET,
    },
  ])(
    "$input: the check throws INVALID_INPUT as the use does, each method in its own words, and writes no row",
    async ({ caller, target, checkText, useText }) => {
      const v = await openVault();

      const checked = await expectVaultError(
        () => v.engine.checkForProxy(HANDLE, caller(), target),
        ErrorCode.INVALID_INPUT,
      );
      const used = await expectVaultError(
        () => v.engine.resolveForProxy(HANDLE, caller(), target),
        ErrorCode.INVALID_INPUT,
      );

      expect([checked.message, used.message]).toStrictEqual([checkText, useText]);
      expect(checkRows(v.engine)).toHaveLength(0);
      expect(secretUseRows(v.engine)).toHaveLength(0);
    },
  );

  it.each([
    {
      method: "checkForProxy",
      call: (v: Vault, caller: CallerContext, target: ProxyTarget): Promise<unknown> =>
        v.engine.checkForProxy(HANDLE, caller, target),
      missing: CHECK_NO_CALLER,
    },
    {
      method: "resolveForProxy",
      call: (v: Vault, caller: CallerContext, target: ProxyTarget): Promise<unknown> =>
        v.engine.resolveForProxy(HANDLE, caller, target),
      missing: USE_NO_CALLER,
    },
  ])(
    "$method refuses before its judgement in one order — the caller, then the target, then the sealed vault — with no row",
    async ({ call, missing }) => {
      const v = await openVault();
      await v.engine.lock();

      const noCaller = await expectVaultError(
        () => call(v, undefined as unknown as CallerContext, null as unknown as ProxyTarget),
        ErrorCode.INVALID_INPUT,
      );
      const noTarget = await expectVaultError(
        () => call(v, alice(), null as unknown as ProxyTarget),
        ErrorCode.INVALID_INPUT,
      );
      await expectVaultError(() => call(v, alice(), TARGET), ErrorCode.VAULT_LOCKED);

      expect([noCaller.message, noTarget.message]).toStrictEqual([missing, MALFORMED_TARGET]);
      await v.engine.unlock("password");
      expect(checkRows(v.engine)).toHaveLength(0);
      expect(secretUseRows(v.engine)).toHaveLength(0);
    },
  );

  it("an admitted check slides the session once, as any admitted request does", async () => {
    const v = await openVault();
    const slide = vi.spyOn(internals<{ touchSession: () => void }>(v.engine), "touchSession");

    const verdict = await v.engine.checkForProxy(HANDLE, alice(), TARGET);

    expect(verdict.allowed).toBe(true);
    expect(slide).toHaveBeenCalledTimes(1);
  });

  it("a sealed vault: the check throws VAULT_LOCKED as the use does, and writes no row", async () => {
    const v = await openVault();
    await v.engine.lock();

    const checked = await expectVaultError(
      () => v.engine.checkForProxy(HANDLE, alice(), TARGET),
      ErrorCode.VAULT_LOCKED,
    );
    const used = await expectVaultError(
      () => v.engine.resolveForProxy(HANDLE, alice(), TARGET),
      ErrorCode.VAULT_LOCKED,
    );

    expect(checked.message).toBe(used.message);
    await v.engine.unlock("password");
    expect(checkRows(v.engine)).toHaveLength(0);
  });

  const managerOf = (v: Vault): SecretManager =>
    internals<{ secretManager: SecretManager }>(v.engine).secretManager;

  it.each([
    {
      step: "the handle's resolution",
      inject: (v: Vault): void => {
        vi.spyOn(managerOf(v), "findByHandle").mockRejectedValue(new Error("boom"));
      },
      checkWords: "the operation failed unexpectedly",
      useWords: "the operation failed unexpectedly",
      onSecret: false,
      detail: { handle: HANDLE, ...REQUEST },
    },
    {
      step: "the status block",
      inject: (v: Vault): void => {
        vi.spyOn(managerOf(v), "assertUsable").mockImplementation(() => {
          throw new Error("boom");
        });
      },
      checkWords: "the injection context failed unexpectedly",
      useWords: "the injection context failed unexpectedly",
      onSecret: true,
      detail: { handle: HANDLE, ...REQUEST },
    },
    {
      step: "the mark's read, met by the net",
      inject: (v: Vault): void => {
        vi.spyOn(storeOf(v.engine), "readBootstrapMark").mockImplementation(() => {
          throw new Error("boom");
        });
      },
      checkWords: CHECK_FAILED,
      useWords: "the proxy resolution failed unexpectedly",
      onSecret: true,
      detail: REQUEST,
    },
  ])(
    "an error that is no VaultError at $step leaves as INTERNAL_ERROR in that step's words, never allowed, after one failed secret.check row",
    async ({ inject, checkWords, useWords, onSecret, detail }) => {
      const used = await openVault();
      const v = await openVault();
      inject(used);
      inject(v);

      const useErr = await expectVaultError(
        () => used.engine.resolveForProxy(HANDLE, alice(), TARGET),
        ErrorCode.INTERNAL_ERROR,
      );
      const err = await expectVaultError(
        () => v.engine.checkForProxy(HANDLE, alice(), TARGET),
        ErrorCode.INTERNAL_ERROR,
      );

      expect([err.message, useErr.message]).toStrictEqual([checkWords, useWords]);
      expect(err.message.includes("boom")).toBe(false);
      vi.restoreAllMocks();
      expect(
        checkRows(v.engine).map((row) => [row.success, row.secret_id !== null, row.detail]),
      ).toEqual([
        [false, onSecret, { ...detail, error: ErrorCode.INTERNAL_ERROR, interface: "proxy" }],
      ]);
      expect(secretUseRows(v.engine)).toHaveLength(0);
    },
  );
});

describe("resolveForProxy — a stored connection config that cannot be read, at its CA pin's read", () => {
  it.each([
    {
      config: "that does not decrypt",
      arrange: undecryptableConfig,
      code: ErrorCode.ENCRYPTION_ERROR,
      text: () => "Encryption error: AES-GCM decryption failed (auth tag mismatch or corrupted)",
    },
    {
      config: "that does not parse",
      arrange: unparseableConfig,
      code: ErrorCode.VAULT_CORRUPTED,
      text: (v: Vault) => `Vault corrupted: Connection config for secret ${v.secretId} is not JSON`,
    },
  ])(
    "a config $config: the use throws its code and text after one failed secret.use row, no value decrypted",
    async ({ arrange, code, text }) => {
      const v = await openVault();
      arrange(v);
      const decrypt = vi.spyOn(
        internals<{ secretManager: { getSecretValue: () => unknown } }>(v.engine).secretManager,
        "getSecretValue",
      );

      const err = await expectVaultError(
        () => v.engine.resolveForProxy(HANDLE, alice(), TARGET),
        code,
      );

      expect(err.message).toBe(text(v));
      expect(decrypt).toHaveBeenCalledTimes(0);
      expect(
        secretUseRows(v.engine).map((row) => [row.success, row.secret_id, row.detail]),
      ).toStrictEqual([[false, v.secretId, { ...REQUEST, error: code, interface: "proxy" }]]);
      expect(checkRows(v.engine)).toHaveLength(0);
    },
  );
});
