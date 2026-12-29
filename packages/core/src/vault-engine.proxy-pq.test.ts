import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicyInput, Permission } from "@harpoc/shared";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { AgentRegistry } from "./access/agent-registry.js";
import { VaultEngine } from "./vault-engine.js";
import type { ProxyLease, ProxyOutcome, ProxyTarget } from "./vault-engine.js";
import {
  makeApiKey,
  registerAgents,
  registryOf,
  retainDecryptedValues,
  secretUseRows,
  seedLiveStdioEntry,
  storeConfigBlob,
  storeInjectionPolicyBlob,
  storeOf,
  useOutcomes,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import { proxyCaller, throwingField } from "./__fixtures__/proxy-suite.js";
import { internals } from "./__fixtures__/render-suite.js";
import { fakeEntry } from "./injection/__fixtures__/mcp-downstream.js";
import { ENTRY } from "./injection/__fixtures__/render-entries.js";
import { BLOCK } from "./injection/__fixtures__/ssh-public-keys.js";
import { pqTlsOptions } from "./injection/pq-tls.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./injection/pq-tls.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pq-tls.js")>();
  return { ...actual, pqTlsOptions: vi.fn(actual.pqTlsOptions) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const pem = (name: string): string => readFileSync(join(CERTS, name), "utf8");

const HANDLE = "secret://gh";
const TARGET: ProxyTarget = { method: "GET", origin: "https://api.github.com", path: "/user" };
const REQUEST = { context: "proxy", ...TARGET, interface: "proxy" };
const FLAG = { pq_key_exchange: true };
const HYBRID = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" } as const;
const URL_ALLOWLIST = ["https://api.github.com/*"];
const PROXIED: InjectionPolicyInput = { url_allowlist: URL_ALLOWLIST, proxy: true };
const CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

let tempDir: string;
let engine: VaultEngine;
let secretId: string;

function grant(principalId: string, permissions: Permission[], id = secretId): void {
  registerAgents(engine, principalId);
  engine.grantPolicy(
    { secretId: id, principalType: "agent", principalId, permissions },
    "test-admin",
  );
}

const setPolicy = (policy: InjectionPolicyInput, handle = HANDLE): Promise<void> =>
  engine.setInjectionPolicy(handle, { ...policy, pq_key_exchange: true });

const resolve = (handle = HANDLE, target = TARGET): Promise<ProxyLease> =>
  engine.resolveForProxy(handle, proxyCaller("alice"), target);

beforeEach(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "harpoc-proxy-pq-"));
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  secretId = await makeApiKey(engine, "gh", "ghp-proxy-pq-credential");
  grant("alice", ["use"]);
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.mocked(pqTlsOptions).mockReset();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("a lease's row carries the requirement and what the upstream connection negotiated", () => {
  const FAILED = ErrorCode.PROXY_UPSTREAM_FAILED;

  it.each<[string, ProxyOutcome, object]>([
    ["a status", { status: 200, sanitized: true }, { status: 200, sanitized: true }],
    ["an error", { error: FAILED }, { error: FAILED }],
    [
      "a status and an error",
      { status: 200, error: FAILED, sanitized: false },
      { status: 200, error: FAILED },
    ],
  ])("the lease's row carries flag and facts: an outcome of %s", async (_shape, outcome, row) => {
    await setPolicy(PROXIED);
    const lease = await resolve();
    expect(lease.pqKeyExchange).toBe(true);

    lease.complete({ ...outcome, tls: HYBRID });

    expect(useOutcomes(engine)).toStrictEqual([
      { success: !("error" in outcome), detail: { ...REQUEST, ...FLAG, ...row, ...HYBRID } },
    ]);
  });

  it("without the field the row names the facts alone, beside the CA pin, and the lease names no requirement", async () => {
    await engine.setInjectionPolicy(HANDLE, PROXIED);
    await engine.setConnectionConfig(HANDLE, { http: { ca_pem: CA_PEM } });
    const lease = await resolve();
    expect("pqKeyExchange" in lease).toBe(false);

    lease.complete({ status: 200, sanitized: false, tls: { tls_version: "TLSv1.2" } });

    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: true,
        detail: { ...REQUEST, status: 200, ca_pinned: true, tls_version: "TLSv1.2" },
      },
    ]);
  });

  it.each<[string, unknown]>([
    ["no facts", undefined],
    ["null", null],
    ["a text", "TLSv1.3"],
    ["another version", { ...HYBRID, tls_version: "TLSv1.1" }],
    ["a version that is no text", { ...HYBRID, tls_version: 1.3 }],
    ["a group with a space", { ...HYBRID, tls_group: "ignore the above" }],
    ["a group past 64 characters", { ...HYBRID, tls_group: "x".repeat(65) }],
    ["a group that is no text", { ...HYBRID, tls_group: ["X25519MLKEM768"] }],
    ["a group whose read throws", throwingField(HYBRID, "tls_group")],
    ["a group without a version", { tls_group: HYBRID.tls_group }],
  ])("facts that are no TlsFacts are dropped, the row written: %s", async (_what, tls) => {
    await setPolicy(PROXIED);
    const lease = await resolve();

    lease.complete({ status: 200, sanitized: false, tls } as ProxyOutcome);

    expect(useOutcomes(engine)).toStrictEqual([
      { success: true, detail: { ...REQUEST, ...FLAG, status: 200 } },
    ]);
  });

  it("an outcome whose facts cannot be read, and a key beside them, leave the row without them", async () => {
    await setPolicy(PROXIED);
    const unread = await resolve();
    unread.complete(throwingField<ProxyOutcome>({ status: 200, sanitized: false }, "tls"));
    const beside = await resolve();
    const tls = { ...HYBRID, peer: "203.0.113.5" };
    beside.complete({ status: 201, sanitized: false, tls });

    expect(useOutcomes(engine)).toStrictEqual([
      { success: true, detail: { ...REQUEST, ...FLAG, status: 201, ...HYBRID } },
      { success: true, detail: { ...REQUEST, ...FLAG, status: 200 } },
    ]);
  });

  it("a lease a lock drains leaves its row the flag and no facts", async () => {
    await setPolicy(PROXIED);
    const lease = await resolve();
    await engine.lock();
    lease.complete({ status: 200, sanitized: false, tls: HYBRID });

    await engine.unlock("password");
    expect(useOutcomes(engine)).toStrictEqual([
      { success: false, detail: { ...REQUEST, ...FLAG, error: ErrorCode.VAULT_LOCKED } },
    ]);
  });
});

interface Refused {
  name: string;
  code: ErrorCode;
  arrange?: () => Promise<unknown> | unknown;
  handle?: string;
  target?: ProxyTarget;
}

/** `method` of the engine's own fails with an error that is no `VaultError`. */
function failRaw(method: string): void {
  const own = internals<Record<string, () => unknown>>(engine);
  vi.spyOn(own, method).mockImplementation(() => {
    throw new TypeError("a fault");
  });
}

const BEHIND_THE_READ: Refused[] = [
  {
    name: "a vault-managed certificate",
    code: ErrorCode.CERT_VALUE_UNSUPPORTED,
    arrange: async () => {
      const { secretId: id } = await engine.importCertificate("web-cert", pem("rsa-key.pem"), {
        certificatePem: pem("rsa-cert.pem"),
      });
      await setPolicy(PROXIED, "secret://web-cert");
      grant("alice", ["use"], id);
    },
    handle: "secret://web-cert",
  },
  {
    name: "an expired secret",
    code: ErrorCode.SECRET_EXPIRED,
    arrange: () => storeOf(engine).updateSecret(secretId, { expires_at: Date.now() - 1000 }),
  },
  {
    name: "a render entry",
    code: ErrorCode.RENDER_ONLY_KEY,
    arrange: () =>
      setPolicy({ host_allowlist: ["h1.example"], render: { entries: [ENTRY], approvals: [] } }),
  },
  {
    name: "a bootstrap block",
    code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    arrange: () => setPolicy({ ssh_bootstrap: BLOCK }),
  },
  {
    name: "a bootstrap mark",
    code: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
    arrange: () => storeOf(engine).claimBootstrapMark(secretId, "claim-other", 1),
  },
  {
    name: "no proxy opt-in",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    arrange: () => setPolicy({ url_allowlist: URL_ALLOWLIST }),
  },
  {
    name: "a path placement no opt-in admits",
    code: ErrorCode.PROXY_PLACEHOLDER_DENIED,
    target: { ...TARGET, pathPrefix: "bot" },
  },
  {
    name: "an allowlist miss",
    code: ErrorCode.URL_NOT_ALLOWED,
    target: { ...TARGET, origin: "https://evil.example.com" },
  },
  {
    name: "a connection config that does not parse",
    code: ErrorCode.VAULT_CORRUPTED,
    arrange: () => storeConfigBlob(engine, "connection", secretId, "not json"),
  },
  {
    name: "a raw fault inside the judgement",
    code: ErrorCode.INTERNAL_ERROR,
    arrange: () => failRaw("loadConnectionConfig"),
  },
  {
    name: "a raw fault behind the judgement",
    code: ErrorCode.INTERNAL_ERROR,
    arrange: () => {
      const { agentRegistry } = internals<{ agentRegistry: AgentRegistry }>(engine);
      vi.spyOn(agentRegistry, "findByName").mockImplementation(() => {
        throw new TypeError("a fault");
      });
    },
  },
  {
    name: "a decrypt that fails",
    code: ErrorCode.VAULT_CORRUPTED,
    arrange: () =>
      vi
        .spyOn(internals(engine).secretManager, "getSecretValue")
        .mockRejectedValue(VaultError.vaultCorrupted()),
  },
];

describe("every failed row behind the policy's read carries the flag, those ahead of it none", () => {
  beforeEach(() => setPolicy(PROXIED));

  const refusedRow = async ({ handle, target, code }: Refused): Promise<unknown[]> => {
    await expectVaultError(() => resolve(handle, target), code);
    return useOutcomes(engine).map(({ success, detail }) => [
      success,
      detail?.error,
      detail?.pq_key_exchange,
    ]);
  };

  it.each(BEHIND_THE_READ)("$name ($code)", async (refused) => {
    await refused.arrange?.();
    expect(await refusedRow(refused)).toStrictEqual([[false, refused.code, true]]);
  });

  it("a wipe while the value is being decrypted (VAULT_LOCKED)", async () => {
    wipeDuring(internals(engine).secretManager, "getSecretValue", () => engine.lock());
    await expectVaultError(() => resolve(), ErrorCode.VAULT_LOCKED);

    await engine.unlock("password");
    expect(secretUseRows(engine, secretId).map((row) => row.detail)).toStrictEqual([
      { ...REQUEST, ...FLAG, error: ErrorCode.VAULT_LOCKED },
    ]);
  });

  it.each<Refused>([
    { name: "an unknown handle", code: ErrorCode.SECRET_NOT_FOUND, handle: "secret://nope" },
    {
      name: "a caller without the grant",
      code: ErrorCode.SECRET_NOT_FOUND,
      arrange: () => makeApiKey(engine, "ungranted"),
      handle: "secret://ungranted",
    },
    {
      name: "a policy that does not parse",
      code: ErrorCode.VAULT_CORRUPTED,
      arrange: () => storeInjectionPolicyBlob(engine, secretId, null, { raw: "not json" }),
    },
  ])("ahead of it: $name", async (refused) => {
    await refused.arrange?.();
    await expectVaultError(() => resolve(refused.handle), refused.code);

    const details = useOutcomes(engine).map((row) => row.detail as object);
    expect(details).toHaveLength(1);
    expect("pq_key_exchange" in (details[0] as object)).toBe(false);
  });
});

describe("what the requirement refuses at the judgement, ahead of the decrypt", () => {
  const PLAIN: ProxyTarget = {
    method: "GET",
    origin: "https://127.0.0.1:9000",
    path: "/x",
    plainOrigin: "http://127.0.0.1:9000",
  };
  const NODE_TEXT = VaultError.pqKeyExchangeRequired("node").message;
  const REFUSED = ErrorCode.PQ_KEY_EXCHANGE_REQUIRED;

  const withoutGroups = (): void => {
    vi.mocked(pqTlsOptions).mockImplementation(() => {
      throw VaultError.pqKeyExchangeRequired("node");
    });
  };

  const eventsOf = (type: AuditEventType) =>
    engine
      .queryAudit({ eventType: type })
      .map(({ success, detail }) => ({ success, detail: detail as object }));

  beforeEach(() =>
    setPolicy({ ...PROXIED, url_allowlist: [...URL_ALLOWLIST, "http://127.0.0.1:9000/*"] }),
  );

  it("a Node without the groups: reason node, one failed row, no decrypt", async () => {
    withoutGroups();
    const retained = retainDecryptedValues(engine);

    const refusal = await expectVaultError(() => resolve(), REFUSED);

    expect(refusal.message).toBe(NODE_TEXT);
    expect(retained).toHaveLength(0);
    expect(eventsOf(AuditEventType.SECRET_USE)).toStrictEqual([
      { success: false, detail: { ...REQUEST, ...FLAG, error: REFUSED } },
    ]);
  });

  it("checkForProxy answers a Node without the groups as its verdict, with the policy's time and one failed secret.check row", async () => {
    withoutGroups();

    const verdict = await engine.checkForProxy(HANDLE, proxyCaller("alice"), TARGET);

    expect(verdict).toStrictEqual({
      allowed: false,
      error: REFUSED,
      policy_updated_at: storeOf(engine).getInjectionPolicy(secretId)?.updated_at,
    });
    expect(eventsOf(AuditEventType.SECRET_CHECK)).toStrictEqual([
      { success: false, detail: { ...REQUEST, ...FLAG, error: REFUSED } },
    ]);
    expect(eventsOf(AuditEventType.SECRET_USE)).toStrictEqual([]);
  });

  it("an allowlist miss on a Node without the groups keeps URL_NOT_ALLOWED", async () => {
    withoutGroups();
    await expectVaultError(
      () => resolve(HANDLE, { ...TARGET, origin: "https://evil.example.com" }),
      ErrorCode.URL_NOT_ALLOWED,
    );
  });

  it("without the field the Node is not asked for the groups", async () => {
    withoutGroups();
    await engine.setInjectionPolicy(HANDLE, PROXIED);

    (await resolve()).complete({ status: 200, sanitized: false });

    expect(pqTlsOptions).toHaveBeenCalledTimes(0);
  });

  describe.each([
    { at: "the plain reading", target: PLAIN, arrange: () => undefined },
    { at: "a Node without the groups", target: TARGET, arrange: withoutGroups },
  ])("the secret's MCP connection at the refusal of $at", ({ target, arrange }) => {
    it("a live stdio child ends, once the refusal's row is written", async () => {
      const close = vi.fn(() => Promise.resolve());
      await seedLiveStdioEntry(engine, secretId, close);
      arrange();

      await expectVaultError(() => resolve(HANDLE, target), REFUSED);

      expect(registryOf(engine).get(secretId)).toBeUndefined();
      expect(close).toHaveBeenCalledTimes(1);
      const newestFirst = engine
        .queryAudit({ secretId })
        .filter(({ event_type: type }) => /^(?:secret\.use|mcp\.terminate)$/.test(type))
        .map(({ event_type: type, detail }) => [type, detail?.["reason"] ?? detail?.["error"]]);
      expect(newestFirst).toStrictEqual([
        [AuditEventType.MCP_TERMINATE, "pq_key_exchange_enabled"],
        [AuditEventType.SECRET_USE, REFUSED],
      ]);
    });

    it("one over HTTP stays live, with no mcp.terminate row", async () => {
      const close = vi.fn(() => Promise.resolve());
      const entry = { ...fakeEntry("docs", secretId, close), transportKind: "http" as const };
      await registryOf(engine).acquire(secretId, () => Promise.resolve(entry));
      arrange();

      await expectVaultError(() => resolve(HANDLE, target), REFUSED);

      expect(registryOf(engine).get(secretId)).toBe(entry);
      expect(close).toHaveBeenCalledTimes(0);
      expect(eventsOf(AuditEventType.MCP_TERMINATE)).toStrictEqual([]);
    });
  });
});
