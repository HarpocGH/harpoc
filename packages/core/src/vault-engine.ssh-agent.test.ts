import { createPublicKey, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, InjectionPolicyInput, Permission } from "@harpoc/shared";
import {
  agentSocketCaller,
  AuditEventType,
  ErrorCode,
  injectionPolicyInputSchema,
  RATE_LIMIT_USE_SECRET,
  SecretStatus,
  SecretType,
  tokenlessStdioCaller,
  VaultError,
} from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { encryptName } from "./crypto/key-hierarchy.js";
import { VaultEngine } from "./vault-engine.js";
import { loadPrivateKey } from "./injection/ssh-agent/key-loader.js";
import type { AgentBinding, AgentSignRequest } from "./injection/ssh-agent/agent-connection.js";
import { verifyComposite } from "./injection/ssh-agent/composite-key.js";
import {
  liveKeys,
  nonReadAuditCount,
  registerAgents,
  registryOf,
  retainDecryptedValues,
  secretUseRows,
  storeConfigBlob,
  storeInjectionPolicyBlob,
  storeOf,
  wipeDuring,
} from "./__fixtures__/engine-seams.js";
import { internals } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { ENTRY } from "./injection/__fixtures__/render-entries.js";
import { BLOCK } from "./injection/__fixtures__/ssh-public-keys.js";
import {
  buildUserauthRequest,
  fixtureKnownHostsLine,
  fixturePublicBlob,
  readSshFixture,
} from "./injection/__fixtures__/agent-client.js";
import { privateKeyNeedles } from "./injection/__fixtures__/private-key-needles.js";
import {
  CAPTURED_HOST_KEY_FIXTURE,
  CAPTURED_SESSION_BIND,
  CAPTURED_SIGN_DATA,
  CAPTURED_SIGN_FLAGS,
  CAPTURED_USER_KEY_FIXTURE,
} from "./injection/__fixtures__/ssh-agent-capture.js";
import { parseSessionBind, verifyHostKeySignature } from "./injection/ssh-agent/session-bind.js";
import { SshReader } from "./injection/ssh-agent/ssh-wire.js";
import { sshKeyFingerprint } from "./injection/ssh-common-keys.js";
import type { AgentRegistry } from "./access/agent-registry.js";
import type { SecretManager } from "./secrets/secret-manager.js";
import type { SqliteStore } from "./storage/sqlite-store.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./injection/ssh-agent/key-loader.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/ssh-agent/key-loader.js")>();
  return { ...actual, loadPrivateKey: vi.fn(actual.loadPrivateKey) };
});

const readFixture = readSshFixture;
/** A fixture's public key pinned as a known_hosts line for `hosts` (`host`, `[host]:port`, a list). */
const knownHost = (hosts: string, name: string): string => fixtureKnownHostsLine(name, hosts);

const CONSUMER = "ci-bot";
const ED_KEY = fixturePublicBlob("ed25519_openssh");
const EC_KEY = fixturePublicBlob("ecdsa256_openssh");
const HYBRID_KEY = fixturePublicBlob("mldsa44_ed25519_openssh");
const OPTOUT_KEY = fixturePublicBlob("ecdsa256_pem");
const OTHER_KEY = fixturePublicBlob("rsa_openssh");
const UNKNOWN_KEY = fixturePublicBlob("ed25519_enc");
/** Server host keys: github.test's, gitlab.test's (pinned as [gitlab.test]:2222) and one nobody pins. */
const HOST_A = fixturePublicBlob("ecdsa384_openssh");
const HOST_B = fixturePublicBlob("ecdsa521_openssh");
const HOST_C = fixturePublicBlob("rsa_pem");
const SESSION = Buffer.alloc(32, 0x5a);
const NOT_A_KEY = "api-token-value-not-a-key";
const ED_PEM = readFixture("ed25519_openssh");
const ONE_LETTER = "e";
const MARK_AT = 1_700_000_000_000;
const BOOTSTRAP_BESIDE_SOCKET = injectionPolicyInputSchema.parse({
  host_allowlist: ["github.test"],
  ssh_agent_socket: true,
  ssh_bootstrap: BLOCK,
});
const PQ_BESIDE_SOCKET = injectionPolicyInputSchema.parse({
  host_allowlist: ["github.test"],
  ssh_agent_socket: true,
  pq_key_exchange: true,
});
const GITHUB_ENTRY = { ...ENTRY, host: "github.test" };
const RENDER_BESIDE_SOCKET = injectionPolicyInputSchema.parse({
  host_allowlist: ["github.test"],
  ssh_agent_socket: true,
  render: { entries: [GITHUB_ENTRY], approvals: [] },
});
const RENDER_ONLY = "Use refused: the secret holds a render entry and serves the sftp render alone";
const RENDER_ONLY_ROW = {
  context: "ssh_agent",
  key_type: "ssh-ed25519",
  error: ErrorCode.RENDER_ONLY_KEY,
  interface: "ssh_agent",
};

let tempDir: string;
let engine: VaultEngine;
const ids: Record<string, string> = {};

async function addSecret(
  name: string,
  value: string,
  policy: InjectionPolicyInput,
  grants: Array<[string, Permission[]]> = [[CONSUMER, ["use"]]],
  knownHosts = [knownHost("github.test", "ecdsa384_openssh")],
): Promise<void> {
  const handle = `secret://${name}`;
  await engine.createSecret({
    name,
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from(value)),
  });
  ids[name] = await engine.resolveSecretId(handle);
  await engine.setInjectionPolicy(handle, policy);
  await engine.setConnectionConfig(handle, { ssh: { known_hosts: knownHosts } });
  for (const [principalId, permissions] of grants) {
    engine.grantPolicy(
      { secretId: ids[name] as string, principalType: "agent", principalId, permissions },
      "test-admin",
    );
  }
}

const caller = (): CallerContext => agentSocketCaller(CONSUMER);
const CARRIES_TOKEN_ID: { label: string; caller: () => CallerContext }[] = [
  {
    label: "an agent socket caller",
    caller: () => ({ ...caller(), token_id: "jti-1" }),
  },
  {
    label: "one marked tokenless",
    caller: () => ({ ...caller(), tokenless: true, token_id: "jti-1" }),
  },
];
const boundTo = (hostKeyBlob: Buffer, sessionId = SESSION): AgentBinding => ({
  hostKeyBlob,
  sessionId,
});

/** The sign request the responder hands the engine: by default the data is the userauth request ssh signs for `keyBlob` in session `SESSION`. */
function signRequest(
  keyBlob: Buffer,
  binding: AgentBinding | null,
  overrides: { data?: Buffer; forwarding?: boolean } = {},
): AgentSignRequest {
  const data =
    overrides.data ??
    buildUserauthRequest({
      sessionId: SESSION,
      user: "git",
      algorithm: new SshReader(keyBlob).readCString(),
      publicKeyBlob: keyBlob,
    });
  return { keyBlob, data, flags: 0, binding, forwarding: overrides.forwarding ?? false };
}

function ed25519PublicKey(blob: Buffer): KeyObject {
  const reader = new SshReader(blob);
  reader.readString();
  const x = reader.readString().toString("base64url");
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });
}
const LISTING = "agent_socket_identities";
const listingRows = () =>
  engine
    .queryAudit({ eventType: AuditEventType.VAULT_READ })
    .filter((row) => row.detail?.["operation"] === LISTING);

/** Every buffer `Buffer.from` copied out of one of `values` while `run` ran, by reference. */
async function copiesMadeDuring(
  values: Uint8Array[],
  run: () => Promise<unknown>,
): Promise<Buffer[]> {
  const from = vi.spyOn(Buffer, "from");
  try {
    await run();
    return from.mock.calls.flatMap(([source], i) =>
      values.includes(source as Uint8Array) ? [from.mock.results[i]?.value as Buffer] : [],
    );
  } finally {
    from.mockRestore();
  }
}
const store = (): SqliteStore => storeOf(engine);
const agentRegistry = (): AgentRegistry =>
  internals<{ agentRegistry: AgentRegistry }>(engine).agentRegistry;

// The engine-building hook ran past core's 30 s on the loaded windows-latest Node 24 leg (ci.yml
// run 45594869586).
const HOOK_TIMEOUT_MS = 120_000;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-sshagent-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  registerAgents(engine, CONSUMER, "other-bot");
  await addSecret("deploy-ed", readFixture("ed25519_openssh"), {
    host_allowlist: ["github.test"],
    ssh_agent_socket: true,
  });
  await addSecret(
    "deploy-ec",
    readFixture("ecdsa256_openssh"),
    { host_allowlist: ["gitlab.test"], ssh_agent_socket: true },
    [[CONSUMER, ["use"]]],
    [knownHost("[gitlab.test]:2222", "ecdsa521_openssh")],
  );
  await addSecret("api-token", NOT_A_KEY, {
    host_allowlist: ["github.test"],
    ssh_agent_socket: true,
  });
  await addSecret("ec-optout", readFixture("ecdsa256_pem"), { host_allowlist: ["github.test"] });
  await addSecret(
    "rsa-other",
    readFixture("rsa_openssh"),
    { host_allowlist: ["github.test"], ssh_agent_socket: true },
    [["other-bot", ["use"]]],
  );
}, HOOK_TIMEOUT_MS);

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("listAgentSocketIdentities — the keys a consumer's socket lists", () => {
  it("unbound: every granted, opted-in, active key under its handle; a non-key, an ungranted and an opted-out key absent", async () => {
    expect(await engine.listAgentSocketIdentities(caller(), null)).toEqual([
      { publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" },
      { publicKeyBlob: ED_KEY, comment: "secret://deploy-ed" },
    ]);
  });

  it("bound: only the keys whose secret pins the bound host key", async () => {
    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toEqual([
      { publicKeyBlob: ED_KEY, comment: "secret://deploy-ed" },
    ]);
    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_B))).toEqual([
      { publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" },
    ]);
    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_C))).toEqual([]);
  });

  it("bound to a pinned host the allowlist does not admit: the key is still listed — the sign judges the allowlist and records the refusal", async () => {
    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["elsewhere.test"],
      ssh_agent_socket: true,
    });
    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toEqual([
      { publicKeyBlob: ED_KEY, comment: "secret://deploy-ed" },
    ]);
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail?.["error"])).toEqual([
      ErrorCode.HOST_NOT_ALLOWED,
    ]);
  });

  it("needs use or admin — a read-only grant lists nothing, an admin grant lists the key", async () => {
    await addSecret(
      "key-reader",
      readFixture("ecdsa384_openssh"),
      { host_allowlist: ["github.test"], ssh_agent_socket: true },
      [[CONSUMER, ["read"]]],
    );
    await addSecret(
      "key-admin",
      readFixture("ecdsa521_openssh"),
      { host_allowlist: ["github.test"], ssh_agent_socket: true },
      [[CONSUMER, ["admin"]]],
    );
    const comments = (await engine.listAgentSocketIdentities(caller(), null)).map(
      (identity) => identity.comment,
    );
    expect(comments).toEqual(["secret://deploy-ec", "secret://deploy-ed", "secret://key-admin"]);
  });

  it("a deactivated or unregistered consumer is served nothing", async () => {
    engine.deactivateAgent(CONSUMER);
    expect(await engine.listAgentSocketIdentities(caller(), null)).toEqual([]);
    expect(await engine.listAgentSocketIdentities(agentSocketCaller("ghost"), null)).toEqual([]);
  });

  it("a secret whose stored policy holds the block beside ssh_agent_socket is neither derived nor listed", async () => {
    for (const name of ["deploy-ed", "api-token"]) {
      storeInjectionPolicyBlob(engine, ids[name] as string, BOOTSTRAP_BESIDE_SOCKET);
    }
    const retained = retainDecryptedValues(engine);

    const listed = await engine.listAgentSocketIdentities(caller(), null);
    expect(retained).toHaveLength(1);
    expect(listed).toEqual([{ publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" }]);
    expect(secretUseRows(engine)).toHaveLength(0);
    expect(listingRows().map((row) => row.detail?.["count"])).toEqual([1]);
  });

  it("a secret whose stored policy holds an entry beside ssh_agent_socket is neither derived nor listed", async () => {
    for (const name of ["deploy-ed", "api-token"]) {
      storeInjectionPolicyBlob(engine, ids[name] as string, RENDER_BESIDE_SOCKET);
    }
    const retained = retainDecryptedValues(engine);

    const listed = await engine.listAgentSocketIdentities(caller(), null);
    expect(retained).toHaveLength(1);
    expect(listed).toEqual([{ publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" }]);
    expect(secretUseRows(engine)).toHaveLength(0);
    expect(listingRows().map((row) => row.detail?.["count"])).toEqual([1]);
  });

  it("a stored policy with both pq_key_exchange and ssh_agent_socket is not listed: bound to the host key that secret pins, nothing, its key not derived", async () => {
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, PQ_BESIDE_SOCKET);
    for (const name of ["deploy-ec", "api-token"]) {
      await engine.setInjectionPolicy(`secret://${name}`, {});
    }
    const retained = retainDecryptedValues(engine);

    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toEqual([]);
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine)).toHaveLength(0);
    expect(listingRows().map((row) => row.detail?.["count"])).toEqual([0]);
  });

  it("a listing skips a secret with a mark and ends nothing", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    await engine.rotateSecret(
      "secret://deploy-ed",
      new Uint8Array(Buffer.from(readFixture("ecdsa384_openssh"))),
    );
    const id = ids["deploy-ed"] as string;
    store().claimBootstrapMark(id, "claim-other", MARK_AT);
    const retained = retainDecryptedValues(engine);

    const listed = await engine.listAgentSocketIdentities(caller(), null);
    expect(listed).toEqual([{ publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" }]);
    expect(retained).toHaveLength(0);
    expect(store().getSecret(id)?.status).toBe(SecretStatus.ACTIVE);
    expect(store().readBootstrapMark(id)).toEqual({ claim: "claim-other", at: MARK_AT });
    expect(secretUseRows(engine)).toHaveLength(0);
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_REVOKE })).toHaveLength(0);
  });

  it("an expired key drops out without the lazy transition — the enumeration writes its one vault.read row and no other", async () => {
    store().updateSecret(ids["deploy-ed"] as string, { expires_at: Date.now() - 1000 });
    const before = nonReadAuditCount(engine);

    expect(await engine.listAgentSocketIdentities(caller(), null)).toEqual([
      { publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" },
    ]);
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE })).toHaveLength(0);
    expect(secretUseRows(engine)).toHaveLength(0);
    expect(nonReadAuditCount(engine)).toBe(before);
    expect(listingRows().map((row) => row.detail?.["count"])).toEqual([1]);
  });

  it("leaves no copy of a decrypted key behind the listing", async () => {
    const retained = retainDecryptedValues(engine);

    const copies = await copiesMadeDuring(retained, () =>
      engine.listAgentSocketIdentities(caller(), null),
    );

    expect(retained.length).toBe(3);
    expect(retained.every(allZero)).toBe(true);
    expect(copies.every(allZero)).toBe(true);
  });

  it("decrypts only the keys it may serve, each once per stored value, and wipes every buffer; a rotation re-derives", async () => {
    const retained = retainDecryptedValues(engine);

    await engine.listAgentSocketIdentities(caller(), null);
    expect(retained).toHaveLength(3);
    expect(retained.every(allZero)).toBe(true);

    await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A));
    await engine.listAgentSocketIdentities(caller(), null);
    expect(retained).toHaveLength(3);

    await engine.rotateSecret(
      "secret://deploy-ed",
      new Uint8Array(Buffer.from(readFixture("ecdsa384_openssh"))),
    );
    const after = await engine.listAgentSocketIdentities(caller(), null);
    expect(retained).toHaveLength(4);
    expect(retained.every(allZero)).toBe(true);
    expect(after.find((identity) => identity.comment === "secret://deploy-ed")).toEqual({
      publicKeyBlob: HOST_A,
      comment: "secret://deploy-ed",
    });
  });

  it("refuses a caller that is not an agent socket's INVALID_INPUT, and a sealed engine VAULT_LOCKED", async () => {
    await expectVaultError(
      () => engine.listAgentSocketIdentities(tokenlessStdioCaller("mcp"), null),
      ErrorCode.INVALID_INPUT,
    );
    await expectVaultError(
      () =>
        engine.listAgentSocketIdentities(
          { principal_type: "agent", principal_id: CONSUMER, interface: "rest" },
          null,
        ),
      ErrorCode.INVALID_INPUT,
    );
    await engine.lock();
    await expectVaultError(
      () => engine.listAgentSocketIdentities(caller(), null),
      ErrorCode.VAULT_LOCKED,
    );
  });

  it.each(CARRIES_TOKEN_ID)(
    "refuses $label that carries a token's id INVALID_INPUT, unaudited",
    async ({ caller: carrying }) => {
      const err = await expectVaultError(
        () => engine.listAgentSocketIdentities(carrying(), null),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe("listAgentSocketIdentities needs an agent socket's caller");
      expect(listingRows()).toHaveLength(0);
    },
  );
});

describe("listAgentSocketIdentities — the listing's vault.read row and its bucket", () => {
  const HOST_A_FINGERPRINT = "SHA256:bP78DfpGjDBVPrHoEx6Q+ZZrTMW6YdkiLJaMDLnQSvU";
  const HOST_C_FINGERPRINT = "SHA256:x0wqZripSfHc9nQIqNx1c05R9Fpe0qmpL2Vg/S8iAh8";
  const NAMES = ["deploy-ed", "deploy-ec", "api-token", "ec-optout", "rsa-other", CONSUMER];

  it("an unbound listing writes one row after the read — bound false, the count, the consumer's principal — naming no handle and no key", async () => {
    const before = nonReadAuditCount(engine);

    expect(await engine.listAgentSocketIdentities(caller(), null)).toHaveLength(2);

    expect(nonReadAuditCount(engine)).toBe(before);
    const rows = listingRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      event_type: AuditEventType.VAULT_READ,
      secret_id: null,
      principal_type: "agent",
      principal_id: CONSUMER,
      ip_address: null,
      success: true,
    });
    expect(rows[0]?.detail).toEqual({
      operation: LISTING,
      bound: false,
      count: 2,
      interface: "ssh_agent",
    });
    const serialized = JSON.stringify(rows[0]?.detail);
    for (const name of NAMES) expect(serialized.includes(name)).toBe(false);
    for (const blob of [ED_KEY, EC_KEY]) {
      expect(serialized.includes(blob.toString("base64"))).toBe(false);
    }
  });

  it("a bound listing records the bound host key's fingerprint; a host key no served secret pins writes count 0 with its own (the unpinned hop)", async () => {
    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toHaveLength(1);
    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_C))).toEqual([]);

    const rows = listingRows();
    expect(rows.map((row) => [row.success, row.principal_id, row.detail])).toEqual([
      [
        true,
        CONSUMER,
        {
          operation: LISTING,
          bound: true,
          count: 0,
          host_key_fingerprint: HOST_C_FINGERPRINT,
          interface: "ssh_agent",
        },
      ],
      [
        true,
        CONSUMER,
        {
          operation: LISTING,
          bound: true,
          count: 1,
          host_key_fingerprint: HOST_A_FINGERPRINT,
          interface: "ssh_agent",
        },
      ],
    ]);
    const serialized = JSON.stringify(rows.map((row) => row.detail));
    for (const name of [...NAMES, "github.test", "gitlab.test"]) {
      expect(serialized.includes(name)).toBe(false);
    }
    for (const blob of [HOST_A, HOST_C, ED_KEY]) {
      expect(serialized.includes(blob.toString("base64"))).toBe(false);
    }
  });

  it("a deactivated or unregistered consumer is listed nothing and writes a failed row naming it and the code, no key decrypted", async () => {
    const retained = retainDecryptedValues(engine);
    engine.deactivateAgent(CONSUMER);
    const before = nonReadAuditCount(engine);

    expect(await engine.listAgentSocketIdentities(caller(), null)).toEqual([]);
    expect(
      await engine.listAgentSocketIdentities(agentSocketCaller("ghost"), boundTo(HOST_A)),
    ).toEqual([]);

    expect(retained).toHaveLength(0);
    expect(nonReadAuditCount(engine)).toBe(before);
    expect(
      listingRows().map((row) => [
        row.success,
        row.secret_id,
        row.principal_type,
        row.principal_id,
        row.detail,
      ]),
    ).toEqual([
      [
        false,
        null,
        "agent",
        "ghost",
        {
          operation: LISTING,
          bound: true,
          host_key_fingerprint: HOST_A_FINGERPRINT,
          error: ErrorCode.AGENT_NOT_FOUND,
          interface: "ssh_agent",
        },
      ],
      [
        false,
        null,
        "agent",
        CONSUMER,
        {
          operation: LISTING,
          bound: false,
          error: ErrorCode.AGENT_INACTIVE,
          interface: "ssh_agent",
        },
      ],
    ]);
    const serialized = JSON.stringify(listingRows().map((row) => row.detail));
    for (const name of [...NAMES, "ghost"]) expect(serialized.includes(name)).toBe(false);
  });

  it("the 121st listing of one consumer inside a minute is refused RATE_LIMIT_EXCEEDED with no row, while a signature in the same minute is still served", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      for (let i = 0; i < RATE_LIMIT_USE_SECRET; i++) {
        await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A));
      }
      expect(listingRows()).toHaveLength(RATE_LIMIT_USE_SECRET);

      await expectVaultError(
        () => engine.listAgentSocketIdentities(caller(), boundTo(HOST_A)),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      expect(listingRows()).toHaveLength(RATE_LIMIT_USE_SECRET);
      await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
      expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.success)).toEqual([true]);
      expect(
        await engine.listAgentSocketIdentities(agentSocketCaller("other-bot"), null),
      ).toHaveLength(1);

      vi.setSystemTime(Date.now() + 60_000);
      expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toHaveLength(1);
      expect(listingRows().filter((row) => row.principal_id === CONSUMER)).toHaveLength(
        RATE_LIMIT_USE_SECRET + 1,
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("the bucket comes first: served, empty and refused listings draw on one consumer's bucket, and past it the refusal writes no row", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const served = Math.floor(RATE_LIMIT_USE_SECRET / 3);
      const refused = RATE_LIMIT_USE_SECRET - 2 * served;
      for (let i = 0; i < served; i++) {
        expect(await engine.listAgentSocketIdentities(caller(), null)).toHaveLength(2);
        expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_C))).toEqual([]);
      }
      engine.deactivateAgent(CONSUMER);
      for (let i = 0; i < refused; i++) {
        expect(await engine.listAgentSocketIdentities(caller(), null)).toEqual([]);
      }
      expect(listingRows().map((row) => row.success)).toEqual([
        ...Array<boolean>(refused).fill(false),
        ...Array<boolean>(2 * served).fill(true),
      ]);

      await expectVaultError(
        () => engine.listAgentSocketIdentities(caller(), null),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      expect(listingRows()).toHaveLength(RATE_LIMIT_USE_SECRET);
      expect(
        await engine.listAgentSocketIdentities(agentSocketCaller("other-bot"), null),
      ).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["a served listing", CONSUMER],
    ["an unregistered consumer's listing", "ghost"],
  ])(
    "%s throws the logger's error and returns nothing when its row cannot be written",
    async (_label, consumer) => {
      vi.spyOn(store(), "insertAuditEvent").mockImplementationOnce(() => {
        throw new Error("audit unavailable");
      });

      let answer: unknown;
      await expectUnwritten(async () => {
        answer = await engine.listAgentSocketIdentities(agentSocketCaller(consumer), null);
      });
      expect(answer).toBeUndefined();
      expect(listingRows()).toEqual([]);
    },
  );

  it("a store read that throws a plain Error answers INTERNAL_ERROR with the listing's fixed text and no row", async () => {
    vi.spyOn(store(), "getSecret").mockImplementationOnce(() => {
      throw new Error("store unavailable");
    });

    const err = await expectVaultError(
      () => engine.listAgentSocketIdentities(caller(), null),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).toBe("the listing failed unexpectedly");
    expect(listingRows()).toEqual([]);
  });

  it("an admin scoped to a project finds no listing row on the trail; an unscoped read finds it", async () => {
    await engine.listAgentSocketIdentities(caller(), null);

    const scoped = engine.queryAudit({}, { project: "web" });
    expect(scoped.length).toBeGreaterThan(0);
    expect(scoped.filter((row) => row.event_type === AuditEventType.VAULT_READ)).toEqual([]);
    expect(listingRows().map((row) => row.principal_id)).toEqual([CONSUMER]);
  });
});

describe("signForAgentSocket — a bound, allowlisted signature", () => {
  it("signs the userauth request with the granted key and writes one secret.use row naming the bound host", async () => {
    const request = signRequest(ED_KEY, boundTo(HOST_A));
    const signature = await engine.signForAgentSocket(caller(), request);

    const reader = new SshReader(signature);
    expect(reader.readCString()).toBe("ssh-ed25519");
    expect(
      verify(null, Buffer.from(request.data), ed25519PublicKey(ED_KEY), reader.readString()),
    ).toBe(true);
    const rows = secretUseRows(engine, ids["deploy-ed"]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      success: true,
      principal_type: "agent",
      principal_id: CONSUMER,
      ip_address: null,
    });
    expect(rows[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      host: "github.test",
      interface: "ssh_agent",
    });
  });

  it("records the port a [host]:port pin carries, and signs with the ECDSA key", async () => {
    const signature = await engine.signForAgentSocket(
      caller(),
      signRequest(EC_KEY, boundTo(HOST_B)),
    );

    expect(new SshReader(signature).readCString()).toBe("ecdsa-sha2-nistp256");
    expect(secretUseRows(engine, ids["deploy-ec"])[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ecdsa-sha2-nistp256",
      host: "gitlab.test",
      port: 2222,
      interface: "ssh_agent",
    });
  });

  it("lists and signs with a hybrid key, its row naming the key's type", async () => {
    await addSecret("deploy-hybrid", readFixture("mldsa44_ed25519_openssh"), {
      host_allowlist: ["github.test"],
      ssh_agent_socket: true,
    });

    expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toContainEqual({
      publicKeyBlob: HYBRID_KEY,
      comment: "secret://deploy-hybrid",
    });
    const request = signRequest(HYBRID_KEY, boundTo(HOST_A));
    const signature = new SshReader(await engine.signForAgentSocket(caller(), request));

    expect(signature.readCString()).toBe("ssh-mldsa44-ed25519");
    const key = new SshReader(HYBRID_KEY);
    key.readString();
    expect(
      verifyComposite(key.readString(), signature.readString(), Buffer.from(request.data)),
    ).toBe(true);
    expect(secretUseRows(engine, ids["deploy-hybrid"]).map((row) => row.detail)).toEqual([
      {
        context: "ssh_agent",
        key_type: "ssh-mldsa44-ed25519",
        host: "github.test",
        interface: "ssh_agent",
      },
    ]);
  });

  it("accepts the hostbound userauth method when its host key is the bound one", async () => {
    const data = buildUserauthRequest({
      sessionId: SESSION,
      user: "git",
      algorithm: "ssh-ed25519",
      publicKeyBlob: ED_KEY,
      hostKeyBlob: HOST_A,
    });
    await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A), { data }));
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.success)).toEqual([true]);
  });

  it("signs the userauth request a real Win32-OpenSSH 9.5p2 client sent in its captured, bound session", async () => {
    const contents = CAPTURED_SESSION_BIND.subarray(1 + 4 + "session-bind@openssh.com".length);
    const bind = parseSessionBind(contents);
    expect(bind).not.toBeNull();
    const { hostKeyBlob, sessionId, signature: hostSignature } = bind as NonNullable<typeof bind>;
    expect(hostKeyBlob).toEqual(fixturePublicBlob(CAPTURED_HOST_KEY_FIXTURE));
    expect(verifyHostKeySignature(hostKeyBlob, hostSignature, sessionId)).toBe(true);
    await engine.setConnectionConfig("secret://deploy-ed", {
      ssh: { known_hosts: [knownHost("captured.test", CAPTURED_HOST_KEY_FIXTURE)] },
    });
    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["captured.test"],
      ssh_agent_socket: true,
    });
    const keyBlob = fixturePublicBlob(CAPTURED_USER_KEY_FIXTURE);

    const signature = await engine.signForAgentSocket(caller(), {
      keyBlob,
      data: CAPTURED_SIGN_DATA,
      flags: CAPTURED_SIGN_FLAGS,
      binding: { hostKeyBlob, sessionId },
      forwarding: false,
    });

    const reader = new SshReader(signature);
    expect(reader.readCString()).toBe("ssh-ed25519");
    expect(verify(null, CAPTURED_SIGN_DATA, ed25519PublicKey(keyBlob), reader.readString())).toBe(
      true,
    );
    expect(secretUseRows(engine, ids["deploy-ed"])[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      host: "captured.test",
      interface: "ssh_agent",
    });
  });

  it("names a bracketed IPv6 pin's host unbracketed — the spelling the allowlist must carry and the row records", async () => {
    await engine.setConnectionConfig("secret://deploy-ed", {
      ssh: { known_hosts: [knownHost("[2001:db8::1]:2222", "ecdsa384_openssh")] },
    });
    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["[2001:db8::1]"],
      ssh_agent_socket: true,
    });
    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toBe("Host not in secret allowlist: 2001:db8::1");

    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["2001:db8::1"],
      ssh_agent_socket: true,
    });
    await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
    expect(secretUseRows(engine, ids["deploy-ed"])[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      host: "2001:db8::1",
      port: 2222,
      interface: "ssh_agent",
    });
  });

  it("wipes the decrypted key once the signature is made", async () => {
    const retained = retainDecryptedValues(engine);
    await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
    expect(retained.length).toBeGreaterThanOrEqual(1);
    expect(retained.every(allZero)).toBe(true);
  });

  it("leaves no copy of the decrypted key behind the signature", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    const retained = retainDecryptedValues(engine);

    const copies = await copiesMadeDuring(retained, () =>
      engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
    );

    expect(retained.length).toBe(1);
    expect(retained.every(allZero)).toBe(true);
    expect(copies.every(allZero)).toBe(true);
  });

  it("a request whose data changes during the decrypt signs what was judged", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    const request = signRequest(ED_KEY, boundTo(HOST_A));
    const judged = Buffer.from(request.data);
    const manager = internals(engine).secretManager;
    const decrypt = manager.getSecretValue.bind(manager);
    manager.getSecretValue = async (...args: Parameters<SecretManager["getSecretValue"]>) => {
      const value = await decrypt(...args);
      request.data.fill(0x41);
      return value;
    };

    const signature = await engine.signForAgentSocket(caller(), request);

    const reader = new SshReader(signature);
    expect(reader.readCString()).toBe("ssh-ed25519");
    expect(verify(null, judged, ed25519PublicKey(ED_KEY), reader.readString())).toBe(true);
  });

  it("a binding's host key is read once, for the session check and the host alike", async () => {
    const data = buildUserauthRequest({
      sessionId: SESSION,
      user: "git",
      algorithm: "ssh-ed25519",
      publicKeyBlob: ED_KEY,
      hostKeyBlob: HOST_A,
    });
    let reads = 0;
    const binding = Object.defineProperty({ sessionId: SESSION }, "hostKeyBlob", {
      enumerable: true,
      get: () => {
        reads += 1;
        return HOST_A;
      },
    }) as AgentBinding;

    await engine.signForAgentSocket(caller(), signRequest(ED_KEY, binding, { data }));

    expect(reads).toBe(1);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.success)).toEqual([true]);
  });

  it("a seal between the decrypt and the sign refuses VAULT_LOCKED: no signature, the key wiped, the seal's one row, no slide", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    const retained = retainDecryptedValues(engine);
    const manager = internals(engine).secretManager;
    const decrypt = manager.getSecretValue.bind(manager);
    manager.getSecretValue = async (...args: Parameters<SecretManager["getSecretValue"]>) => {
      const value = await decrypt(...args);
      await engine.lock();
      return value;
    };
    const slide = vi.spyOn(internals<{ touchSession: () => void }>(engine), "touchSession");

    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.VAULT_LOCKED,
    );
    expect(retained).toHaveLength(1);
    expect(retained.every(allZero)).toBe(true);
    expect(slide).toHaveBeenCalledTimes(0);
    await engine.unlock("password");
    expect(
      secretUseRows(engine, ids["deploy-ed"]).map((row) => [row.success, row.detail]),
    ).toStrictEqual([
      [
        false,
        {
          context: "ssh_agent",
          key_type: "ssh-ed25519",
          error: ErrorCode.VAULT_LOCKED,
          interface: "ssh_agent",
        },
      ],
    ]);
  });
});

describe("signForAgentSocket — the binding refusals, after the grant, the status and the opt-in", () => {
  it.each([
    ["unbound", null, {}],
    ["forwarding", null, { forwarding: true }],
    ["session_mismatch", boundTo(HOST_A, Buffer.alloc(32, 0x11)), {}],
    ["host_unpinned", boundTo(HOST_C), {}],
  ] as const)(
    "%s: SSH_AGENT_UNBOUND with the reason, a failed row naming no host, the key never handed to a signer",
    async (reason, binding, overrides) => {
      const retained = retainDecryptedValues(engine);
      const err = await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, binding, overrides)),
        ErrorCode.SSH_AGENT_UNBOUND,
      );
      expect(err.details).toEqual({ reason });
      expect(retained.length).toBeGreaterThan(0);
      expect(retained.every(allZero)).toBe(true);
      const rows = secretUseRows(engine, ids["deploy-ed"]);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ success: false, principal_id: CONSUMER });
      expect(rows[0]?.detail).toEqual({
        context: "ssh_agent",
        key_type: "ssh-ed25519",
        reason,
        error: ErrorCode.SSH_AGENT_UNBOUND,
        interface: "ssh_agent",
      });
    },
  );

  it.each([
    ["random bytes", "not_userauth", Buffer.from("not a userauth request")],
    [
      "another key's request",
      "session_mismatch",
      buildUserauthRequest({
        sessionId: SESSION,
        user: "git",
        algorithm: "ecdsa-sha2-nistp256",
        publicKeyBlob: EC_KEY,
      }),
    ],
    [
      "an SSHSIG preamble",
      "not_userauth",
      Buffer.concat([Buffer.from("SSHSIG"), Buffer.alloc(32, 0x5a)]),
    ],
    [
      "a hostbound request naming another host key",
      "session_mismatch",
      buildUserauthRequest({
        sessionId: SESSION,
        user: "git",
        algorithm: "ssh-ed25519",
        publicKeyBlob: ED_KEY,
        hostKeyBlob: HOST_B,
      }),
    ],
  ])("data that is %s is refused %s", async (_label, reason, data) => {
    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A), { data })),
      ErrorCode.SSH_AGENT_UNBOUND,
    );
    expect(err.details).toEqual({ reason });
  });

  it("a pinned host outside host_allowlist is HOST_NOT_ALLOWED, naming the host as the pin spells it", async () => {
    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["elsewhere.test"],
      ssh_agent_socket: true,
    });

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toBe("Host not in secret allowlist: github.test");
    expect(secretUseRows(engine, ids["deploy-ed"])[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      host: "github.test",
      error: ErrorCode.HOST_NOT_ALLOWED,
      interface: "ssh_agent",
    });
  });

  it("a host key pinned for two hosts signs when one of them is allowlisted, recording that one", async () => {
    await engine.setConnectionConfig("secret://deploy-ed", {
      ssh: { known_hosts: [knownHost("mirror.test,github.test", "ecdsa384_openssh")] },
    });
    await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
    expect(secretUseRows(engine, ids["deploy-ed"])[0]).toMatchObject({
      success: true,
      detail: { host: "github.test" },
    });
  });
});

describe("signForAgentSocket — the secret refusals, in use_secret's order", () => {
  it("a key no secret holds is SECRET_NOT_FOUND with a row that has no secret id and carries the fingerprint", async () => {
    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(UNKNOWN_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(err.message).toBe("Secret not found");
    const rows = secretUseRows(engine);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, secret_id: null, principal_id: CONSUMER });
    expect(rows[0]?.detail).toEqual({
      context: "ssh_agent",
      key_fingerprint: "SHA256:PGqy9HboxVdR2ZmHzKjzZGO89j/0Y276AqDV/8sysIs",
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "ssh_agent",
    });
  });

  it("a key never opted in is never decrypted and reads as unknown", async () => {
    const retained = retainDecryptedValues(engine);
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(OPTOUT_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(retained).toHaveLength(3);
    expect(secretUseRows(engine, ids["ec-optout"])).toHaveLength(0);
  });

  it("another consumer's key: unknown until its own socket derived it, then the concealed refusal with the real id", async () => {
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(OTHER_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(secretUseRows(engine, ids["rsa-other"])).toHaveLength(0);
    expect(secretUseRows(engine)[0]?.detail).toMatchObject({
      key_fingerprint: "SHA256:poiwVN6oYcPs3mDK0YP6qDeI3B6dQBdlEbg4G87OE5Y",
    });

    await engine.listAgentSocketIdentities(agentSocketCaller("other-bot"), null);
    const terminate = vi.spyOn(registryOf(engine), "terminate");
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(OTHER_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(secretUseRows(engine, ids["rsa-other"])[0]?.detail).toEqual({
      handle: "secret://rsa-other",
      context: "ssh_agent",
      key_type: "ssh-rsa",
      required_permission: "use",
      error: ErrorCode.ACCESS_DENIED,
      interface: "ssh_agent",
    });
    expect(terminate).toHaveBeenCalledWith(ids["rsa-other"], "use_denied", expect.anything());
  });

  it("a consumer holding read but not use is told ACCESS_DENIED", async () => {
    await engine.listAgentSocketIdentities(agentSocketCaller("other-bot"), null);
    engine.grantPolicy(
      {
        secretId: ids["rsa-other"] as string,
        principalType: "agent",
        principalId: CONSUMER,
        permissions: ["read"],
      },
      "test-admin",
    );
    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(OTHER_KEY, boundTo(HOST_A))),
      ErrorCode.ACCESS_DENIED,
    );
    expect(err.message).toBe("Access denied: Principal lacks 'use' permission on this secret");
  });

  it("a served key whose opt-in is withdrawn is ACCESS_DENIED naming the remedy, ahead of the binding", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    await engine.setInjectionPolicy("secret://deploy-ed", { host_allowlist: ["github.test"] });

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, null)),
      ErrorCode.ACCESS_DENIED,
    );
    expect(err.message).toBe(
      "Access denied: the secret is not enabled for the agent socket (harpoc secret allow --ssh-agent-socket)",
    );
    expect(secretUseRows(engine, ids["deploy-ed"])[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      required_policy: "ssh_agent_socket",
      error: ErrorCode.ACCESS_DENIED,
      interface: "ssh_agent",
    });
  });

  it("a served key whose stored policy gains the block is SSH_BOOTSTRAP_NOT_ALLOWED ahead of the opt-in and the binding", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, BOOTSTRAP_BESIDE_SOCKET);
    const retained = retainDecryptedValues(engine);

    for (const binding of [boundTo(HOST_A), null]) {
      const err = await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, binding)),
        ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
      );
      expect(err.message).toBe(
        "Use refused: the secret holds an ssh bootstrap block and serves the ssh bootstrap alone",
      );
    }
    expect(retained).toHaveLength(0);
    const expected = {
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      error: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
      interface: "ssh_agent",
    };
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      expected,
      expected,
    ]);
  });

  it("a derived key whose stored policy holds the block beside ssh_agent_socket: false is SSH_BOOTSTRAP_NOT_ALLOWED, not the opt-in's ACCESS_DENIED", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(
      engine,
      ids["deploy-ed"] as string,
      injectionPolicyInputSchema.parse({ host_allowlist: ["github.test"], ssh_bootstrap: BLOCK }),
    );
    const retained = retainDecryptedValues(engine);

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    );
    expect(err.message).toBe(
      "Use refused: the secret holds an ssh bootstrap block and serves the ssh bootstrap alone",
    );
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      {
        context: "ssh_agent",
        key_type: "ssh-ed25519",
        error: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
        interface: "ssh_agent",
      },
    ]);
  });

  it("a revoked derived key whose stored policy holds the block is SECRET_REVOKED: the status ahead of the block", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, BOOTSTRAP_BESIDE_SOCKET);
    await engine.revokeSecret("secret://deploy-ed");
    const retained = retainDecryptedValues(engine);

    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_REVOKED,
    );
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      {
        handle: "secret://deploy-ed",
        context: "ssh_agent",
        key_type: "ssh-ed25519",
        error: ErrorCode.SECRET_REVOKED,
        interface: "ssh_agent",
      },
    ]);
  });

  it("a derived key whose policy gains an entry is RENDER_ONLY_KEY, not the opt-in's ACCESS_DENIED", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["github.test"],
      render: { entries: [GITHUB_ENTRY], approvals: [] },
    });
    const retained = retainDecryptedValues(engine);

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.RENDER_ONLY_KEY,
    );
    expect(err.message).toBe(RENDER_ONLY);
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      RENDER_ONLY_ROW,
    ]);
  });

  it("a served key whose stored policy holds an entry beside ssh_agent_socket: true is refused ahead of the opt-in and the binding", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, RENDER_BESIDE_SOCKET);
    const retained = retainDecryptedValues(engine);

    for (const binding of [boundTo(HOST_A), null]) {
      const err = await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, binding)),
        ErrorCode.RENDER_ONLY_KEY,
      );
      expect(err.message).toBe(RENDER_ONLY);
    }
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      RENDER_ONLY_ROW,
      RENDER_ONLY_ROW,
    ]);
  });

  it("a derived key whose stored policy holds a block beside an entry is RENDER_ONLY_KEY: the entry's refusal ahead of the block's", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(
      engine,
      ids["deploy-ed"] as string,
      injectionPolicyInputSchema.parse({
        host_allowlist: ["github.test"],
        ssh_agent_socket: true,
        ssh_bootstrap: BLOCK,
        render: { entries: [GITHUB_ENTRY], approvals: [] },
      }),
    );
    const retained = retainDecryptedValues(engine);

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.RENDER_ONLY_KEY,
    );
    expect(err.message).toBe(RENDER_ONLY);
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      RENDER_ONLY_ROW,
    ]);
  });

  it("a stored policy with both pq_key_exchange and ssh_agent_socket is not signed for: a served key is PQ_KEY_EXCHANGE_REQUIRED ahead of the binding, one failed row a request", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, PQ_BESIDE_SOCKET);
    const retained = retainDecryptedValues(engine);

    const row = {
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      interface: "ssh_agent",
      pq_key_exchange: true,
    };
    const expected: unknown[] = [];
    for (const binding of [boundTo(HOST_A), null]) {
      const err = await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, binding)),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );
      expect(err.message).toBe(
        "A post-quantum key exchange is required, which this context or a connection without TLS cannot give",
      );
      expected.push(row);
      expect(secretUseRows(engine, ids["deploy-ed"]).map((used) => used.detail)).toEqual(expected);
    }
    expect(secretUseRows(engine).map((used) => used.success)).toEqual([false, false]);
    expect(retained).toHaveLength(0);
  });

  it("a derived key whose policy holds pq_key_exchange without the opt-in keeps the opt-in's ACCESS_DENIED", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    await engine.setInjectionPolicy("secret://deploy-ed", {
      host_allowlist: ["github.test"],
      pq_key_exchange: true,
    });

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.ACCESS_DENIED,
    );
    expect(err.message).toBe(
      "Access denied: the secret is not enabled for the agent socket (harpoc secret allow --ssh-agent-socket)",
    );
    expect(secretUseRows(engine, ids["deploy-ed"]).map((used) => used.detail)).toEqual([
      {
        context: "ssh_agent",
        key_type: "ssh-ed25519",
        required_policy: "ssh_agent_socket",
        error: ErrorCode.ACCESS_DENIED,
        interface: "ssh_agent",
        pq_key_exchange: true,
      },
    ]);
  });

  it("a fault behind the read of a policy that holds pq_key_exchange leaves the net's one row with the flag", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, PQ_BESIDE_SOCKET);
    const live = store();
    const read = live.readBootstrapMark.bind(live);
    // The listing step reads the mark of each key first; the signature's own read of this one throws.
    let reads = 0;
    vi.spyOn(live, "readBootstrapMark").mockImplementation((secretId) => {
      if (secretId === ids["deploy-ed"] && ++reads === 2) throw new Error("boom");
      return read(secretId);
    });

    try {
      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
        ErrorCode.INTERNAL_ERROR,
      );
    } finally {
      vi.mocked(live.readBootstrapMark).mockRestore();
    }

    expect(secretUseRows(engine, ids["deploy-ed"]).map((used) => used.detail)).toEqual([
      {
        context: "ssh_agent",
        key_type: "ssh-ed25519",
        error: ErrorCode.INTERNAL_ERROR,
        interface: "ssh_agent",
        pq_key_exchange: true,
      },
    ]);
  });

  it("a revoked derived key whose stored policy holds an entry is SECRET_REVOKED: the status ahead of the entry", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, RENDER_BESIDE_SOCKET);
    await engine.revokeSecret("secret://deploy-ed");
    const retained = retainDecryptedValues(engine);

    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_REVOKED,
    );
    expect(retained).toHaveLength(0);
    expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.detail)).toEqual([
      {
        handle: "secret://deploy-ed",
        context: "ssh_agent",
        key_type: "ssh-ed25519",
        error: ErrorCode.SECRET_REVOKED,
        interface: "ssh_agent",
      },
    ]);
  });

  it("a mark ends a served key at its signature", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    const id = ids["deploy-ed"] as string;
    store().claimBootstrapMark(id, "claim-other", MARK_AT);
    const retained = retainDecryptedValues(engine);

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
    );
    expect(err.message).toBe(
      "SSH bootstrap unconfirmed: a bootstrap of this secret has no confirmed outcome, so the secret was ended; a key and a sudoers drop-in may be installed on the host",
    );
    expect(retained).toHaveLength(0);
    const rows = secretUseRows(engine, id);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, principal_id: CONSUMER });
    expect(rows[0]?.detail).toEqual({
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
      secret_ended: true,
      mark_at: MARK_AT,
      interface: "ssh_agent",
    });
    const revokes = engine.queryAudit({ eventType: AuditEventType.SECRET_REVOKE, secretId: id });
    expect(revokes).toHaveLength(1);
    expect(revokes[0]).toMatchObject({ success: true, principal_id: CONSUMER });
    expect(revokes[0]?.detail).toEqual({
      handle: "secret://deploy-ed",
      reason: "ssh_bootstrap",
      interface: "ssh_agent",
    });
    expect(store().getSecret(id)?.status).toBe(SecretStatus.REVOKED);
    expect(store().readBootstrapMark(id)).toBeUndefined();
  });

  const FAULT_ROW = {
    context: "ssh_agent",
    key_type: "ssh-ed25519",
    error: ErrorCode.VAULT_CORRUPTED,
    interface: "ssh_agent",
  };
  const signRows = (): unknown[] =>
    secretUseRows(engine).map((row) => [row.success, row.secret_id, row.principal_id, row.detail]);

  it("a stored policy that stops parsing behind the signature's own listing step is VAULT_CORRUPTED after one failed row, nothing decrypted", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    const id = ids["deploy-ed"] as string;
    const seams = internals<{
      agentSocketKeys: (...args: unknown[]) => Promise<unknown>;
    }>(engine);
    const listed = seams.agentSocketKeys.bind(engine);
    vi.spyOn(seams, "agentSocketKeys").mockImplementation(async (...args) => {
      const keys = await listed(...args);
      storeInjectionPolicyBlob(engine, id, null, { raw: "not json" });
      return keys;
    });
    const retained = retainDecryptedValues(engine);

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.VAULT_CORRUPTED,
    );

    expect(err.message).toBe(`Vault corrupted: injection policy for secret ${id} is not JSON`);
    expect(retained).toHaveLength(0);
    expect(signRows()).toStrictEqual([[false, id, CONSUMER, FAULT_ROW]]);
  });

  it("a stored connection config that does not parse, read for the bound host behind the listing, is VAULT_CORRUPTED after one failed row, nothing decrypted", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    const id = ids["deploy-ed"] as string;
    storeConfigBlob(engine, "connection", id, "not json");
    const retained = retainDecryptedValues(engine);

    const err = await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.VAULT_CORRUPTED,
    );

    expect(err.message).toBe(`Vault corrupted: Connection config for secret ${id} is not JSON`);
    expect(retained).toHaveLength(0);
    expect(signRows()).toStrictEqual([[false, id, CONSUMER, FAULT_ROW]]);
  });

  it("a served key that expired is SECRET_EXPIRED ahead of the opt-in and the binding, with the lazy transition's row", async () => {
    await engine.listAgentSocketIdentities(caller(), null);
    await engine.setInjectionPolicy("secret://deploy-ed", { host_allowlist: ["github.test"] });
    store().updateSecret(ids["deploy-ed"] as string, { expires_at: Date.now() - 1000 });
    const terminate = vi.spyOn(registryOf(engine), "terminate");

    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, null)),
      ErrorCode.SECRET_EXPIRED,
    );
    expect(secretUseRows(engine, ids["deploy-ed"])[0]?.detail).toEqual({
      handle: "secret://deploy-ed",
      context: "ssh_agent",
      key_type: "ssh-ed25519",
      error: ErrorCode.SECRET_EXPIRED,
      interface: "ssh_agent",
    });
    expect(
      engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE, secretId: ids["deploy-ed"] }),
    ).toHaveLength(1);
    expect(terminate).toHaveBeenCalledWith(ids["deploy-ed"], "secret_unusable", expect.anything());
  });

  it("a deactivated consumer is AGENT_INACTIVE, an unregistered one AGENT_NOT_FOUND — each a row with the fingerprint and no secret", async () => {
    engine.deactivateAgent(CONSUMER);
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.AGENT_INACTIVE,
    );
    await expectVaultError(
      () =>
        engine.signForAgentSocket(agentSocketCaller("ghost"), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.AGENT_NOT_FOUND,
    );
    const rows = secretUseRows(engine);
    expect(rows.map((row) => [row.secret_id, row.principal_id, row.detail?.["error"]])).toEqual([
      [null, "ghost", ErrorCode.AGENT_NOT_FOUND],
      [null, CONSUMER, ErrorCode.AGENT_INACTIVE],
    ]);
    expect(rows[1]?.detail).toEqual({
      context: "ssh_agent",
      key_fingerprint: "SHA256:vKqyAVTrbMF3MHOKboGKqIW51KxwLjApBtP/N48OLeo",
      error: ErrorCode.AGENT_INACTIVE,
      interface: "ssh_agent",
    });
  });

  it("refuses a caller that is not an agent socket's INVALID_INPUT, unaudited, and a sealed engine VAULT_LOCKED", async () => {
    await expectVaultError(
      () =>
        engine.signForAgentSocket(
          tokenlessStdioCaller("mcp"),
          signRequest(ED_KEY, boundTo(HOST_A)),
        ),
      ErrorCode.INVALID_INPUT,
    );
    expect(secretUseRows(engine)).toHaveLength(0);
    await engine.lock();
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
      ErrorCode.VAULT_LOCKED,
    );
  });

  it.each(CARRIES_TOKEN_ID)(
    "refuses $label that carries a token's id INVALID_INPUT, unaudited",
    async ({ caller: carrying }) => {
      const err = await expectVaultError(
        () => engine.signForAgentSocket(carrying(), signRequest(ED_KEY, boundTo(HOST_A))),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe("signForAgentSocket needs an agent socket's caller");
      expect(secretUseRows(engine)).toHaveLength(0);
    },
  );
});

describe("a secret whose own stored data is faulty is left out of the agent socket's step", () => {
  const FAULTY = "faulty";
  const FAULTY_HANDLE = `secret://${FAULTY}`;
  const FAULTY_KEY = fixturePublicBlob("ecdsa521_openssh");
  const ZERO_TAG = Buffer.alloc(16);
  const HEALTHY = { publicKeyBlob: ED_KEY, comment: "secret://deploy-ed" };
  const faultyId = (): string => ids[FAULTY] as string;

  /** Write `columns` into the secret's row of `table`, past every door of the engine. */
  function overwrite(
    table: "secrets" | "injection_policies" | "connection_configs",
    id: string,
    columns: Record<string, Buffer | string>,
  ): void {
    const assignments = Object.keys(columns).map((column) => `${column} = ?`);
    store()
      .db.prepare(
        `UPDATE ${table} SET ${assignments.join(", ")} WHERE ${table === "secrets" ? "id" : "secret_id"} = ?`,
      )
      .run(...Object.values(columns), id);
  }

  function storeName(id: string, name: string): void {
    const enc = encryptName(liveKeys(engine)[0] as Uint8Array, name, id);
    overwrite("secrets", id, {
      name_encrypted: Buffer.from(enc.ciphertext),
      name_iv: Buffer.from(enc.iv),
      name_tag: Buffer.from(enc.tag),
    });
  }

  interface StoredFault {
    fault: string;
    code: ErrorCode;
    part: Record<string, string>;
    spoil: (id: string) => void;
  }
  const POLICY = { config: "injection" };
  const CONNECTION = { config: "connection" };
  const NAME = { config: "name" };
  const VALUE = { action: "get_value" };
  const FAULTS: StoredFault[] = [
    {
      fault: "an undecryptable policy",
      code: ErrorCode.ENCRYPTION_ERROR,
      part: POLICY,
      spoil: (id) => overwrite("injection_policies", id, { policy_tag: ZERO_TAG }),
    },
    {
      fault: "a policy with a short IV",
      code: ErrorCode.ENCRYPTION_ERROR,
      part: POLICY,
      spoil: (id) => overwrite("injection_policies", id, { policy_iv: Buffer.alloc(3) }),
    },
    {
      fault: "a policy that is no JSON",
      code: ErrorCode.VAULT_CORRUPTED,
      part: POLICY,
      spoil: (id) => void storeInjectionPolicyBlob(engine, id, null, { raw: "not json" }),
    },
    {
      fault: "a policy without its fields",
      code: ErrorCode.VAULT_CORRUPTED,
      part: POLICY,
      spoil: (id) => void storeInjectionPolicyBlob(engine, id, {}),
    },
    {
      fault: "an undecryptable connection config",
      code: ErrorCode.ENCRYPTION_ERROR,
      part: CONNECTION,
      spoil: (id) => overwrite("connection_configs", id, { config_tag: ZERO_TAG }),
    },
    {
      fault: "a connection config that is no JSON",
      code: ErrorCode.VAULT_CORRUPTED,
      part: CONNECTION,
      spoil: (id) => storeConfigBlob(engine, "connection", id, "not json"),
    },
    {
      fault: "an undecryptable name",
      code: ErrorCode.ENCRYPTION_ERROR,
      part: NAME,
      spoil: (id) => overwrite("secrets", id, { name_tag: ZERO_TAG }),
    },
    {
      fault: "a name that decrypts to no name",
      code: ErrorCode.INVALID_SECRET_NAME,
      part: NAME,
      spoil: (id) => storeName(id, "no name!"),
    },
    {
      fault: "a name of 300 characters",
      code: ErrorCode.INVALID_SECRET_NAME,
      part: NAME,
      spoil: (id) => storeName(id, "k".repeat(300)),
    },
    {
      fault: "a project that is no name",
      code: ErrorCode.INVALID_PROJECT_NAME,
      part: NAME,
      spoil: (id) => overwrite("secrets", id, { project: "no project!" }),
    },
    {
      fault: "an undecryptable value",
      code: ErrorCode.ENCRYPTION_ERROR,
      part: VALUE,
      spoil: (id) => overwrite("secrets", id, { ct_tag: ZERO_TAG }),
    },
    {
      fault: "a value under an undecryptable key",
      code: ErrorCode.ENCRYPTION_ERROR,
      part: VALUE,
      spoil: (id) => overwrite("secrets", id, { dek_tag: ZERO_TAG }),
    },
  ];

  const failedReads = (): unknown[] =>
    engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((row) => !row.success)
      .map((row) => [row.secret_id, row.principal_type, row.principal_id, row.detail]);
  const leftOutRow = (id: string, { part, code }: Pick<StoredFault, "part" | "code">): unknown => [
    id,
    "agent",
    CONSUMER,
    { ...part, error: code, interface: "ssh_agent" },
  ];
  const useRows = (): unknown[] =>
    secretUseRows(engine).map((row) => [row.secret_id, row.success, row.detail]);
  const sign = (keyBlob: Buffer): Promise<Buffer> =>
    engine.signForAgentSocket(caller(), signRequest(keyBlob, boundTo(HOST_A)));

  beforeEach(async () => {
    await addSecret(FAULTY, readFixture("ecdsa521_openssh"), {
      host_allowlist: ["github.test"],
      ssh_agent_socket: true,
    });
  });

  it.each(FAULTS)(
    "$fault: a bound listing answers the healthy key and leaves one failed secret.read row on the faulty secret",
    async ({ code, part, spoil }) => {
      spoil(faultyId());

      expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toEqual([HEALTHY]);

      expect(failedReads()).toStrictEqual([leftOutRow(faultyId(), { part, code })]);
      expect(listingRows().map((row) => [row.success, row.detail?.["count"]])).toEqual([[true, 1]]);
      expect(secretUseRows(engine)).toHaveLength(0);
    },
  );

  // A signature reads the connection config of the key it signs with alone.
  it.each(FAULTS.filter(({ part }) => part !== CONNECTION))(
    "$fault: the healthy key signs, and its listing step writes no row for the secret it leaves out",
    async ({ spoil }) => {
      spoil(faultyId());

      await sign(ED_KEY);

      expect(secretUseRows(engine).map((row) => [row.secret_id, row.success])).toEqual([
        [ids["deploy-ed"], true],
      ]);
      expect(failedReads()).toEqual([]);
      expect(listingRows()).toEqual([]);
    },
  );

  it.each(FAULTS)(
    "$fault: a signature asked of that secret, listed while it was sound, is refused with one failed secret.use row on it, nothing decrypted",
    async ({ code, part, spoil }) => {
      expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toEqual([
        HEALTHY,
        { publicKeyBlob: FAULTY_KEY, comment: FAULTY_HANDLE },
      ]);
      spoil(faultyId());
      const retained = retainDecryptedValues(engine);

      await expectVaultError(() => sign(FAULTY_KEY), code);

      expect(useRows()).toStrictEqual([
        [
          faultyId(),
          false,
          {
            ...(part === VALUE ? { handle: FAULTY_HANDLE } : {}),
            context: "ssh_agent",
            key_type: "ecdsa-sha2-nistp521",
            error: code,
            interface: "ssh_agent",
          },
        ],
      ]);
      expect(retained).toHaveLength(0);
      expect(failedReads()).toEqual([]);
    },
  );

  it.each(FAULTS.filter(({ part }) => part !== CONNECTION))(
    "$fault, its key not derived since the unlock: a signature asked of it is SECRET_NOT_FOUND, its row the key's fingerprint",
    async ({ spoil }) => {
      spoil(faultyId());

      await expectVaultError(() => sign(FAULTY_KEY), ErrorCode.SECRET_NOT_FOUND);

      expect(useRows()).toStrictEqual([
        [
          null,
          false,
          {
            context: "ssh_agent",
            key_fingerprint: sshKeyFingerprint(FAULTY_KEY),
            error: ErrorCode.SECRET_NOT_FOUND,
            interface: "ssh_agent",
          },
        ],
      ]);
      expect(failedReads()).toEqual([]);
    },
  );

  it("two faulty secrets leave a row each and the third key is served", async () => {
    storeInjectionPolicyBlob(engine, ids["deploy-ed"] as string, null, { raw: "not json" });
    storeName(faultyId(), "no name!");

    expect(await engine.listAgentSocketIdentities(caller(), null)).toEqual([
      { publicKeyBlob: EC_KEY, comment: "secret://deploy-ec" },
    ]);

    const rows = failedReads();
    expect(rows).toHaveLength(2);
    expect(rows).toContainEqual(
      leftOutRow(ids["deploy-ed"] as string, { part: POLICY, code: ErrorCode.VAULT_CORRUPTED }),
    );
    expect(rows).toContainEqual(
      leftOutRow(faultyId(), { part: NAME, code: ErrorCode.INVALID_SECRET_NAME }),
    );
  });

  it("a failed row that cannot be written withholds the listing's answer", async () => {
    storeInjectionPolicyBlob(engine, faultyId(), null, { raw: "not json" });
    vi.spyOn(store(), "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("audit unavailable");
    });

    await expectUnwritten(() => engine.listAgentSocketIdentities(caller(), null));

    expect(failedReads()).toEqual([]);
    expect(listingRows()).toEqual([]);
  });

  it("a failed row on a faulty connection config that cannot be written withholds a bound listing's answer", async () => {
    storeConfigBlob(engine, "connection", faultyId(), "not json");
    const insert = vi.spyOn(store(), "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("audit unavailable");
    });

    await expectUnwritten(() => engine.listAgentSocketIdentities(caller(), boundTo(HOST_A)));

    expect(insert.mock.calls.map(([row]) => [row.event_type, row.secret_id])).toEqual([
      [AuditEventType.SECRET_READ, faultyId()],
    ]);
    expect(failedReads()).toEqual([]);
    expect(listingRows()).toEqual([]);
  });

  it("a lock during the step's first decrypt answers VAULT_LOCKED: the step reads no further secret under the wiped keys", async () => {
    const reads = vi.spyOn(store(), "getInjectionPolicy");
    let readsAtLock = -1;
    wipeDuring(internals(engine).secretManager, "findByHandle", async () => {
      await engine.lock();
      readsAtLock = reads.mock.calls.length;
    });

    await expectVaultError(() => sign(ED_KEY), ErrorCode.VAULT_LOCKED);

    expect(readsAtLock).toBeGreaterThan(0);
    expect(readsAtLock).toBeLessThan(5);
    expect(reads).toHaveBeenCalledTimes(readsAtLock);
  });

  it.each([
    { call: "a listing", run: () => engine.listAgentSocketIdentities(caller(), null) },
    { call: "a signature by the healthy key", run: () => sign(ED_KEY) },
  ])(
    "$call fails SECRET_NOT_FOUND, with no row, where a secret's name no longer finds it",
    async ({ run }) => {
      store().updateSecret(faultyId(), { name_hmac: "00".repeat(32) });

      await expectVaultError(run, ErrorCode.SECRET_NOT_FOUND);

      expect(failedReads()).toEqual([]);
      expect(secretUseRows(engine)).toHaveLength(0);
      expect(listingRows()).toEqual([]);
    },
  );

  it.each([
    { call: "a listing", run: () => engine.listAgentSocketIdentities(caller(), null), rows: 0 },
    { call: "a signature by the healthy key", run: () => sign(ED_KEY), rows: 1 },
  ])(
    "$call fails INTERNAL_ERROR where the read of a policy throws what is no fault of its text",
    async ({ run, rows }) => {
      vi.spyOn(store(), "getInjectionPolicy").mockImplementationOnce(() => {
        throw new Error("store unavailable");
      });

      await expectVaultError(run, ErrorCode.INTERNAL_ERROR);

      expect(failedReads()).toEqual([]);
      expect(secretUseRows(engine).map((row) => row.detail?.["error"])).toEqual(
        Array<string>(rows).fill(ErrorCode.INTERNAL_ERROR),
      );
      expect(listingRows()).toEqual([]);
    },
  );

  it("a bound listing fails INTERNAL_ERROR where the read of a connection config throws what is no fault of its text", async () => {
    vi.spyOn(store(), "getConnectionConfig").mockImplementationOnce(() => {
      throw new Error("store unavailable");
    });

    await expectVaultError(
      () => engine.listAgentSocketIdentities(caller(), boundTo(HOST_A)),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(failedReads()).toEqual([]);
    expect(listingRows()).toEqual([]);
  });

  it("a fault of another secret that a name has come to find is not the listed secret's: the listing fails with it, no row", async () => {
    await engine.createSecret({
      name: "successor",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from(NOT_A_KEY)),
    });
    const successor = await engine.resolveSecretId("secret://successor");
    const nameIndex = store().getSecret(faultyId())?.name_hmac as string;
    store().updateSecret(faultyId(), { name_hmac: "00".repeat(32) });
    store().updateSecret(successor, { name_hmac: nameIndex, ct_tag: new Uint8Array(16) });

    await expectVaultError(
      () => engine.listAgentSocketIdentities(caller(), null),
      ErrorCode.ENCRYPTION_ERROR,
    );

    expect(failedReads()).toEqual([]);
    expect(listingRows()).toEqual([]);
  });
});

describe("the agent socket's session slide and signature budget", () => {
  it("only a signature slides the session: listings and refused signs keep no session alive", async () => {
    const slide = vi.spyOn(internals<{ touchSession: () => void }>(engine), "touchSession");

    await engine.listAgentSocketIdentities(caller(), null);
    await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A));
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, null)),
      ErrorCode.SSH_AGENT_UNBOUND,
    );
    await expectVaultError(
      () => engine.signForAgentSocket(caller(), signRequest(UNKNOWN_KEY, boundTo(HOST_A))),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(slide).toHaveBeenCalledTimes(0);

    await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
    expect(slide).toHaveBeenCalledTimes(1);
  });

  it("limits each key to use_secret's budget a minute across its consumers, counted after the grant; the next request is RATE_LIMIT_EXCEEDED with no row", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      registerAgents(engine, "third-bot");
      engine.grantPolicy(
        {
          secretId: ids["deploy-ed"] as string,
          principalType: "agent",
          principalId: "other-bot",
          permissions: ["use"],
        },
        "test-admin",
      );
      await engine.listAgentSocketIdentities(caller(), null);
      for (let i = 0; i < 5; i++) {
        await expectVaultError(
          () =>
            engine.signForAgentSocket(
              agentSocketCaller("third-bot"),
              signRequest(ED_KEY, boundTo(HOST_A)),
            ),
          ErrorCode.SECRET_NOT_FOUND,
        );
      }
      const mine = Math.ceil(RATE_LIMIT_USE_SECRET / 2);
      for (const [consumer, count] of [
        [CONSUMER, mine],
        ["other-bot", RATE_LIMIT_USE_SECRET - mine],
      ] as const) {
        for (let i = 0; i < count; i++) {
          await expectVaultError(
            () => engine.signForAgentSocket(agentSocketCaller(consumer), signRequest(ED_KEY, null)),
            ErrorCode.SSH_AGENT_UNBOUND,
          );
        }
      }
      const rows = secretUseRows(engine, ids["deploy-ed"]).length;

      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      expect(secretUseRows(engine, ids["deploy-ed"])).toHaveLength(rows);
      await engine.signForAgentSocket(caller(), signRequest(EC_KEY, boundTo(HOST_B)));

      vi.setSystemTime(Date.now() + 60_000);
      await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("signForAgentSocket — the consumer's signature bucket, ahead of the first row", () => {
  const failedUseRows = (consumer: string) =>
    secretUseRows(engine).filter((row) => !row.success && row.principal_id === consumer);

  it("an unknown key blob: each request inside the consumer's budget writes one failed row, the first past it is RATE_LIMIT_EXCEEDED with none; another consumer has its own budget", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      for (let i = 0; i < RATE_LIMIT_USE_SECRET; i++) {
        await expectVaultError(
          () => engine.signForAgentSocket(caller(), signRequest(UNKNOWN_KEY, boundTo(HOST_A))),
          ErrorCode.SECRET_NOT_FOUND,
        );
      }
      expect(failedUseRows(CONSUMER)).toHaveLength(RATE_LIMIT_USE_SECRET);

      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(UNKNOWN_KEY, boundTo(HOST_A))),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      expect(secretUseRows(engine)).toHaveLength(RATE_LIMIT_USE_SECRET);

      await expectVaultError(
        () =>
          engine.signForAgentSocket(
            agentSocketCaller("other-bot"),
            signRequest(UNKNOWN_KEY, boundTo(HOST_A)),
          ),
        ErrorCode.SECRET_NOT_FOUND,
      );
      expect(failedUseRows("other-bot")).toHaveLength(1);

      vi.setSystemTime(Date.now() + 60_000);
      await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
      expect(secretUseRows(engine, ids["deploy-ed"]).map((row) => row.success)).toEqual([true]);
    } finally {
      vi.useRealTimers();
    }
  });

  // The unregistered consumer's row ran past core's 30 s on the loaded windows-latest Node 22 leg
  // (ci.yml run 44122742613), so the budget is 120 s.
  it.each([
    ["an unregistered consumer", "ghost", ErrorCode.AGENT_NOT_FOUND],
    ["a deactivated consumer", CONSUMER, ErrorCode.AGENT_INACTIVE],
  ])(
    "%s: each request inside its budget writes one failed row, the first past it is RATE_LIMIT_EXCEEDED with none, before the registry is read",
    async (_label, consumer, code) => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        if (consumer === CONSUMER) engine.deactivateAgent(CONSUMER);
        for (let i = 0; i < RATE_LIMIT_USE_SECRET; i++) {
          await expectVaultError(
            () =>
              engine.signForAgentSocket(
                agentSocketCaller(consumer),
                signRequest(ED_KEY, boundTo(HOST_A)),
              ),
            code,
          );
        }
        expect(failedUseRows(consumer)).toHaveLength(RATE_LIMIT_USE_SECRET);

        const findByName = vi.spyOn(agentRegistry(), "findByName");
        await expectVaultError(
          () =>
            engine.signForAgentSocket(
              agentSocketCaller(consumer),
              signRequest(ED_KEY, boundTo(HOST_A)),
            ),
          ErrorCode.RATE_LIMIT_EXCEEDED,
        );
        expect(findByName).toHaveBeenCalledTimes(0);
        expect(secretUseRows(engine)).toHaveLength(RATE_LIMIT_USE_SECRET);
      } finally {
        vi.useRealTimers();
      }
    },
    120_000,
  );

  it("the listing's bucket and the signature's do not drain each other", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      for (let i = 0; i < RATE_LIMIT_USE_SECRET; i++) {
        await expectVaultError(
          () => engine.signForAgentSocket(caller(), signRequest(UNKNOWN_KEY, boundTo(HOST_A))),
          ErrorCode.SECRET_NOT_FOUND,
        );
      }
      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );

      expect(await engine.listAgentSocketIdentities(caller(), boundTo(HOST_A))).toHaveLength(1);
      expect(listingRows().map((row) => [row.success, row.principal_id])).toEqual([
        [true, CONSUMER],
      ]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a signature counts against the consumer's bucket: its budget is shared across its keys", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const withEd = Math.ceil(RATE_LIMIT_USE_SECRET / 2);
      for (let i = 0; i < withEd; i++) {
        await engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A)));
      }
      for (let i = withEd; i < RATE_LIMIT_USE_SECRET; i++) {
        await engine.signForAgentSocket(caller(), signRequest(EC_KEY, boundTo(HOST_B)));
      }
      expect(secretUseRows(engine).filter((row) => row.success)).toHaveLength(
        RATE_LIMIT_USE_SECRET,
      );

      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(EC_KEY, boundTo(HOST_B))),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      await expectVaultError(
        () => engine.signForAgentSocket(caller(), signRequest(ED_KEY, boundTo(HOST_A))),
        ErrorCode.RATE_LIMIT_EXCEEDED,
      );
      expect(secretUseRows(engine)).toHaveLength(RATE_LIMIT_USE_SECRET);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("signForAgentSocket — nothing secret leaves in a message or a row", () => {
  it("no thrown message and no row carries the key, the session identifier, the data, the signature or the user name", async () => {
    const messages: string[] = [];
    const attempt = async (request: AgentSignRequest): Promise<void> => {
      try {
        await engine.signForAgentSocket(caller(), request);
      } catch (err) {
        messages.push((err as Error).message);
      }
    };
    const signature = await engine.signForAgentSocket(
      caller(),
      signRequest(ED_KEY, boundTo(HOST_A)),
    );
    await attempt(signRequest(ED_KEY, null));
    await attempt(signRequest(ED_KEY, boundTo(HOST_A, Buffer.alloc(32, 0x11))));
    await attempt(signRequest(ED_KEY, boundTo(HOST_C)));
    await attempt(signRequest(UNKNOWN_KEY, boundTo(HOST_A)));
    await attempt(signRequest(EC_KEY, boundTo(HOST_A)));

    const keyForms = ["ed25519_openssh", "ecdsa256_openssh", "ecdsa256_pem"].flatMap((name) =>
      privateKeyNeedles(readFixture(name)),
    );
    const data = signRequest(ED_KEY, boundTo(HOST_A)).data;
    const needles = [
      ...keyForms,
      SESSION.toString("base64"),
      SESSION.toString("hex"),
      data.toString("base64"),
      data.toString("hex"),
      signature.toString("base64"),
      signature.toString("hex"),
      '"git"',
    ];
    const haystack = [...messages, JSON.stringify(secretUseRows(engine))].join("\n");
    for (const needle of needles) expectAbsent(haystack, needle);
    expect(messages).toHaveLength(5);
    expect(keyForms.length).toBeGreaterThan(15);
  });
});

describe("signForAgentSocket — after the decrypt, an error leaves through the use path's pass", () => {
  const request = (): AgentSignRequest => signRequest(ED_KEY, boundTo(HOST_A));
  const sign = (): Promise<Buffer> => engine.signForAgentSocket(caller(), request());

  /** The sign's decrypt answers `text`, as a stored value that stopped loading after the listing. */
  function decryptAs(text: string): void {
    const manager = internals(engine).secretManager;
    vi.spyOn(manager, "getSecretValue").mockImplementationOnce(async (_handle, onResolved) => {
      onResolved?.(ids["deploy-ed"] as string);
      return new Uint8Array(Buffer.from(text));
    });
  }

  // The listing derives every key's public half first, so the sign's own load is the next one.
  beforeEach(async () => {
    await engine.listAgentSocketIdentities(caller(), null);
  });

  it("an error without a record whose text holds the key leaves redacted", async () => {
    vi.mocked(loadPrivateKey).mockImplementationOnce(() => {
      throw new VaultError(ErrorCode.INTERNAL_ERROR, `x ${ED_PEM} y`);
    });

    const err = await expectVaultError(sign, ErrorCode.INTERNAL_ERROR);

    expectAbsent(err.message, ED_PEM);
    expect(err.message).toBe("x [REDACTED] y");
  });

  it.each([
    {
      thrown: "a recorded refusal, the loader's,",
      arrange: (): void => undefined,
      code: ErrorCode.SSH_AGENT_FAILED,
      message: "Ephemeral ssh-agent failed: unsupported or malformed private key",
    },
    {
      thrown: "a refusal whose row cannot be written, answered with the net's own text,",
      arrange: (): void => {
        vi.spyOn(store(), "insertAuditEvent").mockImplementationOnce(() => {
          throw new Error("audit unavailable");
        });
      },
      code: ErrorCode.INTERNAL_ERROR,
      message: "the signature failed unexpectedly",
    },
  ])(
    "$thrown leaves with its record's text under a one-letter value",
    async ({ arrange, code, message }) => {
      decryptAs(ONE_LETTER);
      arrange();

      const err = await expectVaultError(sign, code);

      expect(err.message).toBe(message);
    },
  );

  it("a denied row that cannot be written is still answered as the unwritten row", async () => {
    vi.mocked(loadPrivateKey).mockImplementationOnce(() => {
      throw new Error("boom");
    });
    const insert = vi.spyOn(store(), "insertAuditEvent").mockImplementation(() => {
      throw new Error("audit unavailable");
    });

    await expectUnwritten(sign);

    // The refusal's row, then the net's denied row.
    expect(insert).toHaveBeenCalledTimes(2);
    vi.restoreAllMocks();
    expect(secretUseRows(engine, ids["deploy-ed"])).toHaveLength(0);
  });
});
