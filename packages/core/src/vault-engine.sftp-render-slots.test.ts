import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  CallerContext,
  InjectionPolicyInput,
  RenderApproval,
  RenderEntry,
  UseSecretAction,
} from "@harpoc/shared";
import {
  AuditEventType,
  ErrorCode,
  injectionPolicyInputSchema,
  PrincipalType,
  SecretStatus,
  VaultError,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import {
  installRenderSeam,
  nonReadAuditCount,
  registerAgents,
  registryOf,
  seedLiveStdioEntry,
  storeInjectionPolicyBlob,
  storeOf,
} from "./__fixtures__/engine-seams.js";
import {
  preferNativeSsh,
  resolveNativeSshClient,
} from "./injection/__fixtures__/native-ssh-client.js";
import { approval, ENTRY, ENTRY_ONE, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import { PQ_KEX_P256 } from "./injection/__fixtures__/ssh-kex.js";
import { BLOCK, KEY_A } from "./injection/__fixtures__/ssh-public-keys.js";
import type { SftpRenderSeam } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";
import {
  agent,
  API,
  BOT,
  bytes,
  DB,
  draw,
  grant,
  HOOK_TIMEOUT_MS,
  internals,
  KEY,
  RESULT,
  SLOTS,
} from "./__fixtures__/render-suite.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

// A slot is judged after the render's client resolved; on Windows only the native
// Win32-OpenSSH client is accepted, so its directory leads the PATH. A host without one skips.
preferNativeSsh();
const SSH = resolveNativeSshClient("ssh");
const describeSsh = describe.skipIf(SSH === null);

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const X = "secret://x-slot";
const REST = { interface: "rest" };
const J = { handle: BOT, context: "sftp", operation: "render", entry: "env", key: KEY };
const ENTRY_X: RenderEntry = { ...ENTRY, name: "x", template: "X={{secret://x-slot}}\n" };
const JX = { ...J, handle: X, entry: "x" };
const SLOT_REFUSED = VaultError.renderSlotRefused().message;

let tempDir: string;
let engine: VaultEngine;
let keyId: string;
let ids: Record<string, string>;
let calls: ReturnType<typeof installRenderSeam>;

function render(entry = "env"): UseSecretAction {
  return { type: "sftp", operation: "render", entry } as UseSecretAction;
}

const ALICE = agent("alice");
const BOB = agent("bob");

async function makeSecret(handle: string, value?: string, expiresAt?: number): Promise<string> {
  const rest = handle.slice("secret://".length);
  const slash = rest.indexOf("/");
  await engine.createSecret({
    name: slash < 0 ? rest : rest.slice(slash + 1),
    project: slash < 0 ? undefined : rest.slice(0, slash),
    type: "api_key",
    ...(value === undefined ? {} : { value: bytes(value) }),
    expiresAt,
  });
  return engine.resolveSecretId(handle);
}

async function approve(
  handle: string,
  entries: RenderEntry[],
  extra: InjectionPolicyInput = {},
): Promise<void> {
  await engine.setInjectionPolicy(handle, {
    ...extra,
    render: { entries: [], approvals: entries.map((entry) => approval(keyId, entry)) },
  });
}

function useRows() {
  return engine
    .queryAudit({ eventType: AuditEventType.SECRET_USE })
    .reverse()
    .map((row) => ({ secret: row.secret_id, success: row.success, detail: row.detail }));
}

/** The refusal every slot row answers: one code, one text without the slot, nothing decrypted, nothing run. */
async function expectSlotRefused(
  as: CallerContext | undefined,
  slot: string,
  action: UseSecretAction = render(),
): Promise<void> {
  const decrypt = vi.spyOn(internals(engine).secretManager, "getSecretValue");
  const err = await expectVaultError(
    () => engine.useSecret(KEY, action, as),
    ErrorCode.RENDER_SLOT_REFUSED,
  );
  expect(err.message).toBe(SLOT_REFUSED);
  expect(err.message).not.toContain(slot.slice("secret://".length));
  expect(decrypt).toHaveBeenCalledTimes(0);
  expect(calls).toHaveLength(0);
  decrypt.mockRestore();
}

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-slots-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  keyId = await makeSecret(KEY, draw());
  ids = { [KEY]: keyId };
  for (const handle of SLOTS) ids[handle] = await makeSecret(handle, draw());
  await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY]));
  for (const handle of SLOTS) await approve(handle, [ENTRY]);
  registerAgents(engine, "alice", "bob");
  for (const id of Object.values(ids)) grant(engine, id, "alice", ["use"]);
  calls = installRenderSeam(engine);
}, HOOK_TIMEOUT_MS);

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}, HOOK_TIMEOUT_MS);

describeSsh("a slot's token scope (4.1)", () => {
  it.each([
    { what: "a token whose name patterns do not admit the slot", as: { secrets: ["deploy-*"] } },
    { what: "a project-claimed token and a project-less slot", as: { project: "ops" } },
  ])("$what", async ({ as }) => {
    const resolve = vi.spyOn(internals(engine).secretManager, "resolveHandle");

    await expectSlotRefused(agent("alice", as), BOT);

    expect(resolve.mock.calls.map((call) => call[0])).toStrictEqual([KEY]);
    expect(useRows()).toStrictEqual([
      { secret: null, success: false, detail: { ...J, error: ErrorCode.ACCESS_DENIED, ...REST } },
    ]);
  });

  it("a project-claimed token and a slot of its project is admitted, the grant through the project principal", async () => {
    const ops: RenderEntry = { ...ENTRY, name: "ops", template: "T={{secret://ops/bot-token}}\n" };
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY, ops]));
    const slotId = await makeSecret("secret://ops/bot-token", draw());
    await approve("secret://ops/bot-token", [ops]);
    engine.grantPolicy(
      {
        secretId: slotId,
        principalType: PrincipalType.PROJECT,
        principalId: "ops",
        permissions: ["use"],
      },
      "test",
    );

    await expect(
      engine.useSecret(KEY, render("ops"), agent("alice", { project: "ops" })),
    ).resolves.toStrictEqual(RESULT);
  });

  it("no caller passes", async () => {
    await expect(engine.useSecret(KEY, render())).resolves.toStrictEqual(RESULT);
  });
});

describeSsh("a slot's resolution (4.2)", () => {
  it("a slot no secret has", async () => {
    const missing: RenderEntry = { ...ENTRY, name: "missing", template: "N={{secret://nope}}\n" };
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY, missing]));

    await expectSlotRefused(ALICE, "secret://nope", render("missing"));

    expect(useRows()).toStrictEqual([
      {
        secret: null,
        success: false,
        detail: {
          ...J,
          handle: "secret://nope",
          entry: "missing",
          error: ErrorCode.SECRET_NOT_FOUND,
          ...REST,
        },
      },
    ]);
  });

  it("an ambiguous slot", async () => {
    await engine.revokeSecret(BOT);
    await makeSecret(BOT, draw());
    await engine.revokeSecret(BOT);

    await expectSlotRefused(ALICE, BOT);

    expect(useRows()).toStrictEqual([
      {
        secret: null,
        success: false,
        detail: { ...J, error: ErrorCode.AMBIGUOUS_HANDLE, ...REST },
      },
    ]);
  });
});

describeSsh("a slot's use grant (4.3)", () => {
  beforeEach(() => {
    for (const handle of [KEY, API, DB]) grant(engine, ids[handle] as string, "bob", ["use"]);
  });

  it.each([
    { what: "no grant", grants: [] as ("use" | "read")[] },
    { what: "a holder of read alone is told the same", grants: ["read"] as ("use" | "read")[] },
  ])("$what", async ({ grants }) => {
    if (grants.length > 0) grant(engine, ids[BOT] as string, "bob", grants);
    const terminate = vi.spyOn(registryOf(engine), "terminate");

    await expectSlotRefused(BOB, BOT);

    expect(useRows()).toStrictEqual([
      {
        secret: ids[BOT],
        success: false,
        detail: { ...J, required_permission: "use", error: ErrorCode.ACCESS_DENIED, ...REST },
      },
    ]);
    expect(terminate).toHaveBeenCalledWith(ids[BOT], "use_denied", expect.anything());
  });

  it("an administrator-user caller needs no grant and still the approval", async () => {
    const root: CallerContext = {
      principal_type: "user",
      principal_id: "root",
      interface: "rest",
      admin_scope: true,
    };
    await expect(engine.useSecret(KEY, render(), root)).resolves.toStrictEqual(RESULT);

    await approve(BOT, []);
    calls.length = 0;
    await expectSlotRefused(root, BOT);
    expect(useRows().at(-1)).toStrictEqual({
      secret: ids[BOT],
      success: false,
      detail: { ...J, error: ErrorCode.RENDER_NOT_APPROVED, ...REST },
    });
  });
});

describeSsh("a slot's secret and policy (4.4)", () => {
  const fx = (name: string): string => readFileSync(join(CERTS, name), "utf8");
  const approved = { render: { entries: [] as RenderEntry[], approvals: [] as RenderApproval[] } };

  beforeEach(async () => {
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY, ENTRY_X]));
    approved.render.approvals = [approval(keyId, ENTRY_X)];
  });

  /** The x slot as each row needs it; answers its id. */
  async function plainX(value: string = draw()): Promise<string> {
    const id = await makeSecret(X, value);
    grant(engine, id, "alice", ["use"]);
    return id;
  }

  function stored(id: string, policy: InjectionPolicyInput): void {
    storeInjectionPolicyBlob(engine, id, injectionPolicyInputSchema.parse(policy));
  }

  it.each([
    {
      what: "a vault-managed certificate",
      code: ErrorCode.CERT_VALUE_UNSUPPORTED,
      ends: "secret_unusable",
      arrange: async () => {
        const { secretId } = await engine.importCertificate("x-slot", fx("rsa-key.pem"), {
          certificatePem: fx("rsa-cert.pem"),
        });
        grant(engine, secretId, "alice", ["use"]);
        return secretId;
      },
    },
    {
      what: "an oauth_token",
      code: ErrorCode.RENDER_SLOT_UNSUPPORTED,
      ends: undefined,
      arrange: async () => {
        await engine.createSecret({ name: "x-slot", type: "oauth_token", value: bytes(draw()) });
        const id = await engine.resolveSecretId(X);
        grant(engine, id, "alice", ["use"]);
        return id;
      },
    },
    {
      what: "revoked",
      code: ErrorCode.SECRET_REVOKED,
      ends: "secret_unusable",
      arrange: async () => {
        const id = await plainX();
        await engine.revokeSecret(X);
        return id;
      },
    },
    {
      what: "pending",
      code: ErrorCode.SECRET_VALUE_REQUIRED,
      ends: "secret_unusable",
      arrange: async () => {
        const id = await makeSecret(X);
        grant(engine, id, "alice", ["use"]);
        return id;
      },
    },
    {
      what: "a stored block",
      code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
      ends: "ssh_bootstrap_enabled",
      arrange: async () => {
        const id = await plainX();
        stored(id, { ...approved, command_allowlist: ["ssh"], ssh_bootstrap: BLOCK });
        return id;
      },
    },
    {
      what: "a held mark",
      code: ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT,
      ends: undefined,
      arrange: async () => {
        const id = await plainX();
        stored(id, approved);
        storeOf(engine).claimBootstrapMark(id, "held", 1_700_000_000_000);
        internals(engine).bootstrapHolds.set(id, "held");
        return id;
      },
    },
    {
      what: "entries of its own",
      code: ErrorCode.RENDER_SLOT_UNSUPPORTED,
      ends: "render_enabled",
      arrange: async () => {
        const id = await plainX();
        stored(id, {
          ...keyPolicy([ENTRY]),
          render: { entries: [ENTRY], approvals: approved.render.approvals },
        });
        return id;
      },
    },
    {
      what: "network_isolation",
      code: ErrorCode.RENDER_SLOT_UNSUPPORTED,
      ends: undefined,
      arrange: async () => {
        const id = await plainX();
        stored(id, { ...approved, network_isolation: true });
        return id;
      },
    },
  ])("$what", async ({ code, ends, arrange }) => {
    const id = await arrange();
    await seedLiveStdioEntry(engine, id);
    const terminate = vi.spyOn(registryOf(engine), "terminate");
    const before = useRows().length;

    await expectSlotRefused(ALICE, X, render("x"));

    expect(useRows().slice(before)).toStrictEqual([
      { secret: id, success: false, detail: { ...JX, error: code, ...REST } },
    ]);
    if (ends === undefined) expect(terminate).toHaveBeenCalledTimes(0);
    else expect(terminate).toHaveBeenCalledWith(id, ends, expect.anything());
  });

  it("expired, with its secret.expire row", async () => {
    const id = await plainX();
    storeOf(engine).updateSecret(id, { expires_at: 1 });

    await expectSlotRefused(ALICE, X, render("x"));

    expect(useRows()).toStrictEqual([
      { secret: id, success: false, detail: { ...JX, error: ErrorCode.SECRET_EXPIRED, ...REST } },
    ]);
    expect(
      engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE, secretId: id }),
    ).toHaveLength(1);
  });

  it("a mark nobody holds ends the slot", async () => {
    const id = await plainX();
    stored(id, approved);
    storeOf(engine).claimBootstrapMark(id, "lost", 1_700_000_000_000);

    await expectSlotRefused(ALICE, X, render("x"));

    expect(useRows()).toStrictEqual([
      {
        secret: id,
        success: false,
        detail: {
          ...JX,
          error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
          secret_ended: true,
          mark_at: 1_700_000_000_000,
          ...REST,
        },
      },
    ]);
    expect(storeOf(engine).getSecret(id)?.status).toBe(SecretStatus.REVOKED);
    const revokes = engine.queryAudit({ eventType: AuditEventType.SECRET_REVOKE, secretId: id });
    expect(revokes.map((row) => [row.principal_id, row.detail])).toStrictEqual([
      ["alice", { handle: X, reason: "ssh_bootstrap", ...REST }],
    ]);
  });

  it("a slot whose mark transaction fails before its row gets the slot's row", async () => {
    const id = await plainX();
    stored(id, approved);
    const live = storeOf(engine);
    live.claimBootstrapMark(id, "lost", 1_700_000_000_000);
    const read = live.getSecret.bind(live);
    vi.spyOn(live, "getSecret").mockImplementation((secretId) => {
      if (secretId === id && live.db.inTransaction) {
        throw VaultError.vaultCorrupted("a secret row does not read");
      }
      return read(secretId);
    });

    await expectSlotRefused(ALICE, X, render("x"));

    expect(useRows()).toStrictEqual([
      { secret: id, success: false, detail: { ...JX, error: ErrorCode.VAULT_CORRUPTED, ...REST } },
    ]);
  });

  it("the key's own handle, met first as a secret with entries of its own", async () => {
    const self: RenderEntry = { ...ENTRY, name: "self", template: "K={{secret://deploy-key}}\n" };
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY, self]));
    await seedLiveStdioEntry(engine, keyId);
    const terminate = vi.spyOn(registryOf(engine), "terminate");

    await expectSlotRefused(ALICE, KEY, render("self"));

    expect(terminate.mock.calls.map((call) => [call[0], call[1]])).toStrictEqual([
      [keyId, "render_enabled"],
    ]);

    expect(useRows()).toStrictEqual([
      {
        secret: keyId,
        success: false,
        detail: {
          ...J,
          handle: KEY,
          entry: "self",
          error: ErrorCode.RENDER_SLOT_UNSUPPORTED,
          ...REST,
        },
      },
    ]);
  });

  it("the key's own handle, its entries gone under the call, is the key by id", async () => {
    const self: RenderEntry = { ...ENTRY, name: "self", template: "K={{secret://deploy-key}}\n" };
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY, self]));
    calls = installRenderSeam(engine, undefined, {
      refuseOldClient: async () => {
        await engine.setInjectionPolicy(KEY, { command_allowlist: ["ssh"] });
      },
    });
    const terminate = vi.spyOn(registryOf(engine), "terminate");

    await expectSlotRefused(ALICE, KEY, render("self"));

    expect(useRows()).toStrictEqual([
      {
        secret: keyId,
        success: false,
        detail: {
          ...J,
          handle: KEY,
          entry: "self",
          error: ErrorCode.RENDER_SLOT_UNSUPPORTED,
          ...REST,
        },
      },
    ]);
    expect(terminate).toHaveBeenCalledTimes(0);
  });

  it.each([
    {
      pair: "an oauth_token that is pending (4.4b before 4.4c)",
      code: ErrorCode.RENDER_SLOT_UNSUPPORTED,
      arrange: async () => {
        await engine.createSecret({ name: "x-slot", type: "oauth_token" });
        const id = await engine.resolveSecretId(X);
        grant(engine, id, "alice", ["use"]);
        return id;
      },
    },
    {
      pair: "a vault-managed certificate that expired (4.4a before 4.4c)",
      code: ErrorCode.CERT_VALUE_UNSUPPORTED,
      arrange: async () => {
        const { secretId } = await engine.importCertificate("x-slot", fx("rsa-key.pem"), {
          certificatePem: fx("rsa-cert.pem"),
        });
        grant(engine, secretId, "alice", ["use"]);
        storeOf(engine).updateSecret(secretId, { expires_at: 1 });
        return secretId;
      },
    },
    {
      pair: "a revoked secret with a stored block (4.4c before 4.4d)",
      code: ErrorCode.SECRET_REVOKED,
      arrange: async () => {
        const id = await plainX();
        stored(id, { ...approved, command_allowlist: ["ssh"], ssh_bootstrap: BLOCK });
        await engine.revokeSecret(X);
        return id;
      },
    },
    {
      pair: "a stored block and a held mark (4.4d before 4.4e)",
      code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
      arrange: async () => {
        const id = await plainX();
        stored(id, { ...approved, command_allowlist: ["ssh"], ssh_bootstrap: BLOCK });
        storeOf(engine).claimBootstrapMark(id, "held", 1_700_000_000_000);
        internals(engine).bootstrapHolds.set(id, "held");
        return id;
      },
    },
    {
      pair: "a held mark and entries of its own (4.4e before 4.4f)",
      code: ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT,
      arrange: async () => {
        const id = await plainX();
        stored(id, {
          ...keyPolicy([ENTRY]),
          render: { entries: [ENTRY], approvals: approved.render.approvals },
        });
        storeOf(engine).claimBootstrapMark(id, "held", 1_700_000_000_000);
        internals(engine).bootstrapHolds.set(id, "held");
        return id;
      },
    },
  ])("two slot tests met at once, the earlier answers — $pair", async ({ code, arrange }) => {
    const id = await arrange();
    const before = useRows().length;

    await expectSlotRefused(ALICE, X, render("x"));

    expect(useRows().slice(before)).toStrictEqual([
      { secret: id, success: false, detail: { ...JX, error: code, ...REST } },
    ]);
  });
});

describeSsh("a raw throw inside a slot's judgement", () => {
  it.each([
    {
      at: "the use grant's check",
      inject: () => {
        const policies = internals(engine).policyEngine;
        const granted = policies.grantedPermissions.bind(policies);
        vi.spyOn(policies, "grantedPermissions").mockImplementation((secretId, principals) => {
          if (secretId === ids[BOT]) throw new Error("the store failed");
          return granted(secretId, principals);
        });
      },
    },
    {
      at: "the block's refusal",
      inject: () => {
        const at = internals<{ refuseBootstrapOnly: (...args: unknown[]) => void }>(engine);
        const refuse = at.refuseBootstrapOnly.bind(engine);
        vi.spyOn(at, "refuseBootstrapOnly").mockImplementation((...args: unknown[]) => {
          if (args[1] === ids[BOT]) throw new Error("the store failed");
          refuse(...args);
        });
      },
    },
    {
      at: "the mark's reading",
      inject: () => {
        const live = storeOf(engine);
        const read = live.readBootstrapMark.bind(live);
        vi.spyOn(live, "readBootstrapMark").mockImplementation((secretId) => {
          if (secretId === ids[BOT]) throw new Error("the store failed");
          return read(secretId);
        });
      },
    },
  ])(
    "at $at is no refusal: the slot's one row holds INTERNAL_ERROR and its child is not ended",
    async ({ inject }) => {
      await seedLiveStdioEntry(engine, ids[BOT] as string);
      inject();
      const terminate = vi.spyOn(registryOf(engine), "terminate");

      await expectSlotRefused(ALICE, BOT);

      expect(useRows()).toStrictEqual([
        {
          secret: ids[BOT],
          success: false,
          detail: { ...J, error: ErrorCode.INTERNAL_ERROR, ...REST },
        },
      ]);
      expect(terminate).toHaveBeenCalledTimes(0);
    },
  );

  it("a raw throw of the mark's terminate after its row leaves the slot that one row", async () => {
    await seedLiveStdioEntry(engine, ids[BOT] as string);
    storeOf(engine).claimBootstrapMark(ids[BOT] as string, "lost", 1_700_000_000_000);
    const terminate = vi
      .spyOn(registryOf(engine), "terminate")
      .mockRejectedValue(new Error("the registry failed"));

    await expectSlotRefused(ALICE, BOT);

    expect(useRows()).toStrictEqual([
      {
        secret: ids[BOT],
        success: false,
        detail: {
          ...J,
          error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
          secret_ended: true,
          mark_at: 1_700_000_000_000,
          ...REST,
        },
      },
    ]);
    expect(terminate).toHaveBeenCalledWith(ids[BOT], "secret_revoked", expect.anything());
  });
});

describeSsh("a slot's approval (4.5)", () => {
  function expectNotApproved(): void {
    expect(useRows()).toStrictEqual([
      {
        secret: ids[BOT],
        success: false,
        detail: { ...J, error: ErrorCode.RENDER_NOT_APPROVED, ...REST },
      },
    ]);
  }

  it("no approval", async () => {
    await approve(BOT, []);
    await expectSlotRefused(ALICE, BOT);
    expectNotApproved();
  });

  it.each([
    { what: "of another key", approval: () => ({ ...approval(keyId, ENTRY), key: ids[API] }) },
    { what: "of another entry", approval: () => ({ ...approval(keyId, ENTRY), entry: "other" }) },
  ])("an approval $what", async ({ approval: made }) => {
    await engine.setInjectionPolicy(BOT, {
      render: { entries: [], approvals: [made() as ReturnType<typeof approval>] },
    });
    await expectSlotRefused(ALICE, BOT);
    expectNotApproved();
  });

  it.each([
    { part: "host", changed: { host: "h2.example" } },
    { part: "port", changed: { port: 2222 } },
    { part: "user", changed: { user: "deployer" } },
    { part: "path", changed: { path: "/srv/app/.env.local" } },
    { part: "a host key", changed: { host_keys: [KEY_A] } },
    { part: "one byte of the template", changed: { template: ENTRY.template.replace("N", "n") } },
  ])("a change of the entry voids it — $part", async ({ changed }) => {
    await engine.setInjectionPolicy(KEY, {
      ...keyPolicy([{ ...ENTRY, ...changed }]),
      host_allowlist: ["h1.example", "h2.example"],
    });
    await expectSlotRefused(ALICE, BOT);
    expectNotApproved();
  });

  it("a key created again under the name voids it", async () => {
    await engine.revokeSecret(KEY);
    const again = await makeSecret(KEY, draw());
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY]));
    grant(engine, again, "alice", ["use"]);

    await expectSlotRefused(ALICE, BOT);
    expectNotApproved();
  });
});

describeSsh("the slot limiter (4.6)", () => {
  const LIMIT = "Per-secret rate limit exceeded";
  const ENTRY_API: RenderEntry = { ...ENTRY, name: "api", template: "{{secret://api-key}}" };

  it("the 121st render of one caller over one slot is refused with no row; another caller and another slot have their own bucket; a minute later it is served", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    await engine.setInjectionPolicy(KEY, keyPolicy([ENTRY, ENTRY_ONE, ENTRY_API]));
    await approve(BOT, [ENTRY, ENTRY_ONE]);
    await approve(API, [ENTRY, ENTRY_API]);
    for (const id of Object.values(ids)) grant(engine, id, "bob", ["use"]);
    for (let i = 0; i < 120; i++) await engine.useSecret(KEY, render("pem"), ALICE);
    const before = nonReadAuditCount(engine);

    const err = await expectVaultError(
      () => engine.useSecret(KEY, render("pem"), ALICE),
      ErrorCode.RATE_LIMIT_EXCEEDED,
    );

    expect(err.message).toBe(LIMIT);
    expect(nonReadAuditCount(engine)).toBe(before);
    await expect(engine.useSecret(KEY, render("pem"), BOB)).resolves.toStrictEqual(RESULT);
    await expect(engine.useSecret(KEY, render("api"), ALICE)).resolves.toStrictEqual(RESULT);
    vi.setSystemTime(Date.now() + 60_000);
    await expect(engine.useSecret(KEY, render("pem"), ALICE)).resolves.toStrictEqual(RESULT);
  });

  it("charged last: refused judgements charge nothing", async () => {
    await approve(BOT, []);
    const charge = vi.spyOn(internals(engine).renderSlotLimiter, "checkSecret");

    for (let i = 0; i < 3; i++) await expectSlotRefused(ALICE, BOT);

    expect(charge).toHaveBeenCalledTimes(0);
  });

  it("a slot judged before a refused one keeps its charge", async () => {
    await approve(API, []);
    const charge = vi.spyOn(internals(engine).renderSlotLimiter, "checkSecret");

    await expectSlotRefused(ALICE, API);

    expect(charge.mock.calls).toStrictEqual([[`agent:alice:${ids[BOT] as string}`, true]]);
  });

  it("the trusted path is not charged", async () => {
    const charge = vi.spyOn(internals(engine).renderSlotLimiter, "checkSecret");

    await expect(engine.useSecret(KEY, render())).resolves.toStrictEqual(RESULT);

    expect(charge).toHaveBeenCalledTimes(0);
  });
});

describeSsh("the order of the slots' judgements", () => {
  it("the slots are judged in the order of first occurrence, each whole before the next", async () => {
    for (const handle of [KEY, BOT, DB]) grant(engine, ids[handle] as string, "bob", ["use"]);
    await approve(BOT, []);
    const resolve = vi.spyOn(internals(engine).secretManager, "resolveHandle");

    await expectSlotRefused(BOB, BOT);

    expect(resolve.mock.calls.map((call) => call[0])).toStrictEqual([KEY, BOT]);
    expect(useRows()).toStrictEqual([
      {
        secret: ids[BOT],
        success: false,
        detail: { ...J, error: ErrorCode.RENDER_NOT_APPROVED, ...REST },
      },
    ]);
  });

  it("one slot's refusals keep the slot judgement's order", async () => {
    for (const handle of [KEY, API, DB]) grant(engine, ids[handle] as string, "bob", ["use"]);
    await engine.setInjectionPolicy(BOT, {
      network_isolation: true,
      render: { entries: [], approvals: [] },
    });

    await expectSlotRefused(agent("bob", { secrets: ["deploy-*"] }), BOT);
    await expectSlotRefused(BOB, BOT);
    grant(engine, ids[BOT] as string, "bob", ["use"]);
    await expectSlotRefused(BOB, BOT);
    await engine.setInjectionPolicy(BOT, { render: { entries: [], approvals: [] } });
    await expectSlotRefused(BOB, BOT);
    await approve(BOT, [ENTRY]);
    await expect(engine.useSecret(KEY, render(), BOB)).resolves.toStrictEqual(RESULT);

    expect(useRows().map((row) => row.detail?.error)).toStrictEqual([
      ErrorCode.ACCESS_DENIED,
      ErrorCode.ACCESS_DENIED,
      ErrorCode.RENDER_SLOT_UNSUPPORTED,
      ErrorCode.RENDER_NOT_APPROVED,
      undefined,
      undefined,
      undefined,
      undefined,
    ]);
    expect(useRows()[1]?.detail?.required_permission).toBe("use");
  });
});

describeSsh("a slot's pq_key_exchange", () => {
  const FLAG = { ...REST, pq_key_exchange: true };

  /** The seam with a client check that notes, at its call, the binary, the names and what had been decrypted. */
  function watchClient(
    answer: SftpRenderSeam["refuseClassicalClient"] = () => Promise.resolve([PQ_KEX_P256]),
  ) {
    const decrypt = vi.spyOn(internals(engine).secretManager, "getSecretValue");
    const seen: unknown[] = [];
    calls = installRenderSeam(engine, undefined, {
      refuseClassicalClient: (sshPath, envAllowlist) => {
        seen.push([sshPath, envAllowlist, decrypt.mock.calls.length]);
        return answer(sshPath, envAllowlist);
      },
    });
    return { decrypt, seen };
  }

  it("a slot's requirement binds the render: the client is asked, the run and every row have it", async () => {
    await approve(API, [ENTRY], { pq_key_exchange: true });
    await engine.setInjectionPolicy(KEY, { ...keyPolicy([ENTRY]), env_allowlist: ["LANG"] });
    const { seen } = watchClient();

    await expect(engine.useSecret(KEY, render(), ALICE)).resolves.toStrictEqual(RESULT);

    expect(seen).toStrictEqual([[SSH, ["LANG"], 0]]);
    expect(calls.map(({ plan }) => plan.policy.pq_key_exchange)).toStrictEqual([true]);
    expect(calls.map(({ plan }) => plan.pqKex)).toStrictEqual([[PQ_KEX_P256]]);
    expect(
      useRows().map((row) => [row.secret, row.success, row.detail?.pq_key_exchange]),
    ).toStrictEqual([KEY, ...SLOTS].map((handle) => [ids[handle], true, true]));
  });

  it("where neither the key's policy nor a slot's has it, nothing is asked and no row is flagged", async () => {
    const { seen } = watchClient();

    await expect(engine.useSecret(KEY, render(), ALICE)).resolves.toStrictEqual(RESULT);

    expect(seen).toStrictEqual([]);
    expect(calls.map(({ plan }) => plan.policy.pq_key_exchange)).toStrictEqual([false]);
    expect(useRows().filter((row) => "pq_key_exchange" in (row.detail as object))).toStrictEqual(
      [],
    );
  });

  it("a client without the exchange is refused before a decrypt, one failed row on the key with the flag", async () => {
    await approve(DB, [ENTRY], { pq_key_exchange: true });
    const { decrypt } = watchClient(() =>
      Promise.reject(VaultError.pqKeyExchangeRequired("ssh-client")),
    );

    const err = await expectVaultError(
      () => engine.useSecret(KEY, render(), ALICE),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(err.message).toBe(VaultError.pqKeyExchangeRequired("ssh-client").message);
    expect(decrypt).toHaveBeenCalledTimes(0);
    expect(calls).toHaveLength(0);
    expect(useRows()).toStrictEqual([
      {
        secret: keyId,
        success: false,
        detail: {
          context: "sftp",
          host: ENTRY.host,
          port: ENTRY.port,
          user: ENTRY.user,
          operation: "render",
          entry: "env",
          remote_path: ENTRY.path,
          error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
          ...FLAG,
        },
      },
    ]);
    // The refusal drops the hold: the same entry is taken again.
    calls = installRenderSeam(engine);
    await expect(engine.useSecret(KEY, render(), ALICE)).resolves.toStrictEqual(RESULT);
  });

  it("a slot that is refused is refused first: the client is not asked", async () => {
    await engine.setInjectionPolicy(BOT, { pq_key_exchange: true });
    const { seen } = watchClient();

    await expectVaultError(
      () => engine.useSecret(KEY, render(), ALICE),
      ErrorCode.RENDER_SLOT_REFUSED,
    );

    expect(seen).toStrictEqual([]);
  });

  it("the rows of a lock under the run have it too", async () => {
    await approve(API, [ENTRY], { pq_key_exchange: true });
    installRenderSeam(engine, async () => {
      await engine.lock();
    });

    await expectVaultError(() => engine.useSecret(KEY, render(), ALICE), ErrorCode.VAULT_LOCKED);

    await engine.unlock("password");
    expect(
      useRows().map((row) => [row.secret, row.detail?.error, row.detail?.pq_key_exchange]),
    ).toStrictEqual([KEY, ...SLOTS].map((handle) => [ids[handle], ErrorCode.VAULT_LOCKED, true]));
  });

  /** Each `secret.use` row as its secret, its code and its mark; `undefined` where the row has none. */
  const marks = () =>
    useRows().map((row) => [row.secret, row.detail?.error, row.detail?.pq_key_exchange]);

  it.each<{ at: string; arrange: () => Promise<unknown>; code: ErrorCode }>([
    {
      at: "without an approval",
      arrange: () => engine.setInjectionPolicy(BOT, { pq_key_exchange: true }),
      code: ErrorCode.RENDER_NOT_APPROVED,
    },
    {
      at: "with a bootstrap block",
      arrange: () =>
        engine.setInjectionPolicy(BOT, {
          pq_key_exchange: true,
          command_allowlist: ["ssh"],
          ssh_bootstrap: BLOCK,
        }),
      code: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
    },
    {
      at: "under another bootstrap's mark",
      arrange: async () => {
        await approve(BOT, [ENTRY], { pq_key_exchange: true });
        storeOf(engine).claimBootstrapMark(ids[BOT] as string, "held", 1_700_000_000_000);
      },
      code: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
    },
  ])(
    "a slot refused behind its own policy's read, $at: its row has the mark of that policy",
    async ({ arrange, code }) => {
      await arrange();

      await expectSlotRefused(ALICE, BOT);

      expect(marks()).toStrictEqual([[ids[BOT], code, true]]);
    },
  );

  it("a later slot refused ahead of its own policy's read: its row has the mark of the slot before it", async () => {
    await approve(BOT, [ENTRY], { pq_key_exchange: true });
    await engine.revokeSecret(API);

    await expectSlotRefused(ALICE, API);

    expect(marks()).toStrictEqual([[ids[API], ErrorCode.SECRET_REVOKED, true]]);
  });

  it("a slot refused ahead of its own policy's read, no policy before it with the field: its row has no mark", async () => {
    await approve(BOT, [ENTRY], { pq_key_exchange: true });
    await engine.revokeSecret(BOT);

    await expectSlotRefused(ALICE, BOT);

    expect(marks()).toStrictEqual([[ids[BOT], ErrorCode.SECRET_REVOKED, undefined]]);
    expect("pq_key_exchange" in (useRows()[0]?.detail as object)).toBe(false);
  });

  it("a raw throw of the client's read is the net's one row, with the slot's mark", async () => {
    await approve(API, [ENTRY], { pq_key_exchange: true });
    watchClient(() => Promise.reject(new Error("the read broke")));

    await expectVaultError(() => engine.useSecret(KEY, render(), ALICE), ErrorCode.INTERNAL_ERROR);

    expect(useRows().map((row) => row.detail)).toStrictEqual([
      { handle: KEY, context: "sftp", error: ErrorCode.INTERNAL_ERROR, ...FLAG },
    ]);
  });
});
