import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, onTestFinished, vi } from "vitest";
import {
  AAD_CERT_ACME_ACCOUNT,
  AAD_CERT_PRIVATE_KEY,
  AuditEventType,
  callerFromToken,
  ErrorCode,
  MAX_PEM_TEXT_BYTES,
  SecretType,
  VaultError,
} from "@harpoc/shared";
import type { CallerContext, Permission } from "@harpoc/shared";
import { encrypt, PROXY_CA_CLASSICAL_HANDLE, PROXY_CA_HANDLE, VaultEngine } from "@harpoc/core";
import {
  expectVaultError,
  registerAgents,
  silenceAuditLines,
  storeDbOf,
  stubbedDerivations,
} from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { startAcmeDouble } from "./__fixtures__/acme-double.js";
import type { AcmeDouble } from "./__fixtures__/acme-double.js";
import { freePort } from "./__fixtures__/free-port.js";
import { CertManager } from "./cert-manager.js";
import type { CertificateRef, CertManagerOptions, IssueOptions } from "./cert-manager.js";
import { buildCsr } from "./csr-generator.js";
import { generateCertKeyPair } from "./key-pair.js";
import { RenewalScheduler } from "./renewal-scheduler.js";
import { createCa } from "./x509-issuer.js";

vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

silenceAuditLines();

const EMAIL = "ops@example.com";
const UNPARSEABLE_KEY = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
const DAY_MS = 86_400_000;

const fx = (name: string): string =>
  readFileSync(join(import.meta.dirname, "__fixtures__", "certs", name), "utf8");

interface Statement {
  run(...params: unknown[]): { changes: number };
  get(...params: unknown[]): unknown;
}

/** One row of the trail: under whose name it stands and on which secret, `null` for none. */
interface Row {
  type: AuditEventType;
  success: boolean;
  secretId: string | null;
  by: string | null;
  detail: Record<string, unknown> | null;
}

interface Outcome {
  answer: ErrorCode | "served";
  status: number;
  /** What the CA was asked, each request by its path without its number. */
  requests: string[];
  rows: Row[];
}

let dir: string;
let engine: VaultEngine;
let ca: AcmeDouble;
let httpPort: number;
let manager: CertManager;
let made = 0;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-cert-authority-"));
  engine = new VaultEngine({
    dbPath: join(dir, "test.vault.db"),
    sessionPath: join(dir, "session.json"),
    sessionMode: "memory",
  });
  await engine.initVault("password");
  httpPort = await freePort();
  ca = await startAcmeDouble({ httpPort });
  manager = new CertManager(engine, { directoryUrl: ca.directoryUrl });
  const hosts = ["127.0.0.1"];
  await engine.createProxyCa({ ...createCa({ permittedHosts: hosts, validityDays: 30 }), hosts });
  await engine.createProxyCa({
    ...createCa({ permittedHosts: hosts, validityDays: 10, algorithm: "p-384" }),
    hosts,
    classical: true,
  });
});

afterAll(async () => {
  await ca.close();
  await engine.destroy();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const statement = (sql: string): Statement =>
  storeDbOf<{ prepare(text: string): Statement }>(engine).prepare(sql);

function edit(sql: string, ...params: unknown[]): void {
  expect(statement(sql).run(...params).changes).toBe(1);
}

const fresh = (): string => `row-${(made += 1)}`;

const issueOptions = (more: Partial<IssueOptions> = {}): IssueOptions => ({
  domains: ["localhost"],
  email: EMAIL,
  httpPort,
  algorithm: "ec",
  ...more,
});

const issued = (more: Partial<IssueOptions> = {}): Promise<CertificateRef> =>
  manager.issueWithAcme(fresh(), issueOptions(more));

/** A certificate without an ACME account. */
const imported = (): Promise<CertificateRef> =>
  manager.importCertificate(fresh(), {
    privateKeyPem: fx("rsa-key.pem"),
    certificatePem: fx("rsa-cert.pem"),
  });

async function plain(name = fresh()): Promise<CertificateRef> {
  const handle = `secret://${name}`;
  await engine.createSecret({ name, type: SecretType.API_KEY, value: new Uint8Array([1]) });
  return { handle, secretId: await engine.resolveSecretId(handle) };
}

const named = async (handle: string): Promise<CertificateRef> => ({
  handle,
  secretId: await engine.resolveSecretId(handle),
});

/** Store `text` out of band as the engine encrypts that column (test seam — private field). */
function storeText(secretId: string, column: "private_key" | "acme_account", text: string): void {
  const aad = column === "private_key" ? AAD_CERT_PRIVATE_KEY : AAD_CERT_ACME_ACCOUNT;
  const { kek } = engine as unknown as { kek: Uint8Array };
  const { ciphertext, iv, tag } = encrypt(
    kek,
    new Uint8Array(Buffer.from(text, "utf8")),
    aad(secretId),
  );
  edit(
    `UPDATE certificates SET ${column}_encrypted = ?, ${column}_iv = ?, ${column}_tag = ? WHERE secret_id = ?`,
    ciphertext,
    iv,
    tag,
    secretId,
  );
}

async function withKey(text: string): Promise<CertificateRef> {
  const ref = await issued();
  storeText(ref.secretId, "private_key", text);
  return ref;
}

/** An agent of its own, holding `granted` on the secret, through REST's token of `scope`. */
function callerWith(
  granted: Permission[],
  secretId?: string,
  scope: Permission[] = ["rotate"],
): CallerContext {
  const name = `agent-${(made += 1)}`;
  registerAgents(engine, name);
  if (secretId !== undefined && granted.length > 0) {
    engine.grantPolicy(
      { secretId, principalType: "agent", principalId: name, permissions: granted },
      "test-setup",
    );
  }
  return callerFromToken(engine.verifyToken(engine.createToken(name, scope)), "rest");
}

const lastRow = (): number =>
  (statement("SELECT MAX(id) AS id FROM audit_log").get() as { id: number }).id;

function rowsSince(mark: number): Row[] {
  return engine
    .queryAudit({})
    .filter(({ id }) => id > mark)
    .sort((a, b) => a.id - b.id)
    .map((row) => ({
      type: row.event_type,
      success: row.success,
      secretId: row.secret_id,
      by: row.principal_id,
      detail: row.detail,
    }));
}

const requestsSince = (count: number): string[] =>
  ca.requests.slice(count).map(({ path }) => path.replace(/\/\d+$/, "/:id"));

async function outcomeOf(call: () => Promise<unknown>): Promise<Outcome> {
  const mark = lastRow();
  const before = ca.requests.length;
  let served = false;
  let thrown: unknown;
  try {
    await call();
    served = true;
  } catch (err) {
    thrown = err;
  }
  if (!served) expect(thrown).toBeInstanceOf(VaultError);
  const refusal = thrown as VaultError;
  return {
    answer: served ? "served" : refusal.code,
    status: served ? 200 : refusal.statusCode,
    requests: requestsSince(before),
    rows: rowsSince(mark),
  };
}

/** What a row holds, whoever the caller is; `trusted` for the engine's own read, which names none. */
interface Told {
  type: AuditEventType;
  success: boolean;
  detail: Record<string, unknown>;
  secretId?: null;
  trusted?: true;
}

const read = (config: string): Told => ({
  type: AuditEventType.SECRET_READ,
  success: true,
  detail: { config },
});
const ACCOUNT = read("acme_account");
const MATERIAL = read("certificate_pem");
const STORED_KEY: Told = { ...read("certificate_private_key"), trusted: true };
const NO_ACCOUNT: Told = {
  type: AuditEventType.VAULT_READ,
  success: true,
  detail: { operation: "acme_account", found: false },
  secretId: null,
};

const told = (
  rows: readonly Told[],
  secretId: string | null,
  caller: CallerContext | undefined,
): unknown[] =>
  rows.map((row) => {
    const by = row.trusted ? undefined : caller;
    return {
      type: row.type,
      success: row.success,
      secretId: row.secretId === undefined ? secretId : row.secretId,
      by: by?.principal_id ?? null,
      detail: by === undefined ? row.detail : { ...row.detail, interface: "rest" },
    };
  });

const ORDER = ["/directory", "/new-nonce", "/new-order", "/authz/:id", "/chall/:id"];
const ISSUED = ["/finalize/:id", "/order/:id", "/cert/:id"];

const ON_A_NEW_ACCOUNT = ["/directory", "/new-nonce", "/new-account", ...ORDER.slice(2)];

const OPERATIONS = [
  {
    operation: "a renewal",
    rekey: false,
    served: [...ORDER, ...ISSUED],
    run: (
      at: CertManager,
      { handle, secretId }: CertificateRef,
      caller?: CallerContext,
      port = httpPort,
    ) => at.renewCertificate(secretId, { caller, handle, httpPort: port }) as Promise<unknown>,
  },
  {
    operation: "a re-key",
    rekey: true,
    served: [...ON_A_NEW_ACCOUNT, ...ISSUED],
    run: (
      at: CertManager,
      { handle, secretId }: CertificateRef,
      caller?: CallerContext,
      port = httpPort,
    ) =>
      at.rekeyCertificate(secretId, {
        caller,
        handle,
        httpPort: port,
        email: EMAIL,
        algorithm: "ec",
      }) as Promise<unknown>,
  },
];

const PASSING = [{ who: "both grants" }, { who: "no caller" }];
const callerOf = (who: string, secretId: string): CallerContext | undefined =>
  who === "no caller" ? undefined : callerWith(["read", "rotate"], secretId);

/** The preflight's refusal: the one row of a renewal or a re-key that no request follows. */
const refusedAhead = (rekey: boolean, error: ErrorCode, lacks?: Permission): Told => ({
  type: AuditEventType.CERT_RENEW,
  success: false,
  detail: {
    action: "acme_renew",
    ...(rekey ? { rekey } : {}),
    ...(lacks === undefined ? {} : { required_permission: lacks }),
    error,
  },
});

/** An ending of the manager's own between the preflight and the write, whose row has the preflight's words. */
const orderEnded = (rekey: boolean, error: ErrorCode): Told => refusedAhead(rekey, error);

/** The write's refusal: the CA has issued and nothing is stored. */
const refusedBehind = (rekey: boolean, error: ErrorCode): Told => ({
  type: AuditEventType.CERT_RENEW,
  success: false,
  detail: { action: "update_certificate", ...(rekey ? { rekey } : {}), error },
});

const landed = (rekey: boolean): Told => ({
  type: AuditEventType.CERT_RENEW,
  success: true,
  detail: {
    action: "update_certificate",
    ...(rekey ? { rekey } : {}),
    subject: "CN=localhost",
    not_after: expect.any(Number) as unknown,
    ...(rekey ? { key_algorithm: "EC P-384" } : {}),
  },
});

interface State {
  state: string;
  make: () => Promise<CertificateRef>;
  /** The preflight's refusal; of a stored key's fault a plain renewal's alone, `keyRead` where its row stands ahead. */
  refused?: { code: ErrorCode; status: number; renewalOnly?: true; keyRead?: true };
  /** The read behind the preflight whose answer the manager refuses for itself. */
  ends?: Told;
}

const STATES: State[] = [
  { state: "an active certificate", make: () => issued() },
  {
    state: "an expired certificate",
    make: async () => {
      const ref = await issued();
      edit("UPDATE secrets SET status = 'expired', expires_at = 1 WHERE id = ?", ref.secretId);
      return ref;
    },
  },
  {
    state: "a certificate past its expiry, not yet stamped",
    make: async () => {
      const ref = await issued();
      edit("UPDATE secrets SET expires_at = 1 WHERE id = ?", ref.secretId);
      return ref;
    },
  },
  {
    state: "a revoked certificate",
    make: async () => {
      const ref = await issued();
      await engine.revokeSecret(ref.handle);
      return ref;
    },
    refused: { code: ErrorCode.SECRET_REVOKED, status: 410 },
  },
  {
    state: "an API key",
    make: () => plain(),
    refused: { code: ErrorCode.CERT_NOT_CONFIGURED, status: 400 },
  },
  {
    state: "the Harpoc CA",
    make: () => named(PROXY_CA_HANDLE),
    refused: { code: ErrorCode.INVALID_INPUT, status: 400 },
  },
  {
    state: "the classical Harpoc CA",
    make: () => named(PROXY_CA_CLASSICAL_HANDLE),
    refused: { code: ErrorCode.INVALID_INPUT, status: 400 },
  },
  {
    state: "a stored key that does not parse",
    make: () => withKey(UNPARSEABLE_KEY),
    refused: { code: ErrorCode.VAULT_CORRUPTED, status: 500, renewalOnly: true, keyRead: true },
  },
  {
    state: "a stored key over the cap",
    make: () => withKey("A".repeat(MAX_PEM_TEXT_BYTES + 1)),
    refused: { code: ErrorCode.CERT_INVALID, status: 400, renewalOnly: true, keyRead: true },
  },
  {
    state: "a stored key that does not decrypt",
    make: async () => {
      const ref = await issued();
      edit(
        "UPDATE certificates SET private_key_tag = zeroblob(16) WHERE secret_id = ?",
        ref.secretId,
      );
      return ref;
    },
    refused: { code: ErrorCode.ENCRYPTION_ERROR, status: 500, renewalOnly: true },
  },
  { state: "no stored account", make: imported, ends: NO_ACCOUNT },
  {
    state: "a stored account that is no JSON",
    make: async () => {
      const ref = await issued();
      storeText(ref.secretId, "acme_account", "{");
      return ref;
    },
    ends: ACCOUNT,
  },
];

const SHORT: { grant: string; held: Permission[]; lacks: Permission; code: ErrorCode }[] = [
  { grant: "no grant", held: [], lacks: "rotate", code: ErrorCode.SECRET_NOT_FOUND },
  { grant: "`list`", held: ["list"], lacks: "rotate", code: ErrorCode.ACCESS_DENIED },
  { grant: "`read`", held: ["read"], lacks: "rotate", code: ErrorCode.ACCESS_DENIED },
  { grant: "`rotate`", held: ["rotate"], lacks: "read", code: ErrorCode.SECRET_NOT_FOUND },
];

it("the Argon2 stub answers the engine's key derivations", () => {
  expect(stubbedDerivations()).toBeGreaterThan(0);
});

describe.each(OPERATIONS)("$operation: each grant against each state", ({ rekey, served, run }) => {
  const certificateOf = (secretId: string): unknown =>
    statement("SELECT certificate_pem, private_key_iv FROM certificates WHERE secret_id = ?").get(
      secretId,
    );

  it.each(STATES.flatMap((state) => SHORT.map((grant) => ({ ...state, ...grant }))))(
    "$state under $grant is refused $code with no request to the CA and no read of the stored key",
    async ({ make, held, lacks, code }) => {
      const ref = await make();
      const caller = callerWith(held, ref.secretId);
      const stored = certificateOf(ref.secretId);

      expect(await outcomeOf(() => run(manager, ref, caller))).toStrictEqual({
        answer: code,
        status: code === ErrorCode.SECRET_NOT_FOUND ? 404 : 403,
        requests: [],
        rows: told([refusedAhead(rekey, ErrorCode.ACCESS_DENIED, lacks)], ref.secretId, caller),
      });
      expect(certificateOf(ref.secretId)).toStrictEqual(stored);
    },
  );

  const binding = ({ refused }: State): State["refused"] =>
    rekey && refused?.renewalOnly ? undefined : refused;
  const keyRead = rekey ? [] : [STORED_KEY];

  it.each(
    STATES.flatMap((state) => {
      const refused = binding(state);
      return refused === undefined
        ? []
        : PASSING.map((who) => ({ ...state, ...who, code: refused.code, refused }));
    }),
  )(
    "$state under $who is refused $code with no request to the CA",
    async ({ make, who, refused }) => {
      const ref = await make();
      const caller = callerOf(who, ref.secretId);
      const stored = certificateOf(ref.secretId);

      expect(await outcomeOf(() => run(manager, ref, caller))).toStrictEqual({
        answer: refused.code,
        status: refused.status,
        requests: [],
        rows: told(
          [...(refused.keyRead ? [STORED_KEY] : []), refusedAhead(rekey, refused.code)],
          ref.secretId,
          caller,
        ),
      });
      expect(certificateOf(ref.secretId)).toStrictEqual(stored);
    },
  );

  it.each(
    STATES.filter((state) => binding(state) === undefined && state.ends === undefined).flatMap(
      (state) => PASSING.map((who) => ({ ...state, ...who })),
    ),
  )("$state under $who is served with one issuance", async ({ make, who }) => {
    const ref = await make();
    const caller = callerOf(who, ref.secretId);
    const stored = certificateOf(ref.secretId);

    expect(await outcomeOf(() => run(manager, ref, caller))).toStrictEqual({
      answer: "served",
      status: 200,
      requests: served,
      rows: told([...keyRead, ACCOUNT, MATERIAL, ...keyRead, landed(rekey)], ref.secretId, caller),
    });
    expect(certificateOf(ref.secretId)).not.toEqual(stored);
  });

  it.each(
    STATES.flatMap(({ ends, ...state }) =>
      ends === undefined ? [] : PASSING.map((who) => ({ ...state, ...who, ends })),
    ),
  )(
    "$state under $who is refused CERT_ACME_FAILED by the manager behind the preflight, with no request to the CA and one failed cert.renew row",
    async ({ make, who, ends }) => {
      const ref = await make();
      const caller = callerOf(who, ref.secretId);

      expect(await outcomeOf(() => run(manager, ref, caller))).toStrictEqual({
        answer: ErrorCode.CERT_ACME_FAILED,
        status: 502,
        requests: [],
        rows: told(
          [...keyRead, ends, orderEnded(rekey, ErrorCode.CERT_ACME_FAILED)],
          ref.secretId,
          caller,
        ),
      });
    },
  );
});

describe("a renewal: two faults at once, and what a caller without grants is told", () => {
  const renewal = OPERATIONS[0] as (typeof OPERATIONS)[number];

  it("a caller without a grant on an API key reads what an unknown handle is answered, byte for byte", async () => {
    const name = fresh();
    const handle = `secret://${name}`;
    const caller = callerWith([]);
    const renew = async (): Promise<unknown> =>
      manager.renewCertificate(
        await engine.resolveSecretId(handle, caller, AuditEventType.CERT_RENEW),
        { caller, handle, httpPort },
      );
    const answerOf = async (): Promise<unknown> => {
      const err = await expectVaultError(renew, ErrorCode.SECRET_NOT_FOUND);
      return { text: String(err), status: err.statusCode, details: err.details };
    };

    const unknown = await answerOf();
    await plain(name);

    expect(await answerOf()).toStrictEqual(unknown);
  });

  it.each([
    {
      fault: "a revoked certificate without an account",
      make: async () => {
        const ref = await imported();
        await engine.revokeSecret(ref.handle);
        return ref;
      },
      code: ErrorCode.SECRET_REVOKED,
      status: 410,
      rows: [] as Told[],
    },
    {
      fault: "a stored key that does not parse beside no account",
      make: async () => {
        const ref = await imported();
        storeText(ref.secretId, "private_key", UNPARSEABLE_KEY);
        return ref;
      },
      code: ErrorCode.VAULT_CORRUPTED,
      status: 500,
      rows: [STORED_KEY],
    },
    {
      fault: "a revoked API key",
      make: async () => {
        const ref = await plain();
        await engine.revokeSecret(ref.handle);
        return ref;
      },
      code: ErrorCode.CERT_NOT_CONFIGURED,
      status: 400,
      rows: [],
    },
  ])("$fault is refused $code, $status", async ({ make, code, status, rows }) => {
    const ref = await make();

    expect(await outcomeOf(() => renewal.run(manager, ref))).toStrictEqual({
      answer: code,
      status,
      requests: [],
      rows: told([...rows, refusedAhead(false, code)], ref.secretId, undefined),
    });
  });

  it.each([
    {
      fault: "a revoked certificate",
      make: async () => {
        const ref = await issued();
        await engine.revokeSecret(ref.handle);
        return ref;
      },
      code: ErrorCode.SECRET_REVOKED,
      status: 410,
    },
    {
      fault: "a stored key that does not parse",
      make: () => withKey(UNPARSEABLE_KEY),
      code: ErrorCode.VAULT_CORRUPTED,
      status: 500,
    },
  ])(
    "$fault is refused $code, $status, where the CA is not reached",
    async ({ make, code, status }) => {
      const down = new CertManager(engine, {
        directoryUrl: `http://127.0.0.1:${String(await deadPort())}/directory`,
      });
      const active = await issued();
      await expectVaultError(() => renewal.run(down, active), ErrorCode.CERT_ACME_FAILED);

      expect(await outcomeOf(async () => renewal.run(down, await make()))).toMatchObject({
        answer: code,
        status,
      });
    },
  );
});

describe("the scheduler: each attempt leaves its own rows, and a round its one summary", () => {
  /** A certificate that is due until the row ends. */
  async function due(): Promise<string> {
    const { secretId } = await issued({ autoRenew: true });
    onTestFinished(() =>
      edit("UPDATE certificates SET auto_renew = 0 WHERE secret_id = ?", secretId),
    );
    edit(
      "UPDATE certificates SET not_before = ?, not_after = ? WHERE secret_id = ?",
      Date.now() - 80 * DAY_MS,
      Date.now() + DAY_MS,
      secretId,
    );
    return secretId;
  }

  /** A scheduler whose responder listens on `port`, its two pauses between the attempts ended at once. */
  function schedulerOn(port: number): { scheduler: RenewalScheduler; reported: unknown[] } {
    const real = globalThis.setTimeout;
    // Every other timer, the HTTP client's among them, as it is.
    vi.spyOn(globalThis, "setTimeout").mockImplementation(((...[fn, ms, ...args]: unknown[]) =>
      Reflect.apply(real, globalThis, [
        fn,
        ms === 1_000 || ms === 4_000 ? 0 : ms,
        ...args,
      ])) as unknown as typeof setTimeout);
    const reported: unknown[] = [];
    const scheduler = new RenewalScheduler(
      engine,
      { renewCertificate: (id) => manager.renewCertificate(id, { httpPort: port }) },
      { onRenewError: (_id, err) => reported.push((err as VaultError).code) },
    );
    return { scheduler, reported };
  }

  const summary = (error: ErrorCode): Told => ({
    type: AuditEventType.CERT_RENEW,
    success: false,
    detail: { action: "scheduled_renewal", error },
  });
  const FAILED_ATTEMPT = [
    STORED_KEY,
    ACCOUNT,
    MATERIAL,
    orderEnded(false, ErrorCode.CERT_ACME_FAILED),
  ];

  it("places no order for a stored key that does not parse: three attempts, each refused ahead of the CA, and the round's one summary", async () => {
    const secretId = await due();
    storeText(secretId, "private_key", UNPARSEABLE_KEY);
    const { scheduler, reported } = schedulerOn(httpPort);

    const round = await outcomeOf(() => scheduler.tick());

    const attempt = [STORED_KEY, refusedAhead(false, ErrorCode.VAULT_CORRUPTED)];
    expect(round).toStrictEqual({
      answer: "served",
      status: 200,
      requests: [],
      rows: told(
        [...attempt, ...attempt, ...attempt, summary(ErrorCode.VAULT_CORRUPTED)],
        secretId,
        undefined,
      ),
    });
    expect(reported).toEqual([ErrorCode.VAULT_CORRUPTED]);
  });

  it("a round the CA refuses writes thirteen rows: three attempts of three reads and one failed row, and the summary", async () => {
    const secretId = await due();
    const { scheduler, reported } = schedulerOn(await freePort());

    const { rows } = await outcomeOf(() => scheduler.tick());

    expect(rows).toHaveLength(13);
    expect(rows).toStrictEqual(
      told(
        [
          ...FAILED_ATTEMPT,
          ...FAILED_ATTEMPT,
          ...FAILED_ATTEMPT,
          summary(ErrorCode.CERT_ACME_FAILED),
        ],
        secretId,
        undefined,
      ),
    );
    expect(reported).toEqual([ErrorCode.CERT_ACME_FAILED]);
  });

  it("`renewNow` that the CA refuses leaves the rows of its three attempts and no summary", async () => {
    const secretId = await due();
    const { scheduler, reported } = schedulerOn(await freePort());

    const { answer, rows } = await outcomeOf(() => scheduler.renewNow(secretId));

    expect(answer).toBe(ErrorCode.CERT_ACME_FAILED);
    expect(rows).toStrictEqual(
      told([...FAILED_ATTEMPT, ...FAILED_ATTEMPT, ...FAILED_ATTEMPT], secretId, undefined),
    );
    expect(reported).toEqual([]);
  });
});

/** `cert.issue` without a secret: the preflight's refusal, or the import's behind the order. */
const notIssued = (name: string, action: string, error: ErrorCode): Told => ({
  type: AuditEventType.CERT_ISSUE,
  success: false,
  detail: { name, action, error },
  secretId: null,
});
const BEGUN: Told = {
  type: AuditEventType.VAULT_READ,
  success: true,
  detail: { operation: "acme_issue", found: false },
  secretId: null,
};

describe("an issuance: what the import would refuse is refused ahead of the CA", () => {
  interface Asked {
    name: string;
    project?: string;
    renewBeforeDays?: number;
  }

  const held = async (): Promise<Asked> => {
    const name = fresh();
    await plain(name);
    return { name };
  };

  const FAULTS: {
    fault: string;
    asked: () => Promise<Asked> | Asked;
    code: ErrorCode;
    status: number;
  }[] = [
    {
      fault: "renewBeforeDays out of range",
      asked: () => ({ name: fresh(), renewBeforeDays: 366 }),
      code: ErrorCode.INVALID_INPUT,
      status: 400,
    },
    {
      fault: "a malformed name",
      asked: () => ({ name: "no name" }),
      code: ErrorCode.INVALID_SECRET_NAME,
      status: 400,
    },
    {
      fault: "a malformed project",
      asked: () => ({ name: fresh(), project: "no project" }),
      code: ErrorCode.INVALID_PROJECT_NAME,
      status: 400,
    },
    { fault: "a taken name", asked: held, code: ErrorCode.DUPLICATE_SECRET, status: 409 },
    {
      fault: "renewBeforeDays out of range and a malformed name",
      asked: () => ({ name: "no name", renewBeforeDays: 0 }),
      code: ErrorCode.INVALID_INPUT,
      status: 400,
    },
    {
      fault: "a malformed name and a malformed project",
      asked: () => ({ name: "no name", project: "no project" }),
      code: ErrorCode.INVALID_SECRET_NAME,
      status: 400,
    },
  ];
  const issuer = (): CallerContext => callerWith([], undefined, ["create"]);

  it.each(FAULTS.flatMap((fault) => [true, false].map((token) => ({ ...fault, token }))))(
    "$fault: $code, $status, with no request to the CA and one failed cert.issue row, under a token: $token",
    async ({ asked, code, status, token }) => {
      const { name, ...more } = await asked();
      const caller = token ? issuer() : undefined;

      expect(
        await outcomeOf(() => manager.issueWithAcme(name, issueOptions({ ...more, caller }))),
      ).toStrictEqual({
        answer: code,
        status,
        requests: [],
        rows: told([notIssued(name, "acme_issue", code)], null, caller),
      });
    },
  );

  it("a taken name is told as such, 409, where the CA is not reached", async () => {
    const down = new CertManager(engine, {
      directoryUrl: `http://127.0.0.1:${String(await deadPort())}/directory`,
    });
    await expectVaultError(
      () => down.issueWithAcme(fresh(), issueOptions()),
      ErrorCode.CERT_ACME_FAILED,
    );
    const { name } = await held();

    const { answer, status, rows } = await outcomeOf(() =>
      down.issueWithAcme(name, issueOptions()),
    );

    expect([answer, status]).toStrictEqual([ErrorCode.DUPLICATE_SECRET, 409]);
    expect(rows).toStrictEqual(
      told([notIssued(name, "acme_issue", ErrorCode.DUPLICATE_SECRET)], null, undefined),
    );
  });

  it("the options' own tests stand first and leave no row", async () => {
    expect(
      await outcomeOf(() => manager.issueWithAcme("no name", issueOptions({ domains: [] }))),
    ).toStrictEqual({
      answer: ErrorCode.CERT_ACME_FAILED,
      status: 502,
      requests: [],
      rows: [],
    });
  });

  it("one that passes leaves the row of its read ahead of the CA's first request", async () => {
    const caller = issuer();
    const mark = lastRow();
    let first: Row[] | undefined;
    const watched = new CertManager(engine, {
      directoryUrl: ca.directoryUrl,
      fetchImpl: (...args) => {
        first ??= rowsSince(mark);
        return fetch(...args);
      },
    });

    await watched.issueWithAcme(fresh(), issueOptions({ caller }));

    expect(first).toStrictEqual(told([BEGUN], null, caller));
  });
});

/** A manager whose order `event` meets at the request `at`, by default the finalization, behind which the CA issues. */
function during(event: () => unknown, at = "/finalize/"): CertManager {
  return new CertManager(engine, {
    directoryUrl: ca.directoryUrl,
    fetchImpl: async (...args) => {
      if (String(args[0]).includes(at)) await event();
      return fetch(...args);
    },
  });
}

/** A manager that is told the CA's answer to the request `at` as `rewrite` gives it. */
function misread(at: string, rewrite: (answer: string) => string): CertManager {
  return new CertManager(engine, {
    directoryUrl: ca.directoryUrl,
    fetchImpl: async (...args) => {
      const res = await fetch(...args);
      return String(args[0]).includes(at) ? new Response(rewrite(await res.text()), res) : res;
    },
  });
}

describe("an order that ends ahead of its write leaves one failed row, by its place and not by its code", () => {
  interface Order {
    secretId: string | null;
    caller: CallerContext | undefined;
    reads: Told[];
    ended: (error: ErrorCode) => Told;
    run: (at: CertManager, port?: number) => Promise<unknown>;
  }
  const ORDERS: { operation: string; asked: string[]; order: (who: string) => Promise<Order> }[] = [
    {
      operation: "an issuance",
      asked: ON_A_NEW_ACCOUNT,
      order: async (who) => {
        const name = fresh();
        const caller = who === "no caller" ? undefined : callerWith([], undefined, ["create"]);
        return {
          secretId: null,
          caller,
          reads: [BEGUN],
          ended: (error) => notIssued(name, "acme_issue", error),
          run: (at, port = httpPort) =>
            at.issueWithAcme(name, issueOptions({ caller, httpPort: port })),
        };
      },
    },
    ...OPERATIONS.map(({ operation, rekey, served, run }) => ({
      operation,
      asked: served.slice(0, -ISSUED.length),
      order: async (who: string): Promise<Order> => {
        const ref = await issued();
        const caller = callerOf(who, ref.secretId);
        return {
          secretId: ref.secretId,
          caller,
          reads: [...(rekey ? [] : [STORED_KEY]), ACCOUNT, MATERIAL],
          ended: (error) => orderEnded(rekey, error),
          run: (at, port) => run(at, ref, caller, port),
        };
      },
    })),
  ];
  const UNDER = [{ who: "a token" }, { who: "no caller" }];

  it.each(ORDERS.flatMap((order) => UNDER.map((who) => ({ ...order, ...who }))))(
    "$operation under $who whose challenge the CA refuses: CERT_ACME_FAILED, 502",
    async ({ order, who, asked }) => {
      const { secretId, caller, reads, ended, run } = await order(who);
      const elsewhere = await freePort();

      expect(await outcomeOf(() => run(manager, elsewhere))).toStrictEqual({
        answer: ErrorCode.CERT_ACME_FAILED,
        status: 502,
        requests: asked,
        rows: told([...reads, ended(ErrorCode.CERT_ACME_FAILED)], secretId, caller),
      });
    },
  );

  it.each(ORDERS)(
    "$operation whose http-01 port is taken: CERT_ACME_FAILED, the order standing at the CA",
    async ({ order, asked }) => {
      const { secretId, caller, reads, ended, run } = await order("a token");
      const holder = createServer();
      onTestFinished(() => new Promise<void>((resolve) => void holder.close(() => resolve())));
      await new Promise<void>((resolve) => holder.listen(0, "0.0.0.0", resolve));

      expect(
        await outcomeOf(() => run(manager, (holder.address() as AddressInfo).port)),
      ).toStrictEqual({
        answer: ErrorCode.CERT_ACME_FAILED,
        status: 502,
        requests: asked.filter((path) => path !== "/chall/:id"),
        rows: told([...reads, ended(ErrorCode.CERT_ACME_FAILED)], secretId, caller),
      });
    },
  );

  it.each(ORDERS)(
    "$operation whose certificate the CA's answer does not close: CERT_INVALID, 400, though the CA has issued",
    async ({ order, asked }) => {
      const { secretId, caller, reads, ended, run } = await order("a token");
      const open = misread("/cert/", (chain) => chain.replaceAll("-----END CERTIFICATE-----", ""));

      expect(await outcomeOf(() => run(open))).toStrictEqual({
        answer: ErrorCode.CERT_INVALID,
        status: 400,
        requests: [...asked, ...ISSUED],
        rows: told([...reads, ended(ErrorCode.CERT_INVALID)], secretId, caller),
      });
    },
  );

  describe("the `dns01` callback", () => {
    /** The double offers no dns-01 challenge. */
    const overDns = (): CertManager =>
      misread("/authz/", (answer) => answer.replace('"http-01"', '"dns-01"'));
    const ENDINGS: { ending: string; thrown: unknown; code: ErrorCode }[] = [
      {
        ending: "throws an error of its own",
        thrown: Object.assign(new Error("zq-callback-text"), { code: "zq-callback-code" }),
        code: ErrorCode.INTERNAL_ERROR,
      },
      {
        ending: "is cancelled by its operator",
        thrown: VaultError.invalidInput("User cancelled"),
        code: ErrorCode.INVALID_INPUT,
      },
    ];

    it.each(ENDINGS)(
      "$ending: an issuance and a re-key pass that error on and record $code alone",
      async ({ thrown, code }) => {
        const dns01 = (): Promise<void> => Promise.reject(thrown as Error);
        const name = fresh();
        const { secretId } = await issued();

        const beforeIssuance = lastRow();
        await expect(
          overDns().issueWithAcme(name, issueOptions({ httpPort: undefined, dns01 })),
        ).rejects.toBe(thrown);
        expect(rowsSince(beforeIssuance)).toStrictEqual(
          told([BEGUN, notIssued(name, "acme_issue", code)], null, undefined),
        );

        const beforeRekey = lastRow();
        await expect(
          overDns().rekeyCertificate(secretId, { email: EMAIL, algorithm: "ec", dns01 }),
        ).rejects.toBe(thrown);
        expect(rowsSince(beforeRekey)).toStrictEqual(
          told([ACCOUNT, MATERIAL, orderEnded(true, code)], secretId, undefined),
        );
      },
    );
  });

  describe("ahead of the first request to the CA", () => {
    const column =
      (name: string, value: string | null) =>
      ({ secretId }: CertificateRef): void =>
        edit(`UPDATE certificates SET ${name} = ? WHERE secret_id = ?`, value, secretId);

    const FAULTS: {
      fault: string;
      spoil?: (ref: CertificateRef) => unknown;
      options?: () => CertManagerOptions;
      code: ErrorCode;
      status: number;
      renewalOnly?: true;
    }[] = [
      {
        fault: "no stored request",
        spoil: column("csr_pem", null),
        code: ErrorCode.CERT_CSR_FAILED,
        status: 500,
        renewalOnly: true,
      },
      {
        fault: "an unreadable stored certificate",
        spoil: column("certificate_pem", "no certificate"),
        code: ErrorCode.CERT_INVALID,
        status: 400,
      },
      {
        fault: "an account of an unknown CA",
        options: () => ({ fetchImpl: () => Promise.reject(new Error("a CA was asked")) }),
        code: ErrorCode.CERT_ACME_FAILED,
        status: 502,
      },
      {
        fault: "a required key exchange",
        spoil: ({ handle }) => engine.setInjectionPolicy(handle, { pq_key_exchange: true }),
        options: () => ({ directoryUrl: ca.directoryUrl, fetchImpl: fetch }),
        code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        status: 502,
      },
    ];

    it.each(
      OPERATIONS.flatMap((operation) =>
        FAULTS.filter(({ renewalOnly }) => !(operation.rekey && renewalOnly)).map((fault) => ({
          ...operation,
          ...fault,
        })),
      ),
    )("$operation with $fault: $code", async ({ rekey, run, spoil, options, code, status }) => {
      const ref = await issued();
      const caller = callerWith(["read", "rotate"], ref.secretId);
      await spoil?.(ref);
      const at = options === undefined ? manager : new CertManager(engine, options());

      expect(await outcomeOf(() => run(at, ref, caller))).toStrictEqual({
        answer: code,
        status,
        requests: [],
        rows: told(
          [...(rekey ? [] : [STORED_KEY]), ACCOUNT, MATERIAL, orderEnded(rekey, code)],
          ref.secretId,
          caller,
        ),
      });
    });

    it("an issuance whose request cannot be built of its domains: CERT_CSR_FAILED behind the check, 500", async () => {
      const name = fresh();

      expect(
        await outcomeOf(() =>
          manager.issueWithAcme(name, issueOptions({ domains: ["müller.example"] })),
        ),
      ).toStrictEqual({
        answer: ErrorCode.CERT_CSR_FAILED,
        status: 500,
        requests: [],
        rows: told(
          [BEGUN, notIssued(name, "acme_issue", ErrorCode.CERT_CSR_FAILED)],
          null,
          undefined,
        ),
      });
    });
  });

  it.each(ORDERS)(
    "$operation under which the vault is locked answers its own error and leaves no failed row",
    async ({ order }) => {
      const { reads, run } = await order("a token");
      const elsewhere = await freePort();
      const mark = lastRow();

      try {
        await expectVaultError(
          () =>
            run(
              during(() => engine.lock(), "/chall/"),
              elsewhere,
            ),
          ErrorCode.CERT_ACME_FAILED,
        );
      } finally {
        await engine.unlock("password");
      }

      expect(rowsSince(mark).map(({ type, success }) => [type, success])).toStrictEqual([
        ...reads.map(({ type }) => [type, true]),
        [AuditEventType.VAULT_LOCK, true],
        [AuditEventType.VAULT_UNLOCK, true],
      ]);
    },
  );

  it.each(ORDERS)(
    "$operation under which the vault is locked and which the CA then completes: VAULT_LOCKED, the certificate downloaded, no failed row",
    async ({ order, asked }) => {
      const { reads, run } = await order("a token");
      const mark = lastRow();
      const before = ca.requests.length;

      try {
        await expectVaultError(() => run(during(() => engine.lock())), ErrorCode.VAULT_LOCKED);
      } finally {
        await engine.unlock("password");
      }

      expect(requestsSince(before)).toStrictEqual([...asked, ...ISSUED]);
      expect(rowsSince(mark).map(({ type, success }) => [type, success])).toStrictEqual([
        ...reads.map(({ type }) => [type, true]),
        [AuditEventType.VAULT_LOCK, true],
        [AuditEventType.VAULT_UNLOCK, true],
      ]);
    },
  );

  it("an issuance under whose check the vault is locked: VAULT_LOCKED, no request to the CA, and no row of the check's", async () => {
    const mark = lastRow();
    const before = ca.requests.length;
    const { secretManager } = engine as unknown as {
      secretManager: { hasActiveSecret: (...args: unknown[]) => Promise<boolean> };
    };
    const hasActiveSecret = secretManager.hasActiveSecret.bind(secretManager);
    vi.spyOn(secretManager, "hasActiveSecret").mockImplementationOnce(async (...args) => {
      const taken = await hasActiveSecret(...args);
      await engine.lock();
      return taken;
    });

    try {
      await expectVaultError(
        () => manager.issueWithAcme(fresh(), issueOptions()),
        ErrorCode.VAULT_LOCKED,
      );
    } finally {
      await engine.unlock("password");
    }

    expect(requestsSince(before)).toStrictEqual([]);
    expect(rowsSince(mark).map(({ type, success }) => [type, success])).toStrictEqual([
      [AuditEventType.VAULT_LOCK, true],
      [AuditEventType.VAULT_UNLOCK, true],
    ]);
  });

  it.each(ORDERS)(
    "$operation whose failed row the store refuses answers that in place of its own error",
    async ({ order }) => {
      const { run } = await order("a token");
      const elsewhere = await freePort();
      statement(
        "CREATE TRIGGER refuse_failed BEFORE INSERT ON audit_log WHEN NEW.success = 0 BEGIN SELECT RAISE(ABORT, 'refused'); END",
      ).run();
      onTestFinished(() => void statement("DROP TRIGGER refuse_failed").run());

      const err = await expectVaultError(() => run(manager, elsewhere), ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe("the audit write failed unexpectedly");
    },
  );
});

describe("what ends while an order is held, or ahead of it", () => {
  const expire = (caller: CallerContext): void => {
    vi.setSystemTime(caller.token_expires_at as number);
  };

  it.each(OPERATIONS)(
    "$operation whose token expires while the order is held loses the certificate: TOKEN_EXPIRED, one failed row, nothing stored",
    async ({ rekey, served, run }) => {
      const ref = await issued();
      const caller = callerWith(["read", "rotate"], ref.secretId);
      const stored = engine.getCertificatePem(ref.secretId);

      expect(
        await outcomeOf(() =>
          run(
            during(() => expire(caller)),
            ref,
            caller,
          ),
        ),
      ).toStrictEqual({
        answer: ErrorCode.TOKEN_EXPIRED,
        status: 401,
        requests: served,
        rows: told(
          [
            ...(rekey ? [] : [STORED_KEY]),
            ACCOUNT,
            MATERIAL,
            refusedBehind(rekey, ErrorCode.TOKEN_EXPIRED),
          ],
          ref.secretId,
          caller,
        ),
      });
      expect(engine.getCertificatePem(ref.secretId)).toEqual(stored);
    },
  );

  it("an issuance whose token expires while the order is held loses the certificate: TOKEN_EXPIRED, the import's failed row, no secret", async () => {
    const caller = callerWith([], undefined, ["create"]);
    const name = fresh();

    const lost = await outcomeOf(() =>
      during(() => expire(caller)).issueWithAcme(name, issueOptions({ caller })),
    );

    expect(lost.requests.filter((path) => path === "/cert/:id")).toHaveLength(1);
    expect([lost.answer, lost.status]).toStrictEqual([ErrorCode.TOKEN_EXPIRED, 401]);
    expect(lost.rows).toStrictEqual(
      told([BEGUN, notIssued(name, "import_certificate", ErrorCode.TOKEN_EXPIRED)], null, caller),
    );
    expect(engine.listSecrets().map((secret) => secret.name)).not.toContain(name);
  });

  it("a name taken while the order is held still loses the certificate, with the import's own row", async () => {
    const name = fresh();
    const taking = during(() => plain(name));

    const lost = await outcomeOf(() => taking.issueWithAcme(name, issueOptions()));

    expect(lost.requests.filter((path) => path === "/cert/:id")).toHaveLength(1);
    expect(lost).toMatchObject({ answer: ErrorCode.DUPLICATE_SECRET, status: 409 });
    expect(lost.rows.filter(({ type }) => type === AuditEventType.CERT_ISSUE)).toStrictEqual(
      told([notIssued(name, "import_certificate", ErrorCode.DUPLICATE_SECRET)], null, undefined),
    );
  });

  it("a secret revoked while the order is held: SECRET_REVOKED with the write's row, which says that the CA issued", async () => {
    const ref = await issued();
    const revoking = during(() => engine.revokeSecret(ref.handle));

    const lost = await outcomeOf(() => revoking.renewCertificate(ref.secretId, { httpPort }));

    expect(lost).toMatchObject({ answer: ErrorCode.SECRET_REVOKED, status: 410 });
    expect(lost.rows.filter(({ type }) => type === AuditEventType.CERT_RENEW)).toStrictEqual(
      told([refusedBehind(false, ErrorCode.SECRET_REVOKED)], ref.secretId, undefined),
    );
  });

  it("a renewal whose stored request is another key's is refused CERT_PRIVATE_KEY_MISMATCH at the write, with the write's row alone", async () => {
    const { secretId } = await issued();
    const { privateKeyPem } = generateCertKeyPair({ algorithm: "ec" });
    const { pem } = buildCsr({ privateKeyPem, commonName: "localhost", sans: ["localhost"] });
    edit("UPDATE certificates SET csr_pem = ? WHERE secret_id = ?", pem, secretId);

    const { answer, rows } = await outcomeOf(() =>
      manager.renewCertificate(secretId, { httpPort }),
    );

    expect(answer).toBe(ErrorCode.CERT_PRIVATE_KEY_MISMATCH);
    expect(rows).toStrictEqual(
      told(
        [
          STORED_KEY,
          ACCOUNT,
          MATERIAL,
          STORED_KEY,
          refusedBehind(false, ErrorCode.CERT_PRIVATE_KEY_MISMATCH),
        ],
        secretId,
        undefined,
      ),
    );
  });

  const ENDS = [
    {
      ended: "revoked",
      code: ErrorCode.TOKEN_REVOKED,
      end: (caller: CallerContext): void => engine.revokeToken(caller.token_id as string),
    },
    { ended: "expired", code: ErrorCode.TOKEN_EXPIRED, end: expire },
  ];

  it.each(OPERATIONS.flatMap((operation) => ENDS.map((end) => ({ ...operation, ...end }))))(
    "$operation under a token that has $ended is refused $code with no request to the CA",
    async ({ rekey, run, code, end }) => {
      const ref = await issued();
      const caller = callerWith(["read", "rotate"], ref.secretId);
      end(caller);

      expect(await outcomeOf(() => run(manager, ref, caller))).toStrictEqual({
        answer: code,
        status: 401,
        requests: [],
        rows: told([refusedAhead(rekey, code)], ref.secretId, caller),
      });
    },
  );

  it.each(ENDS)(
    "an issuance under a token that has $ended is refused $code with no request to the CA",
    async ({ code, end }) => {
      const caller = callerWith([], undefined, ["create"]);
      const name = fresh();
      end(caller);

      expect(
        await outcomeOf(() => manager.issueWithAcme(name, issueOptions({ caller }))),
      ).toStrictEqual({
        answer: code,
        status: 401,
        requests: [],
        rows: told([notIssued(name, "acme_issue", code)], null, caller),
      });
    },
  );
});
