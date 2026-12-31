import { X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, Permission, TokenPrincipalType } from "@harpoc/shared";
import {
  AAD_CERT_PRIVATE_KEY,
  AuditEventType,
  auditScopeFromToken,
  callerFromToken,
  ErrorCode,
  MAX_PEM_TEXT_BYTES,
  SecretStatus,
  SecretType,
  tokenScopeRefusal,
  VaultError,
} from "@harpoc/shared";
import {
  allZero,
  atInfinity,
  expectAbsent,
  expectVaultError,
  overPublicKey,
} from "@harpoc/test-utils";
import { PROXY_CA_CLASSICAL_HANDLE, PROXY_CA_HANDLE, VaultEngine } from "./vault-engine.js";
import type { CreateProxyCaInput } from "./vault-engine.js";
import type { DecryptedAuditEvent } from "./audit/audit-query.js";
import { decryptedAads, decryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import { nonReadAuditCount, registerAgents, storeOf } from "./__fixtures__/engine-seams.js";
import { nameIndex } from "./__fixtures__/name-index-stub.js";
import { agent, quiet } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);
vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
  (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
);

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");
const HOSTS = ["api.github.com", "127.0.0.1"];

/** `proxy-ca-pq` and `proxy-ca-classical` are `createCa`'s, ML-DSA-65 and P-384, the second ending first; `proxy-ca` is a P-256 CA of before. */
function ca(name: string): CreateProxyCaInput {
  return {
    certPem: fx(`${name}-intermediate.pem`),
    keyPem: fx(`${name}-intermediate-key.pem`),
    rootPem: fx(`${name}-root.pem`),
    hosts: HOSTS,
  };
}

const PRIMARY = ca("proxy-ca-pq");
const CLASSICAL = { ...ca("proxy-ca-classical"), classical: true };
const P256 = ca("proxy-ca");
const PRIMARY_CERT = new X509Certificate(PRIMARY.certPem);
const PRIMARY_ROOT = new X509Certificate(PRIMARY.rootPem);
const CLASSICAL_CERT = new X509Certificate(CLASSICAL.certPem);
const CLASSICAL_ROOT = new X509Certificate(CLASSICAL.rootPem);
const CLASSICAL_END = CLASSICAL_CERT.validToDate.getTime();
/** A certificate on the classical CA's key that ends in 2046, ten years after the primary. */
const LATER = fx("proxy-ca-classical-later.pem");
const NO_CA = fx("no-subject-cert.pem");
const EXPIRED = fx("expired-cert.pem");
const UNPARSEABLE = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
/** On a key that node reads and cannot write: what names it is asked nowhere. */
const AT_INFINITY = overPublicKey(
  CLASSICAL.certPem,
  atInfinity(
    new X509Certificate(CLASSICAL.certPem).publicKey.export({ type: "spki", format: "der" }),
  ),
);
const CLASSICAL_KEY_BODY = CLASSICAL.keyPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");

let tempDir: string;
let engine: VaultEngine;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-ca-two-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  vi.restoreAllMocks();
  resetDecrypted();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** Cases for a `%s` title, which vitest neither quotes nor cuts as it does `$label`. */
const titled = <T extends { label: string; code?: ErrorCode }>(cases: readonly T[]) =>
  cases.map((entry): [string, T] => [
    entry.code === undefined ? entry.label : `${entry.label}: ${entry.code}`,
    entry,
  ]);

const primaryId = (): Promise<string> => engine.resolveSecretId(PROXY_CA_HANDLE);
const classicalId = (): Promise<string> => engine.resolveSecretId(PROXY_CA_CLASSICAL_HANDLE);

async function createBoth(): Promise<{ primary: string; classical: string }> {
  await engine.createProxyCa(PRIMARY);
  await engine.createProxyCa(CLASSICAL);
  return { primary: await primaryId(), classical: await classicalId() };
}

function statusOf(secretId: string): string | undefined {
  return storeOf(engine).getSecret(secretId)?.status;
}

/** Every secret with its status, every certificate row's secret and the two host rows. */
function stored(): unknown {
  const store = storeOf(engine);
  return {
    secrets: store.db.prepare("SELECT id, status FROM secrets ORDER BY id").all(),
    certificates: store.db.prepare("SELECT secret_id FROM certificates ORDER BY secret_id").all(),
    hosts: [store.getMeta("proxy_ca"), store.getMeta("proxy_ca_classical")],
  };
}

function rows(eventType: AuditEventType, secretId?: string): DecryptedAuditEvent[] {
  return engine.queryAudit({ eventType, secretId });
}

const failed = (eventType: AuditEventType): DecryptedAuditEvent[] =>
  rows(eventType).filter((row) => !row.success);

/** The revocations and issuances in the order they were written. */
function changes(): unknown[] {
  return engine
    .queryAudit({ limit: 1000 })
    .reverse()
    .filter(
      (row) =>
        row.event_type === AuditEventType.SECRET_REVOKE ||
        row.event_type === AuditEventType.CERT_ISSUE,
    )
    .map((row) => [row.event_type, row.secret_id, row.detail?.reason, row.success]);
}

function vaultReads(operation: string): unknown[] {
  return rows(AuditEventType.VAULT_READ)
    .filter((row) => row.detail?.operation === operation)
    .map((row) => row.detail);
}

/** The keys of certificates the call decrypts, and any other text it decrypts, by its AAD. */
async function decryptsOf(call: () => Promise<unknown>): Promise<string[]> {
  resetDecrypted();
  await call();
  return decryptedAads();
}

/** The nth audit row written from now fails. */
function failRow(nth: number): void {
  const store = storeOf(engine);
  const insert = store.insertAuditEvent.bind(store);
  let written = 0;
  vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
    written += 1;
    if (written === nth) throw new Error("audit unavailable");
    return insert(...args);
  });
}

/** What another process commits just before the engine's next transaction begins. */
function commitBeforeNextTransaction(commit: () => void): void {
  const store = storeOf(engine);
  const transaction = store.transaction.bind(store);
  vi.spyOn(store, "transaction").mockImplementationOnce((fn) => {
    commit();
    return transaction(fn);
  });
}

function rewriteClassicalMeta(change: {
  secret_id?: string;
  primary_id?: string;
  hosts?: string[];
  unconstrained?: boolean;
}): void {
  const store = storeOf(engine);
  const meta = JSON.parse(store.getMeta("proxy_ca_classical") ?? "") as object;
  store.setMeta("proxy_ca_classical", JSON.stringify({ ...meta, ...change }));
}

function setStatus(secretId: string, status: SecretStatus): void {
  storeOf(engine).updateSecret(secretId, { status, updated_at: Date.now() });
}

/** The primary's status alone, as a binary that knows no classical CA leaves it. */
function endPrimaryAlone(secretId: string): void {
  setStatus(secretId, SecretStatus.REVOKED);
}

function endAt(secretId: string, notAfter: number): void {
  storeOf(engine).updateCertificate(secretId, { not_after: notAfter });
}

/** The answer to a classical creation where a secret that is no classical CA holds its name. */
const NAME_HELD =
  "A secret that is no Harpoc CA holds the name harpoc-ca-classical; harpoc secret delete secret://harpoc-ca-classical frees it, --force does not";
/** The answer to a primary's creation where a secret that the `proxy_ca` row does not name holds its name. */
const PRIMARY_NAME_HELD =
  "A secret that is no Harpoc CA holds the name harpoc-ca; harpoc secret delete secret://harpoc-ca frees it, --force does not";

async function ownSecret(name: string): Promise<void> {
  await engine.createSecret({
    name,
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from("own")),
  });
}

/** A classical CA beside a P-256 primary, which no creation makes; the algorithm alone is wrong. */
async function classicalBesideP256(): Promise<{ primary: string; classical: string }> {
  await engine.createProxyCa(P256);
  const { secretId } = await engine.importCertificate("harpoc-ca-classical", CLASSICAL.keyPem, {
    certificatePem: CLASSICAL.certPem,
    chainPem: CLASSICAL.rootPem,
  });
  const primary = await primaryId();
  endAt(primary, CLASSICAL_END);
  storeOf(engine).setMeta(
    "proxy_ca_classical",
    JSON.stringify({
      secret_id: secretId,
      hosts: HOSTS,
      unconstrained: false,
      primary_id: primary,
    }),
  );
  return { primary, classical: secretId };
}

/** The states in which a stored classical CA is not the primary's, or cannot be read: a load answers `none`. */
const UNSERVED: {
  label: string;
  arrange: () => Promise<{ primary: string; classical: string }>;
  parses: boolean;
}[] = [
  {
    label: "a host list that is not the primary's",
    arrange: async () => {
      const ids = await createBoth();
      rewriteClassicalMeta({ hosts: ["api.github.com"] });
      return ids;
    },
    parses: true,
  },
  {
    label: "another constraint mode than the primary's",
    arrange: async () => {
      const ids = await createBoth();
      rewriteClassicalMeta({ unconstrained: true });
      return ids;
    },
    parses: true,
  },
  { label: "a primary on EC P-256", arrange: classicalBesideP256, parses: true },
  {
    label: "a host row that names another primary than the live one",
    arrange: async () => {
      const ids = await createBoth();
      rewriteClassicalMeta({ primary_id: ids.classical });
      return ids;
    },
    parses: true,
  },
  {
    label: "a host row that names no primary",
    arrange: async () => {
      const ids = await createBoth();
      rewriteClassicalMeta({ primary_id: undefined });
      return ids;
    },
    parses: true,
  },
  {
    label: "a certificate attached later that ends after the primary",
    arrange: async () => {
      const ids = await createBoth();
      storeOf(engine).updateCertificate(ids.classical, {
        certificate_pem: LATER,
        chain_pem: LATER,
        not_after: new X509Certificate(LATER).validToDate.getTime(),
      });
      return ids;
    },
    parses: true,
  },
  {
    label: "a key that is not EC P-384",
    arrange: async () => {
      const ids = await createBoth();
      storeOf(engine).updateCertificate(ids.classical, {
        certificate_pem: P256.certPem,
        chain_pem: P256.rootPem,
      });
      return ids;
    },
    parses: true,
  },
  {
    label: "a host list that is not the primary's, its own end passed",
    arrange: async () => {
      const ids = await createBoth();
      rewriteClassicalMeta({ hosts: ["api.github.com"] });
      endAt(ids.classical, Date.now() - 1);
      return ids;
    },
    parses: true,
  },
  {
    label: "a certificate that does not parse",
    arrange: async () => {
      const ids = await createBoth();
      storeOf(engine).updateCertificate(ids.classical, { certificate_pem: UNPARSEABLE });
      return ids;
    },
    parses: false,
  },
  {
    label: "a certificate that names the point at infinity",
    arrange: async () => {
      const ids = await createBoth();
      storeOf(engine).updateCertificate(ids.classical, { certificate_pem: AT_INFINITY });
      return ids;
    },
    parses: false,
  },
  {
    label: "a root that does not parse",
    arrange: async () => {
      const ids = await createBoth();
      storeOf(engine).updateCertificate(ids.classical, { chain_pem: UNPARSEABLE });
      return ids;
    },
    parses: false,
  },
];

describe("createProxyCa({ classical: true }) — secret://harpoc-ca-classical", () => {
  it("beside a live ML-DSA-65 primary: stored as a second certificate secret with a host row of its own, its cert.issue row with action proxy_ca_init and classical: true, no key in a row or the answer", async () => {
    await engine.createProxyCa(PRIMARY);
    const primary = await primaryId();
    const primaryRow = storeOf(engine).getMeta("proxy_ca");

    const created = await engine.createProxyCa(CLASSICAL);
    const classical = await classicalId();

    expectAbsent(JSON.stringify(created), CLASSICAL_KEY_BODY.slice(0, 40));
    expectAbsent(
      JSON.stringify(engine.queryAudit({ limit: 1000 })),
      CLASSICAL_KEY_BODY.slice(0, 40),
    );
    expect(created).toEqual({
      handle: PROXY_CA_CLASSICAL_HANDLE,
      hosts: HOSTS,
      unconstrained: false,
      notAfter: CLASSICAL_END,
      fingerprint256: CLASSICAL_CERT.fingerprint256,
      rootNotAfter: CLASSICAL_ROOT.validToDate.getTime(),
      rootFingerprint256: CLASSICAL_ROOT.fingerprint256,
      keyAlgorithm: "EC P-384",
      keyClass: "classical",
      replaced: false,
      classicalRevoked: false,
    });
    expect(statusOf(primary)).toBe(SecretStatus.ACTIVE);
    expect(storeOf(engine).getMeta("proxy_ca")).toBe(primaryRow);
    expect(JSON.parse(storeOf(engine).getMeta("proxy_ca_classical") ?? "")).toEqual({
      secret_id: classical,
      hosts: HOSTS,
      unconstrained: false,
      primary_id: primary,
    });
    expect(engine.getCertificateStatus(classical).auto_renew).toBe(false);
    expect(rows(AuditEventType.CERT_ISSUE, classical).map((row) => row.detail)).toEqual([
      {
        handle: PROXY_CA_CLASSICAL_HANDLE,
        action: "proxy_ca_init",
        subject: CLASSICAL_CERT.subject,
        not_after: CLASSICAL_END,
        key_algorithm: "EC P-384",
        acme: false,
        acme_account: false,
        hosts: HOSTS,
        unconstrained: false,
        classical: true,
      },
    ]);
  });

  it("beside an unconstrained primary: takes its flag, may end when the primary does, and is live", async () => {
    await engine.createProxyCa({ ...PRIMARY, unconstrained: true });
    endAt(await primaryId(), CLASSICAL_END);

    await expect(
      engine.createProxyCa({ ...CLASSICAL, unconstrained: true }),
    ).resolves.toMatchObject({ unconstrained: true, notAfter: CLASSICAL_END });
    expect((await engine.proxyCaStatus()).map((ca) => ca.state)).toEqual(["live", "live"]);
  });

  it.each(
    titled<{
      label: string;
      arrange: () => Promise<unknown>;
      input?: Partial<CreateProxyCaInput>;
      code: ErrorCode;
      text: string | RegExp;
    }>([
      {
        label: "without a live primary",
        arrange: async () => undefined,
        code: ErrorCode.CERT_NOT_CONFIGURED,
        text: VaultError.proxyClassicalCaNotConfigured("no-primary").message,
      },
      {
        label: "beside a revoked primary",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          await engine.revokeSecret(PROXY_CA_HANDLE);
        },
        code: ErrorCode.CERT_NOT_CONFIGURED,
        text: VaultError.proxyClassicalCaNotConfigured("no-primary").message,
      },
      {
        label: "beside an EC P-256 primary",
        arrange: () => engine.createProxyCa(P256),
        code: ErrorCode.INVALID_INPUT,
        text: /beside an ML-DSA-65 CA alone.*harpoc proxy ca init --force/,
      },
      {
        label: "beside an expired primary",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          endAt(await primaryId(), Date.now() - 1);
        },
        code: ErrorCode.CERT_EXPIRED,
        text: /^The Harpoc CA \(secret:\/\/harpoc-ca\) expired at /,
      },
      {
        label: "of a key that is not EC P-384 but EC P-256",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: P256,
        code: ErrorCode.CERT_INVALID,
        text: /key is not an EC P-384 key$/,
      },
      {
        label: "of a key that is not EC P-384 but ML-DSA-65",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: PRIMARY,
        code: ErrorCode.CERT_INVALID,
        text: /key is not an EC P-384 key$/,
      },
      {
        label: "of a host more than the primary's row holds",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { hosts: [...HOSTS, "example.com"] },
        code: ErrorCode.INVALID_INPUT,
        text: /takes the hosts of secret:\/\/harpoc-ca/,
      },
      {
        label: "of another host than the primary's row holds",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { hosts: ["api.github.com", "127.0.0.2"] },
        code: ErrorCode.INVALID_INPUT,
        text: /takes the hosts of secret:\/\/harpoc-ca/,
      },
      {
        label: "of the primary's hosts in another order",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { hosts: [...HOSTS].reverse() },
        code: ErrorCode.INVALID_INPUT,
        text: /takes the hosts of secret:\/\/harpoc-ca, in their order/,
      },
      {
        label: "of another flag than the primary's row holds",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { unconstrained: true },
        code: ErrorCode.INVALID_INPUT,
        text: /and its constraint mode$/,
      },
      {
        label: "of an end after the end the primary's row holds",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          endAt(await primaryId(), CLASSICAL_END - 1);
        },
        code: ErrorCode.INVALID_INPUT,
        text: /cannot end after secret:\/\/harpoc-ca, which ends at /,
      },
      {
        label: "beside a live classical CA",
        arrange: createBoth,
        code: ErrorCode.DUPLICATE_SECRET,
        text: VaultError.proxyClassicalCaExists().message,
      },
      {
        label: "where a secret of the user's own holds the name",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          await ownSecret("harpoc-ca-classical");
        },
        code: ErrorCode.DUPLICATE_SECRET,
        text: NAME_HELD,
      },
      {
        label: "where a classical CA whose host row is lost holds the name, with force",
        arrange: async () => {
          await createBoth();
          storeOf(engine).deleteMeta("proxy_ca_classical");
        },
        input: { force: true },
        code: ErrorCode.DUPLICATE_SECRET,
        text: NAME_HELD,
      },
      {
        label: "where a secret of the user's own holds the name, with force",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          await ownSecret("harpoc-ca-classical");
        },
        input: { force: true },
        code: ErrorCode.DUPLICATE_SECRET,
        text: NAME_HELD,
      },
      {
        label: "of another host than the primary's, with force over a live classical CA",
        arrange: createBoth,
        input: { hosts: ["api.github.com"], force: true },
        code: ErrorCode.INVALID_INPUT,
        text: /takes the hosts of secret:\/\/harpoc-ca/,
      },
      {
        label: "of no host",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { hosts: [] },
        code: ErrorCode.INVALID_INPUT,
        text: "the classical Harpoc CA needs at least one host: it takes the hosts of secret://harpoc-ca",
      },
      ...(
        [
          ["root", "a root that does not parse", UNPARSEABLE, "root PEM is not parseable"],
          ["root", "a root that is no CA", NO_CA, "root is not a CA (basicConstraints CA:TRUE)"],
          ["root", "a root that is not self-signed", CLASSICAL.certPem, "root is not self-signed"],
          [
            "root",
            "another root than its own",
            P256.rootPem,
            "certificate is not issued by its root",
          ],
          [
            "cert",
            "a certificate that does not parse",
            UNPARSEABLE,
            "certificate PEM is not parseable",
          ],
          [
            "cert",
            "a certificate that is no CA",
            NO_CA,
            "certificate is not a CA (basicConstraints CA:TRUE)",
          ],
        ] as const
      ).map(([which, label, pem, words]) => ({
        label: `of ${label}`,
        arrange: () => engine.createProxyCa(PRIMARY),
        input: which === "root" ? { rootPem: pem } : { certPem: pem },
        code: ErrorCode.CERT_INVALID,
        text: `Certificate invalid: the classical Harpoc CA's ${words}`,
      })),
      {
        label: "of an ended root",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { rootPem: EXPIRED },
        code: ErrorCode.CERT_EXPIRED,
        text: "Certificate expired: the classical Harpoc CA's root",
      },
      {
        label: "of an ended certificate",
        arrange: () => engine.createProxyCa(PRIMARY),
        input: { certPem: EXPIRED },
        code: ErrorCode.CERT_EXPIRED,
        text: "Certificate expired: the classical Harpoc CA's certificate",
      },
    ]),
  )(
    "refuses one %s, one failed cert.issue row, nothing stored or revoked",
    async (_label, { arrange, input, code, text }) => {
      await arrange();
      const before = stored();
      const revocations = rows(AuditEventType.SECRET_REVOKE).length;

      const err = await expectVaultError(
        () => engine.createProxyCa({ ...CLASSICAL, ...input }),
        code,
      );

      if (typeof text === "string") expect(err.message).toBe(text);
      else expect(err.message).toMatch(text);
      expect(stored()).toEqual(before);
      expect(rows(AuditEventType.SECRET_REVOKE)).toHaveLength(revocations);
      expect(failed(AuditEventType.CERT_ISSUE).map((row) => row.detail)).toEqual([
        {
          handle: PROXY_CA_CLASSICAL_HANDLE,
          action: "proxy_ca_init",
          classical: true,
          error: code,
        },
      ]);
    },
  );

  it("over a live classical CA, with force: it alone is replaced, the primary's id unchanged", async () => {
    const { primary, classical } = await createBoth();

    const created = await engine.createProxyCa({ ...CLASSICAL, force: true });

    expect(created).toMatchObject({ replaced: true, classicalRevoked: false });
    expect(await primaryId()).toBe(primary);
    const replacement = await classicalId();
    expect(replacement).not.toBe(classical);
    expect(changes().slice(2)).toEqual([
      [AuditEventType.SECRET_REVOKE, classical, undefined, true],
      [AuditEventType.CERT_ISSUE, replacement, undefined, true],
    ]);
    expect((await engine.loadProxyCa({ classical: true }))?.classical?.state).toBe("live");
  });

  it("over a live classical CA, with force: a secret.revoke row that cannot be written leaves it live, nothing stored", async () => {
    const { classical } = await createBoth();
    const before = stored();
    failRow(1);

    await expectUnwritten(() => engine.createProxyCa({ ...CLASSICAL, force: true }));

    expect(stored()).toEqual(before);
    expect(rows(AuditEventType.SECRET_REVOKE)).toEqual([]);
    expect(failed(AuditEventType.CERT_ISSUE)).toMatchObject([{ secret_id: classical }]);
  });

  it("over a classical CA that another process revokes first, with force: no secret.revoke row of its own, replaced: false", async () => {
    const { classical } = await createBoth();
    commitBeforeNextTransaction(() => setStatus(classical, SecretStatus.REVOKED));

    const created = await engine.createProxyCa({ ...CLASSICAL, force: true });

    expect(created).toMatchObject({ replaced: false, classicalRevoked: false });
    expect(changes().slice(2)).toEqual([
      [AuditEventType.CERT_ISSUE, await classicalId(), undefined, true],
    ]);
  });

  // The primary's revoke meets no classical CA then: the one under way is not stored yet.
  it.each([
    ["the classical name is looked up", 2],
    ["the import waits", 3],
  ])(
    "refuses one whose primary is revoked while %s: CERT_NOT_CONFIGURED, nothing stored",
    async (_label, wait) => {
      await engine.createProxyCa(PRIMARY);
      const held = nameIndex.hold(wait);
      const creating = quiet(engine.createProxyCa(CLASSICAL));
      try {
        await held.entered;
        await engine.revokeSecret(PROXY_CA_HANDLE);
      } finally {
        held.release();
      }

      await expectVaultError(() => creating, ErrorCode.CERT_NOT_CONFIGURED);
      expect(rows(AuditEventType.CERT_ISSUE).filter((row) => row.success)).toHaveLength(1);
      expect(storeOf(engine).getMeta("proxy_ca_classical")).toBeUndefined();
      expect(await engine.proxyCaStatus()).toEqual([]);
    },
  );
});

describe("planClassicalProxyCa", () => {
  const DAY_MS = 86_400_000;
  const TEN_DAYS = Date.UTC(2027, 0, 5);
  const TEN_DAYS_ISO = "2027-01-05T00:00:00.000Z";
  /** Ten days before that end; the clock of the rows that hold days against it. */
  const NOW = TEN_DAYS - 10 * DAY_MS;

  const NO_PRIMARY = VaultError.proxyClassicalCaNotConfigured("no-primary").message;
  const NOT_ML_DSA =
    "a classical Harpoc CA stands beside an ML-DSA-65 CA alone, and secret://harpoc-ca is of another algorithm; harpoc proxy ca init --force replaces it";
  const ENDED =
    "The Harpoc CA (secret://harpoc-ca) expired at 1970-01-01T00:00:01.000Z; harpoc proxy ca init --force issues a new one";
  const pastTheBound = (days: number): string =>
    `--days ${days}: the classical Harpoc CA is unconstrained as secret://harpoc-ca is, and an unconstrained CA lasts at most 30 days`;
  const pastTheEnd = (days: number): string =>
    `--days ${days}: the classical Harpoc CA cannot end after secret://harpoc-ca, which ends at ${TEN_DAYS_ISO}`;

  async function primaryEndingAt(
    end: number,
    input: CreateProxyCaInput = PRIMARY,
  ): Promise<string> {
    await engine.createProxyCa(input);
    const id = await primaryId();
    endAt(id, end);
    return id;
  }

  const NO_ROOT = "Certificate invalid: the Harpoc CA's stored root certificate is not parseable";

  /** A primary that ends in ten days and that `proxyCaStatus` refuses for its root. */
  async function primaryWithoutRoot(input: CreateProxyCaInput): Promise<void> {
    const id = await primaryEndingAt(TEN_DAYS, input);
    storeOf(engine).updateCertificate(id, { chain_pem: UNPARSEABLE });
  }

  /** Every audit row's event type, outcome and secret, read past the engine, whose own reads write rows. */
  function trail(): unknown[] {
    return storeOf(engine)
      .db.prepare("SELECT event_type, success, secret_id FROM audit_log ORDER BY id")
      .all();
  }

  it("beside a live primary: its hosts, its flag and its end, one secret.read row, nothing decrypted", async () => {
    await engine.createProxyCa({ ...PRIMARY, unconstrained: true });
    const primary = await primaryId();
    endAt(primary, TEN_DAYS);
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    const before = trail();
    let plan: unknown;

    expect(await decryptsOf(async () => (plan = await engine.planClassicalProxyCa()))).toEqual([]);

    expect(plan).toEqual({ hosts: HOSTS, unconstrained: true, primaryNotAfter: TEN_DAYS });
    expect(trail().slice(before.length)).toEqual([
      { event_type: AuditEventType.SECRET_READ, success: 1, secret_id: primary },
    ]);
    expect(rows(AuditEventType.SECRET_READ).map((row) => row.detail)).toEqual([
      { config: "certificate_pem" },
    ]);
  });

  it.each(
    titled<{ label: string; input: { days?: number } | undefined; unconstrained: boolean }>([
      { label: "days that end when the primary does", input: { days: 10 }, unconstrained: false },
      { label: "the same beside an unconstrained CA", input: { days: 10 }, unconstrained: true },
      { label: "an input without days", input: {}, unconstrained: false },
      { label: "days that are undefined", input: { days: undefined }, unconstrained: true },
    ]),
  )("takes %s", async (_label, { input, unconstrained }) => {
    await primaryEndingAt(TEN_DAYS, { ...PRIMARY, unconstrained });
    vi.spyOn(Date, "now").mockReturnValue(NOW);

    await expect(engine.planClassicalProxyCa(input)).resolves.toEqual({
      hosts: HOSTS,
      unconstrained,
      primaryNotAfter: TEN_DAYS,
    });
  });

  it("takes 30 days beside an unconstrained primary and more beside a constrained one", async () => {
    await engine.createProxyCa({ ...PRIMARY, unconstrained: true });
    await expect(engine.planClassicalProxyCa({ days: 30 })).resolves.toMatchObject({
      unconstrained: true,
    });

    await engine.createProxyCa({ ...PRIMARY, force: true });
    await expect(engine.planClassicalProxyCa({ days: 31 })).resolves.toMatchObject({
      unconstrained: false,
    });
  });

  it.each(
    titled<{
      label: string;
      arrange: () => Promise<unknown>;
      days?: number;
      code: ErrorCode;
      text: string;
    }>([
      {
        label: "without a primary",
        arrange: async () => undefined,
        code: ErrorCode.CERT_NOT_CONFIGURED,
        text: NO_PRIMARY,
      },
      {
        label: "beside a classical CA whose primary is gone",
        arrange: async () => endPrimaryAlone((await createBoth()).primary),
        code: ErrorCode.CERT_NOT_CONFIGURED,
        text: NO_PRIMARY,
      },
      {
        label: "beside an ended primary",
        arrange: () => primaryEndingAt(1_000),
        code: ErrorCode.CERT_EXPIRED,
        text: ENDED,
      },
      {
        label: "beside an EC P-256 primary",
        arrange: () => engine.createProxyCa(P256),
        code: ErrorCode.INVALID_INPUT,
        text: NOT_ML_DSA,
      },
      {
        label: "of 31 days beside an unconstrained primary",
        arrange: () => engine.createProxyCa({ ...PRIMARY, unconstrained: true }),
        days: 31,
        code: ErrorCode.INVALID_INPUT,
        text: pastTheBound(31),
      },
      {
        label: "of days that end after the primary",
        arrange: () => primaryEndingAt(TEN_DAYS),
        days: 11,
        code: ErrorCode.INVALID_INPUT,
        text: pastTheEnd(11),
      },
      {
        label: "beside an ended primary on EC P-256, by its end",
        arrange: () => primaryEndingAt(1_000, P256),
        code: ErrorCode.CERT_EXPIRED,
        text: ENDED,
      },
      {
        label: "of 31 days past the end of an unconstrained EC P-256 primary, by the algorithm",
        arrange: () => primaryEndingAt(TEN_DAYS, { ...P256, unconstrained: true }),
        days: 31,
        code: ErrorCode.INVALID_INPUT,
        text: NOT_ML_DSA,
      },
      {
        label: "of 31 days past an unconstrained primary's end, by the bound",
        arrange: () => primaryEndingAt(TEN_DAYS, { ...PRIMARY, unconstrained: true }),
        days: 31,
        code: ErrorCode.INVALID_INPUT,
        text: pastTheBound(31),
      },
      {
        label: "beside a harpoc-ca that is no vault-managed certificate",
        arrange: () => ownSecret("harpoc-ca"),
        code: ErrorCode.CERT_NOT_CONFIGURED,
        text: VaultError.certNotConfigured(PROXY_CA_HANDLE).message,
      },
      {
        label: "beside a primary without its host row",
        arrange: async () => {
          await createBoth();
          storeOf(engine).deleteMeta("proxy_ca");
        },
        code: ErrorCode.CERT_NOT_CONFIGURED,
        text: VaultError.certNotConfigured(PROXY_CA_HANDLE).message,
      },
      {
        label: "beside a primary whose certificate does not parse",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          storeOf(engine).updateCertificate(await primaryId(), { certificate_pem: UNPARSEABLE });
        },
        code: ErrorCode.CERT_INVALID,
        text: "Certificate invalid: the Harpoc CA's stored certificate is not parseable",
      },
      {
        label: "beside a primary whose certificate names the point at infinity",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          storeOf(engine).updateCertificate(await primaryId(), { certificate_pem: AT_INFINITY });
        },
        code: ErrorCode.CERT_INVALID,
        text: "Certificate invalid: the Harpoc CA's stored certificate is not parseable",
      },
      {
        label: "beside a primary whose root does not parse",
        arrange: () => primaryWithoutRoot(PRIMARY),
        code: ErrorCode.CERT_INVALID,
        text: NO_ROOT,
      },
      {
        label: "of days past the end of a primary whose root does not parse, by the root",
        arrange: () => primaryWithoutRoot(PRIMARY),
        days: 11,
        code: ErrorCode.CERT_INVALID,
        text: NO_ROOT,
      },
      {
        label: "of 31 days beside an unconstrained primary whose root does not parse, by the root",
        arrange: () => primaryWithoutRoot({ ...PRIMARY, unconstrained: true }),
        days: 31,
        code: ErrorCode.CERT_INVALID,
        text: NO_ROOT,
      },
      {
        label: "beside an EC P-256 primary whose root does not parse, by the root",
        arrange: () => primaryWithoutRoot(P256),
        code: ErrorCode.CERT_INVALID,
        text: NO_ROOT,
      },
    ]),
  )(
    "refuses one %s, with one failed cert.issue row and nothing else written",
    async (_label, { arrange, days, code, text }) => {
      await arrange();
      vi.spyOn(Date, "now").mockReturnValue(NOW);
      const before = stored();
      const rowsBefore = trail();

      const err = await expectVaultError(() => engine.planClassicalProxyCa({ days }), code);

      expect(err.message).toBe(text);
      expect(stored()).toEqual(before);
      expect(trail().slice(rowsBefore.length)).toEqual([
        { event_type: AuditEventType.CERT_ISSUE, success: 0, secret_id: null },
      ]);
      expect(failed(AuditEventType.CERT_ISSUE).map((row) => row.detail)).toEqual([
        {
          handle: PROXY_CA_CLASSICAL_HANDLE,
          action: "proxy_ca_init",
          classical: true,
          error: code,
        },
      ]);
    },
  );

  it.each([0, -1, 1.5, NaN])(
    "days that are no whole number of at least 1 are refused before the store is read, with no row: %s",
    async (days) => {
      await engine.createProxyCa(PRIMARY);
      const before = trail();
      const store = storeOf(engine);
      const reads = [
        vi.spyOn(store, "getMeta"),
        vi.spyOn(store, "getSecret"),
        vi.spyOn(store, "getSecretsByNameHmac"),
        vi.spyOn(store, "getCertificate"),
      ];

      const err = await expectVaultError(
        () => engine.planClassicalProxyCa({ days }),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message).toBe("CA validity must be a whole number of days, at least 1");
      for (const read of reads) expect(read).toHaveBeenCalledTimes(0);
      expect(trail()).toEqual(before);
    },
  );

  it("on a locked engine: malformed days are INVALID_INPUT, well-formed ones VAULT_LOCKED, neither with a row", async () => {
    await engine.createProxyCa(PRIMARY);
    await engine.lock();
    const before = trail();

    await expectVaultError(() => engine.planClassicalProxyCa({ days: 0 }), ErrorCode.INVALID_INPUT);
    await expectVaultError(() => engine.planClassicalProxyCa({ days: 1 }), ErrorCode.VAULT_LOCKED);

    expect(trail()).toEqual(before);
  });

  it.each(titled(UNSERVED.filter((state) => !state.parses)))(
    "a classical CA of %s does not stop the plan, which reads nothing of it, and is replaced with force",
    async (_label, { arrange }) => {
      const { primary, classical } = await arrange();
      await expectVaultError(() => engine.proxyCaStatus(), ErrorCode.CERT_INVALID);
      const store = storeOf(engine);
      const reads = [
        vi.spyOn(store, "getMeta"),
        vi.spyOn(store, "getSecret"),
        vi.spyOn(store, "getCertificate"),
      ];
      const before = trail();

      await expect(engine.planClassicalProxyCa({ days: 365 })).resolves.toEqual({
        hosts: HOSTS,
        unconstrained: false,
        primaryNotAfter: PRIMARY_CERT.validToDate.getTime(),
      });

      const asked = reads.flatMap((read) => read.mock.calls.map(([of]) => of));
      expect(asked).toContain(primary);
      expect(asked).not.toContain("proxy_ca_classical");
      expect(asked).not.toContain(classical);
      expect(trail().slice(before.length)).toEqual([
        { event_type: AuditEventType.SECRET_READ, success: 1, secret_id: primary },
      ]);

      await expect(engine.createProxyCa({ ...CLASSICAL, force: true })).resolves.toMatchObject({
        replaced: true,
      });
      expect(statusOf(classical)).toBe(SecretStatus.REVOKED);
      expect((await engine.proxyCaStatus()).map(({ role, state }) => [role, state])).toEqual([
        ["primary", "live"],
        ["classical", "live"],
      ]);
    },
  );

  it("a read row that cannot be written answers nothing, and is told as no refused creation", async () => {
    await engine.createProxyCa(PRIMARY);
    const before = trail();
    failRow(1);

    await expectUnwritten(() => engine.planClassicalProxyCa());

    expect(trail()).toEqual(before);
  });
});

describe("createProxyCa — a primary beside a classical CA", () => {
  it("both live: refused DUPLICATE_SECRET, one failed cert.issue row, nothing stored or revoked", async () => {
    await createBoth();
    const before = stored();

    await expectVaultError(() => engine.createProxyCa(PRIMARY), ErrorCode.DUPLICATE_SECRET);

    expect(stored()).toEqual(before);
    expect(rows(AuditEventType.SECRET_REVOKE)).toHaveLength(0);
    expect(failed(AuditEventType.CERT_ISSUE).map((row) => row.detail)).toEqual([
      {
        handle: PROXY_CA_HANDLE,
        action: "proxy_ca_init",
        error: ErrorCode.DUPLICATE_SECRET,
      },
    ]);
  });

  it("both live, with force: the classical CA revoked, then the primary, then the new primary issued", async () => {
    const { primary, classical } = await createBoth();

    const created = await engine.createProxyCa({ ...PRIMARY, force: true });

    expect(created).toMatchObject({
      keyAlgorithm: "ML-DSA-65",
      keyClass: "post-quantum",
      replaced: true,
      classicalRevoked: true,
    });
    expect(changes().slice(2)).toEqual([
      [AuditEventType.SECRET_REVOKE, classical, "primary_revoked", true],
      [AuditEventType.SECRET_REVOKE, primary, undefined, true],
      [AuditEventType.CERT_ISSUE, await primaryId(), undefined, true],
    ]);
    expect(rows(AuditEventType.SECRET_REVOKE).map((row) => row.detail)).toEqual([
      { handle: PROXY_CA_HANDLE, classical_revoked: true },
      { handle: PROXY_CA_CLASSICAL_HANDLE, reason: "primary_revoked" },
    ]);
    expect((await engine.loadProxyCa({ classical: true }))?.classical).toEqual({ state: "none" });
  });

  const overCap = (pem: string): string => pem.padEnd(MAX_PEM_TEXT_BYTES + 1);

  it.each(
    titled([
      {
        label: "the primary",
        input: { ...PRIMARY, certPem: overCap(PRIMARY.certPem) },
        detail: { handle: PROXY_CA_HANDLE },
      },
      {
        label: "the primary, its root not parseable",
        input: { ...PRIMARY, certPem: overCap(PRIMARY.certPem), rootPem: UNPARSEABLE },
        detail: { handle: PROXY_CA_HANDLE },
      },
      {
        label: "the classical CA",
        input: { ...CLASSICAL, certPem: overCap(CLASSICAL.certPem) },
        detail: { handle: PROXY_CA_CLASSICAL_HANDLE, classical: true },
      },
    ]),
  )(
    "both live, with force, a certificate text a byte over the cap: refused, both live, one failed cert.issue row (%s)",
    async (_label, { input, detail }) => {
      const { primary, classical } = await createBoth();
      const before = stored();

      const err = await expectVaultError(
        () => engine.createProxyCa({ ...input, force: true }),
        ErrorCode.CERT_INVALID,
      );

      expect(err.message).toBe(
        `Certificate invalid: certificate PEM is over ${MAX_PEM_TEXT_BYTES} bytes`,
      );
      expect([statusOf(classical), statusOf(primary)]).toEqual([
        SecretStatus.ACTIVE,
        SecretStatus.ACTIVE,
      ]);
      expect(stored()).toEqual(before);
      expect(rows(AuditEventType.SECRET_REVOKE)).toEqual([]);
      expect(changes().slice(2)).toEqual([[AuditEventType.CERT_ISSUE, null, undefined, false]]);
      expect(failed(AuditEventType.CERT_ISSUE).map((row) => row.detail)).toEqual([
        { ...detail, action: "proxy_ca_init", error: ErrorCode.CERT_INVALID },
      ]);
    },
  );

  it("a live classical CA whose primary is gone: revoked first, though nothing is forced", async () => {
    const { primary, classical } = await createBoth();
    endPrimaryAlone(primary);

    const created = await engine.createProxyCa(PRIMARY);

    expect(created).toMatchObject({ replaced: false, classicalRevoked: true });
    expect(changes().slice(2)).toEqual([
      [AuditEventType.SECRET_REVOKE, classical, "primary_revoked", true],
      [AuditEventType.CERT_ISSUE, await primaryId(), undefined, true],
    ]);
    expect(statusOf(classical)).toBe(SecretStatus.REVOKED);
  });

  it("a live classical CA beside a harpoc-ca without its host row, with force: refused, both live", async () => {
    const { primary, classical } = await createBoth();
    storeOf(engine).deleteMeta("proxy_ca");
    const before = stored();

    const err = await expectVaultError(
      () => engine.createProxyCa({ ...PRIMARY, force: true }),
      ErrorCode.DUPLICATE_SECRET,
    );

    expect(err.message).toBe(PRIMARY_NAME_HELD);
    expect([statusOf(classical), statusOf(primary)]).toEqual([
      SecretStatus.ACTIVE,
      SecretStatus.ACTIVE,
    ]);
    expect(stored()).toEqual(before);
    expect(changes().slice(2)).toEqual([[AuditEventType.CERT_ISSUE, null, undefined, false]]);
  });
});

describe("createProxyCa — what another call does to the classical CA while a primary is created", () => {
  /** A forced replacement of the primary held before its revoke, `during` run meanwhile. */
  async function replacedDuring(during: () => Promise<unknown>): Promise<unknown> {
    const held = nameIndex.hold(2);
    const forcing = quiet(engine.createProxyCa({ ...PRIMARY, force: true }));
    try {
      await held.entered;
      await during();
    } finally {
      held.release();
    }
    return forcing;
  }

  it("one stored meanwhile goes with the primary, and the answer says so", async () => {
    await engine.createProxyCa(PRIMARY);
    const primary = await primaryId();
    let classical = "";

    const created = await replacedDuring(async () => {
      await engine.createProxyCa(CLASSICAL);
      classical = await classicalId();
    });

    expect(created).toMatchObject({ replaced: true, classicalRevoked: true });
    expect(changes().slice(2)).toEqual([
      [AuditEventType.SECRET_REVOKE, classical, "primary_revoked", true],
      [AuditEventType.SECRET_REVOKE, primary, undefined, true],
      [AuditEventType.CERT_ISSUE, await primaryId(), undefined, true],
    ]);
  });

  it("one revoked meanwhile is not told as revoked by the creation, and has the one secret.revoke row", async () => {
    const { primary, classical } = await createBoth();

    const created = await replacedDuring(() => engine.revokeSecret(PROXY_CA_CLASSICAL_HANDLE));

    expect(created).toMatchObject({ replaced: true, classicalRevoked: false });
    expect(changes().slice(2)).toEqual([
      [AuditEventType.SECRET_REVOKE, classical, undefined, true],
      [AuditEventType.SECRET_REVOKE, primary, undefined, true],
      [AuditEventType.CERT_ISSUE, await primaryId(), undefined, true],
    ]);
  });

  it("one whose primary another process has stored by then stays: DUPLICATE_SECRET, no secret.revoke row", async () => {
    const { primary, classical } = await createBoth();
    endPrimaryAlone(primary);
    commitBeforeNextTransaction(() => setStatus(primary, SecretStatus.ACTIVE));

    await expectVaultError(() => engine.createProxyCa(PRIMARY), ErrorCode.DUPLICATE_SECRET);

    expect(statusOf(classical)).toBe(SecretStatus.ACTIVE);
    expect(rows(AuditEventType.SECRET_REVOKE)).toEqual([]);
  });
});

describe("a proxy_ca_classical row that names no classical CA", () => {
  it.each(
    titled([
      {
        label: "a secret that is no certificate",
        named: async () => {
          await ownSecret("own-key");
          return engine.resolveSecretId("secret://own-key");
        },
      },
      { label: "the primary's own secret", named: primaryId },
    ]),
  )(
    "naming %s: none at the load and no entry in the status, not revoked by a forced classical creation nor with the primary",
    async (_label, { named }) => {
      const { primary, classical } = await createBoth();
      const target = await named();
      rewriteClassicalMeta({ secret_id: target });
      const before = stored();
      let found: unknown;

      const decrypts = await decryptsOf(async () => {
        found = (await engine.loadProxyCa({ classical: true }))?.classical;
      });

      expect(decrypts).toEqual([AAD_CERT_PRIVATE_KEY(primary)]);
      expect(found).toEqual({ state: "none" });
      expect((await engine.proxyCaStatus()).map((ca) => ca.role)).toEqual(["primary"]);
      await expectVaultError(
        () => engine.createProxyCa({ ...CLASSICAL, force: true }),
        ErrorCode.DUPLICATE_SECRET,
      );
      expect(stored()).toEqual(before);

      await engine.revokeSecret(PROXY_CA_HANDLE);

      expect(rows(AuditEventType.SECRET_REVOKE).map((row) => row.secret_id)).toEqual([primary]);
      expect(statusOf(classical)).toBe(SecretStatus.ACTIVE);
      expect(statusOf(target)).toBe(
        target === primary ? SecretStatus.REVOKED : SecretStatus.ACTIVE,
      );
    },
  );
});

describe("revokeSecret — the two CAs", () => {
  const ALICE: CallerContext = {
    principal_type: "agent",
    principal_id: "alice",
    interface: "rest",
    remote_address: "127.0.0.1",
  };

  it("of the primary, both live: both revoked, the classical row first with reason primary_revoked and the caller, whose grant is on the primary alone", async () => {
    const { primary, classical } = await createBoth();
    registerAgents(engine, "alice");
    engine.grantPolicy(
      {
        secretId: primary,
        principalType: "agent",
        principalId: "alice",
        permissions: ["revoke"],
      },
      "test-admin",
    );

    await engine.revokeSecret(PROXY_CA_HANDLE, ALICE);

    expect([statusOf(classical), statusOf(primary)]).toEqual([
      SecretStatus.REVOKED,
      SecretStatus.REVOKED,
    ]);
    const byAlice = {
      event_type: AuditEventType.SECRET_REVOKE,
      principal_type: "agent",
      principal_id: "alice",
      ip_address: "127.0.0.1",
      success: true,
    };
    const revoked = rows(AuditEventType.SECRET_REVOKE).reverse();
    expect(revoked).toMatchObject([
      { ...byAlice, secret_id: classical },
      { ...byAlice, secret_id: primary },
    ]);
    expect(revoked.map((row) => row.detail)).toEqual([
      { handle: PROXY_CA_CLASSICAL_HANDLE, reason: "primary_revoked", interface: "rest" },
      { handle: PROXY_CA_HANDLE, classical_revoked: true, interface: "rest" },
    ]);
  });

  const HARPOC_CA_ALONE: {
    label: string;
    principalType: TokenPrincipalType;
    id: string;
    scope: Permission[];
    granted: Permission[];
  }[] = [
    {
      label: "an agent granted revoke on the primary",
      principalType: "agent",
      id: "alice",
      scope: ["revoke"],
      granted: ["revoke"],
    },
    {
      label: "a user with admin scope and no grant",
      principalType: "user",
      id: "operator",
      scope: ["admin"],
      granted: [],
    },
  ];

  it.each(titled(HARPOC_CA_ALONE))(
    "a caller whose name scope covers harpoc-ca alone ends the classical CA, which stands outside it: %s",
    async (_label, { principalType, id, scope, granted }) => {
      const { primary, classical } = await createBoth();
      if (principalType === "agent") registerAgents(engine, id);
      if (granted.length > 0) {
        engine.grantPolicy(
          { secretId: primary, principalType, principalId: id, permissions: granted },
          "test-admin",
        );
      }
      const token = engine.verifyToken(
        engine.createToken(id, scope, 60_000, { principalType, secrets: ["harpoc-ca"] }),
      );
      expect(
        ["harpoc-ca", "harpoc-ca-classical"].map((name) =>
          tokenScopeRefusal(token, undefined, name),
        ),
      ).toEqual([undefined, "secret"]);

      await engine.revokeSecret(PROXY_CA_HANDLE, callerFromToken(token, "rest"));

      expect([statusOf(classical), statusOf(primary)]).toEqual([
        SecretStatus.REVOKED,
        SecretStatus.REVOKED,
      ]);
      const byCaller = { principal_type: principalType, principal_id: id, success: true };
      const revoked = rows(AuditEventType.SECRET_REVOKE).reverse();
      expect(revoked).toMatchObject([
        { ...byCaller, secret_id: classical },
        { ...byCaller, secret_id: primary },
      ]);
      expect(revoked.map((row) => row.detail)).toEqual([
        { handle: PROXY_CA_CLASSICAL_HANDLE, reason: "primary_revoked", interface: "rest" },
        { handle: PROXY_CA_HANDLE, classical_revoked: true, interface: "rest" },
      ]);
    },
  );

  it("of the primary, both live: the answer says that the classical CA went with it", async () => {
    await createBoth();

    expect(await engine.revokeSecret(PROXY_CA_HANDLE)).toStrictEqual({ classicalRevoked: true });
  });

  it.each(
    titled([
      {
        label: "expired",
        state: "expired",
        change: (id: string) => endAt(id, Date.now() - 1),
      },
      {
        label: "expired, its secret marked so",
        state: "expired",
        change: (id: string) => {
          endAt(id, Date.now() - 1);
          setStatus(id, SecretStatus.EXPIRED);
        },
      },
      {
        label: "not served",
        state: "not-served",
        change: () => rewriteClassicalMeta({ hosts: ["api.github.com"] }),
      },
    ]),
  )(
    "of the primary, the classical CA %s: revoked with it, and the answer and the primary's row say so",
    async (_label, { state, change }) => {
      const { primary, classical } = await createBoth();
      change(classical);
      expect((await engine.proxyCaStatus()).map((entry) => [entry.role, entry.state])).toEqual([
        ["primary", "live"],
        ["classical", state],
      ]);

      expect(await engine.revokeSecret(PROXY_CA_HANDLE)).toStrictEqual({ classicalRevoked: true });

      expect([statusOf(classical), statusOf(primary)]).toEqual([
        SecretStatus.REVOKED,
        SecretStatus.REVOKED,
      ]);
      expect(
        rows(AuditEventType.SECRET_REVOKE)
          .reverse()
          .map((row) => row.detail),
      ).toEqual([
        { handle: PROXY_CA_CLASSICAL_HANDLE, reason: "primary_revoked" },
        { handle: PROXY_CA_HANDLE, classical_revoked: true },
      ]);
    },
  );

  it("of the primary, both live: an audit reader whose name scope covers harpoc-ca alone reads it on the primary's row, and not the classical CA's", async () => {
    const { primary } = await createBoth();
    await engine.revokeSecret(PROXY_CA_HANDLE);
    const reader = engine.verifyToken(
      engine.createToken("operator", ["admin"], 60_000, {
        principalType: "user",
        secrets: ["harpoc-ca"],
      }),
    );

    const seen = engine.queryAudit(
      { eventType: AuditEventType.SECRET_REVOKE },
      auditScopeFromToken(reader),
      callerFromToken(reader, "rest"),
    );

    expect(seen.map((row) => [row.secret_id, row.detail])).toEqual([
      [primary, { handle: PROXY_CA_HANDLE, classical_revoked: true }],
    ]);
  });

  it.each(
    titled([
      {
        label: "the classical CA, by itself",
        handle: PROXY_CA_CLASSICAL_HANDLE,
        arrange: createBoth,
      },
      {
        label: "a primary beside no classical CA",
        handle: PROXY_CA_HANDLE,
        arrange: () => engine.createProxyCa(PRIMARY),
      },
      {
        label: "a primary whose classical CA another process has revoked just before",
        handle: PROXY_CA_HANDLE,
        arrange: async () => {
          const { classical } = await createBoth();
          commitBeforeNextTransaction(() => setStatus(classical, SecretStatus.REVOKED));
        },
      },
      {
        label: "a harpoc-ca whose host row is gone, the classical CA live",
        handle: PROXY_CA_HANDLE,
        arrange: async () => {
          await createBoth();
          storeOf(engine).deleteMeta("proxy_ca");
        },
      },
      {
        label: "a secret of the user's own beside both",
        handle: "secret://own-key",
        arrange: async () => {
          await createBoth();
          await ownSecret("own-key");
        },
      },
    ]),
  )(
    "of %s: neither the answer nor its one row has the member",
    async (_label, { handle, arrange }) => {
      await arrange();

      expect(await engine.revokeSecret(handle)).toStrictEqual({});

      expect(rows(AuditEventType.SECRET_REVOKE).map((row) => row.detail)).toEqual([{ handle }]);
    },
  );

  it.each(
    titled([
      { label: "the classical CA's", nth: 1 },
      { label: "the primary's", nth: 2 },
    ]),
  )("of the primary: %s row that cannot be written rolls both back", async (_label, { nth }) => {
    const { primary, classical } = await createBoth();
    failRow(nth);

    await expectUnwritten(() => engine.revokeSecret(PROXY_CA_HANDLE));

    expect([statusOf(classical), statusOf(primary)]).toEqual([
      SecretStatus.ACTIVE,
      SecretStatus.ACTIVE,
    ]);
    expect(rows(AuditEventType.SECRET_REVOKE)).toMatchObject([
      { secret_id: primary, success: false },
    ]);
  });

  it("of the classical CA: the primary stays and is served, with one secret.revoke row", async () => {
    const { primary, classical } = await createBoth();

    await engine.revokeSecret(PROXY_CA_CLASSICAL_HANDLE);

    expect([statusOf(classical), statusOf(primary)]).toEqual([
      SecretStatus.REVOKED,
      SecretStatus.ACTIVE,
    ]);
    expect(rows(AuditEventType.SECRET_REVOKE).map((row) => row.secret_id)).toEqual([classical]);
    const material = await engine.loadProxyCa({ classical: true });
    expect([material?.certPem, material?.classical]).toEqual([PRIMARY.certPem, { state: "none" }]);
  });

  it("of a harpoc-ca whose host row is gone: it is no CA, so the classical CA stays stored, not served", async () => {
    const { primary, classical } = await createBoth();
    storeOf(engine).deleteMeta("proxy_ca");

    await engine.revokeSecret(PROXY_CA_HANDLE);

    expect(statusOf(classical)).toBe(SecretStatus.ACTIVE);
    expect(rows(AuditEventType.SECRET_REVOKE).map((row) => row.secret_id)).toEqual([primary]);
    expect((await engine.loadProxyCa({ classical: true })) === null).toBe(true);
    expect((await engine.proxyCaStatus()).map(({ role, state }) => [role, state])).toEqual([
      ["classical", "not-served"],
    ]);
  });

  it("of the primary, where the name is by now a secret of the user's own: that secret stays", async () => {
    const { primary, classical } = await createBoth();
    await engine.revokeSecret(PROXY_CA_CLASSICAL_HANDLE);
    await ownSecret("harpoc-ca-classical");
    const own = await classicalId();

    await engine.revokeSecret(PROXY_CA_HANDLE);

    expect(statusOf(own)).toBe(SecretStatus.ACTIVE);
    expect(
      rows(AuditEventType.SECRET_REVOKE)
        .reverse()
        .map((row) => row.secret_id),
    ).toEqual([classical, primary]);
  });
});

describe("updateCertificate — the secret of a Harpoc CA", () => {
  const OWN_CERT = fx("p384-cert.pem");
  const OWN_KEY = fx("p384-key.pem");

  /** Each CA with a certificate of its stored key, which any other secret takes with whatever chain comes with it. */
  const CAS = [
    {
      ca: "primary",
      words: "the primary",
      certPem: PRIMARY.certPem,
      text: "The Harpoc CA (secret://harpoc-ca) takes no certificate update; harpoc proxy ca init --force replaces the CA",
    },
    {
      ca: "classical",
      words: "the classical CA",
      certPem: LATER,
      text: "The classical Harpoc CA (secret://harpoc-ca-classical) takes no certificate update; harpoc proxy ca init --classical --force replaces the CA",
    },
  ] as const;

  const UPDATES = [
    { by: "an attach", eventType: AuditEventType.CERT_ISSUE },
    { by: "a renewal", renewed: true, eventType: AuditEventType.CERT_RENEW },
    {
      by: "a re-key",
      rekey: { privateKeyPem: OWN_KEY, csrPem: fx("p384-request.pem"), acmeAccountJson: "{}" },
      eventType: AuditEventType.CERT_RENEW,
    },
  ];

  it.each(
    titled(
      CAS.flatMap((of) =>
        UPDATES.map((update) => ({ ...of, ...update, label: `${of.words}, by ${update.by}` })),
      ),
    ),
  )(
    "of %s: refused INVALID_INPUT, one failed row, its certificate, key and chain as before, the key not decrypted",
    async (_label, { ca: of, certPem, text, renewed, rekey, eventType }) => {
      const id = (await createBoth())[of];
      const record = () => [storeOf(engine).getCertificate(id), storeOf(engine).getSecret(id)];
      const before = record();
      const written = nonReadAuditCount(engine);
      resetDecrypted();

      const refusal = await expectVaultError(
        () =>
          engine.updateCertificate(id, rekey === undefined ? certPem : OWN_CERT, NO_CA, {
            renewed,
            rekey,
          }),
        ErrorCode.INVALID_INPUT,
      );

      expect(decryptedAads()).toEqual([]);
      expect(refusal.message).toBe(text);
      expect(record()).toEqual(before);
      expect(nonReadAuditCount(engine) - written).toBe(1);
      expect(failed(eventType).map((row) => [row.secret_id, row.detail])).toEqual([
        [
          id,
          {
            action: "update_certificate",
            ...(rekey === undefined ? {} : { rekey: true }),
            error: ErrorCode.INVALID_INPUT,
          },
        ],
      ]);
      expect(await engine.loadProxyCa({ classical: true })).toMatchObject({
        certPem: PRIMARY.certPem,
        rootPem: PRIMARY.rootPem,
        classical: { state: "live", certPem: CLASSICAL.certPem, rootPem: CLASSICAL.rootPem },
      });
    },
  );

  it.each(
    titled([
      { label: "no grant", permissions: [], code: ErrorCode.SECRET_NOT_FOUND },
      { label: "read alone", permissions: ["read" as const], code: ErrorCode.ACCESS_DENIED },
    ]),
  )(
    "a caller without rotate is told what it is told of any secret, holding %s",
    async (_label, { permissions, code }) => {
      const { primary, classical } = await createBoth();
      const { secretId: own } = await engine.importCertificate("web", OWN_KEY, {
        certificatePem: OWN_CERT,
      });
      registerAgents(engine, "alice");
      const told: string[] = [];
      for (const [secretId, handle] of [
        [own, "secret://web"],
        [primary, PROXY_CA_HANDLE],
        [classical, PROXY_CA_CLASSICAL_HANDLE],
      ] as const) {
        if (permissions.length > 0) {
          engine.grantPolicy(
            { secretId, principalType: "agent", principalId: "alice", permissions },
            "test-admin",
          );
        }
        const refusal = await expectVaultError(
          () => engine.updateCertificate(secretId, OWN_CERT, undefined, { handle }, agent("alice")),
          code,
        );
        told.push(refusal.message.replace(handle, "<handle>"));
      }

      expect(told).toEqual([told[0], told[0], told[0]]);
      const refused = failed(AuditEventType.CERT_ISSUE).reverse();
      expect(refused.map((row) => row.secret_id)).toEqual([own, primary, classical]);
      expect(refused.map((row) => row.detail?.error)).toEqual([
        ErrorCode.ACCESS_DENIED,
        ErrorCode.ACCESS_DENIED,
        ErrorCode.ACCESS_DENIED,
      ]);
    },
  );

  it("of a CA whose row holds its secret_id alone: refused all the same", async () => {
    const ids = await createBoth();
    storeOf(engine).setMeta("proxy_ca", JSON.stringify({ secret_id: ids.primary }));
    storeOf(engine).setMeta("proxy_ca_classical", JSON.stringify({ secret_id: ids.classical }));

    for (const { ca: of, certPem, text } of CAS) {
      const refusal = await expectVaultError(
        () => engine.updateCertificate(ids[of], certPem, NO_CA),
        ErrorCode.INVALID_INPUT,
      );
      expect(refusal.message).toBe(text);
    }
  });

  it("of a revoked CA: SECRET_REVOKED, as of any revoked secret, though the row names it still", async () => {
    const ids = await createBoth();
    await engine.revokeSecret(PROXY_CA_HANDLE);

    for (const { ca: of, certPem } of CAS) {
      await expectVaultError(
        () => engine.updateCertificate(ids[of], certPem),
        ErrorCode.SECRET_REVOKED,
      );
    }
  });

  it.each(
    titled([
      { label: "harpoc-ca", name: "harpoc-ca", arrange: async () => undefined },
      {
        label: "harpoc-ca beside the row of a revoked CA",
        name: "harpoc-ca",
        arrange: async () => {
          await createBoth();
          await engine.revokeSecret(PROXY_CA_HANDLE);
        },
      },
      {
        label: "harpoc-ca-classical beside a primary",
        name: "harpoc-ca-classical",
        arrange: () => engine.createProxyCa(PRIMARY),
      },
    ]),
  )(
    "a certificate named %s, which no row names, takes the attach",
    async (_label, { name, arrange }) => {
      await arrange();
      const { secretId } = await engine.importCertificate(name, OWN_KEY, {
        certificatePem: OWN_CERT,
      });

      await engine.updateCertificate(secretId, OWN_CERT, NO_CA);

      expect(storeOf(engine).getCertificate(secretId)?.chain_pem).toBe(NO_CA);
      expect(rows(AuditEventType.CERT_ISSUE, secretId)[0]).toMatchObject({
        success: true,
        detail: { action: "update_certificate" },
      });
    },
  );
});

describe("loadProxyCa({ classical: true })", () => {
  it.each(
    titled([
      {
        label: "no primary: null",
        end: endPrimaryAlone,
        load: async () =>
          expect((await engine.loadProxyCa({ classical: true })) === null).toBe(true),
      },
      {
        label: "an expired primary: CERT_EXPIRED",
        end: (id: string) => endAt(id, Date.now() - 1),
        load: () =>
          expectVaultError(
            () => engine.loadProxyCa({ classical: true }),
            ErrorCode.CERT_EXPIRED,
          ) as Promise<unknown>,
      },
    ]),
  )("%s, the live classical CA not read and no key decrypted", async (_label, { end, load }) => {
    const { primary, classical } = await createBoth();
    end(primary);

    expect(await decryptsOf(load)).toEqual([]);

    expect(rows(AuditEventType.SECRET_READ, classical)).toEqual([]);
    expect(vaultReads("proxy_ca_classical")).toEqual([]);
  });

  it("both live: the classical CA with its key's bytes and its root, one secret.read row for each CA", async () => {
    const { primary, classical } = await createBoth();

    const material = await engine.loadProxyCa({ classical: true });
    const found = material?.classical;

    if (found?.state !== "live") throw new Error("no live classical CA");
    const { keyPem, ...rest } = found;
    expect(Buffer.isBuffer(keyPem)).toBe(true);
    expect(keyPem.toString("utf8") === CLASSICAL.keyPem).toBe(true);
    expect(material?.keyPem.toString("utf8") === PRIMARY.keyPem).toBe(true);
    expect(rest).toEqual({
      state: "live",
      certPem: CLASSICAL.certPem,
      rootPem: CLASSICAL.rootPem,
      keyAlgorithm: "EC P-384",
      notAfter: CLASSICAL_END,
      fingerprint256: CLASSICAL_CERT.fingerprint256,
    });
    expect([material?.certPem, material?.keyAlgorithm]).toEqual([PRIMARY.certPem, "ML-DSA-65"]);
    expect(
      rows(AuditEventType.SECRET_READ)
        .reverse()
        .map((row) => [row.secret_id, row.success, row.detail]),
    ).toEqual([
      [primary, true, { config: "certificate_private_key" }],
      [classical, true, { config: "certificate_private_key" }],
    ]);
    expect(vaultReads("proxy_ca_classical")).toEqual([]);
  });

  it.each([[undefined], [{}], [{ classical: false }]])(
    "both live, asked with %j: one secret.read row, no classical field, the classical key not decrypted",
    async (options) => {
      const { primary } = await createBoth();
      let fields: string[] = [];

      const decrypts = await decryptsOf(async () => {
        fields = Object.keys((await engine.loadProxyCa(options)) ?? {});
      });

      expect(decrypts).toEqual([AAD_CERT_PRIVATE_KEY(primary)]);
      expect(fields.includes("certPem")).toBe(true);
      expect(fields.includes("classical")).toBe(false);
      expect(rows(AuditEventType.SECRET_READ).map((row) => row.secret_id)).toEqual([primary]);
      expect(vaultReads("proxy_ca_classical")).toEqual([]);
    },
  );

  it("an expired classical CA: expired with its end, one failed CERT_EXPIRED row, its key not decrypted, the primary served", async () => {
    const { primary, classical } = await createBoth();
    const notAfter = Date.now() - 1;
    endAt(classical, notAfter);
    let found: unknown;
    let served: string | undefined;

    const decrypts = await decryptsOf(async () => {
      const material = await engine.loadProxyCa({ classical: true });
      found = material?.classical;
      served = material?.certPem;
    });

    expect(decrypts).toEqual([AAD_CERT_PRIVATE_KEY(primary)]);
    expect(found).toEqual({ state: "expired", keyAlgorithm: "EC P-384", notAfter });
    expect(served).toBe(PRIMARY.certPem);
    const reads = rows(AuditEventType.SECRET_READ, classical);
    expect(reads).toMatchObject([{ success: false }]);
    expect(reads[0]?.detail).toEqual({
      config: "certificate_private_key",
      error: ErrorCode.CERT_EXPIRED,
    });
    expect(vaultReads("proxy_ca_classical")).toEqual([]);
  });

  it.each(
    titled([
      {
        label: "none stored",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          return { primary: await primaryId(), classical: undefined };
        },
      },
      ...UNSERVED,
    ]),
  )(
    "%s: none, its key not decrypted, one vault.read row found: false, the primary served",
    async (_label, { arrange }) => {
      const { primary, classical } = await arrange();
      const readsOfClassical = (): number =>
        classical === undefined ? 0 : rows(AuditEventType.SECRET_READ, classical).length;
      const before = readsOfClassical();
      let found: unknown;
      let served = false;

      const decrypts = await decryptsOf(async () => {
        const material = await engine.loadProxyCa({ classical: true });
        found = material?.classical;
        served = material?.certPem !== undefined;
      });

      expect(decrypts).toEqual([AAD_CERT_PRIVATE_KEY(primary)]);
      expect(found).toEqual({ state: "none" });
      expect(served).toBe(true);
      expect(vaultReads("proxy_ca_classical")).toEqual([
        { operation: "proxy_ca_classical", found: false },
      ]);
      expect(readsOfClassical()).toBe(before);
    },
  );

  it("a primary that another process replaces, with its classical CA, between the load's two reads: none, the new classical CA's key not decrypted", async () => {
    const hostRows = ["proxy_ca", "proxy_ca_classical"] as const;
    const store = storeOf(engine);
    const metas = (): string[] => hostRows.map((key) => store.getMeta(key) ?? "");
    const lay = (live: string[], ended: string[], texts: string[]): void => {
      for (const id of ended) setStatus(id, SecretStatus.REVOKED);
      for (const id of live) setStatus(id, SecretStatus.ACTIVE);
      hostRows.forEach((key, index) => store.setMeta(key, texts[index] as string));
    };
    const old = Object.values(await createBoth());
    const oldMetas = metas();
    await engine.createProxyCa({ ...PRIMARY, force: true });
    await engine.createProxyCa(CLASSICAL);
    const replacement = [await primaryId(), await classicalId()];
    const newMetas = metas();
    lay(old, replacement, oldMetas);
    const read = store.getMeta.bind(store);
    let replaced = false;
    vi.spyOn(store, "getMeta").mockImplementation((key) => {
      if (key === "proxy_ca_classical" && !replaced) {
        replaced = true;
        lay(replacement, old, newMetas);
      }
      return read(key);
    });
    let found: unknown;

    const decrypts = await decryptsOf(async () => {
      found = (await engine.loadProxyCa({ classical: true }))?.classical;
    });

    expect(decrypts).toEqual([AAD_CERT_PRIVATE_KEY(old[0] as string)]);
    expect(replaced).toBe(true);
    expect(found).toEqual({ state: "none" });
  });

  it("a classical read whose row cannot be written answers nothing, both keys zeroed", async () => {
    const { primary, classical } = await createBoth();
    resetDecrypted();
    failRow(2);

    await expectUnwritten(() => engine.loadProxyCa({ classical: true }));

    for (const id of [primary, classical]) {
      expect(decryptedFor(AAD_CERT_PRIVATE_KEY(id)).map(allZero)).toEqual([true]);
    }
  });
});

describe("proxyCaCertificate({ classical: true })", () => {
  it.each(
    titled([
      { label: "both live", change: () => undefined },
      {
        label: "the classical CA expired",
        change: (classical: string) => endAt(classical, Date.now() - 1),
      },
      {
        label: "the classical CA not served",
        change: () => rewriteClassicalMeta({ hosts: ["api.github.com"] }),
      },
    ]),
  )("%s: the classical root, one secret.read row of the PEMs", async (_label, { change }) => {
    const { classical } = await createBoth();
    change(classical);

    expect(await engine.proxyCaCertificate({ classical: true })).toEqual({
      handle: PROXY_CA_CLASSICAL_HANDLE,
      certPem: CLASSICAL.rootPem,
      notBefore: CLASSICAL_ROOT.validFromDate.getTime(),
      notAfter: CLASSICAL_ROOT.validToDate.getTime(),
      fingerprint256: CLASSICAL_ROOT.fingerprint256,
    });

    expect(rows(AuditEventType.SECRET_READ).map((row) => [row.secret_id, row.detail])).toEqual([
      [classical, { config: "certificate_pem" }],
    ]);
  });

  it("none stored: null, one vault.read row found: false, and the primary's root without the option", async () => {
    await engine.createProxyCa(PRIMARY);

    expect(await engine.proxyCaCertificate({ classical: true })).toBeNull();
    expect((await engine.proxyCaCertificate())?.certPem).toBe(PRIMARY.rootPem);

    expect(vaultReads("proxy_ca_classical")).toEqual([
      { operation: "proxy_ca_classical", found: false },
    ]);
    expect(rows(AuditEventType.SECRET_READ)).toHaveLength(1);
  });
});

describe("proxyCaStatus", () => {
  const PRIMARY_LIVE = {
    handle: PROXY_CA_HANDLE,
    role: "primary",
    state: "live",
    keyAlgorithm: "ML-DSA-65",
    keyClass: "post-quantum",
    hosts: HOSTS,
    unconstrained: false,
    notBefore: PRIMARY_CERT.validFromDate.getTime(),
    notAfter: PRIMARY_CERT.validToDate.getTime(),
    fingerprint256: PRIMARY_CERT.fingerprint256,
    rootNotAfter: PRIMARY_ROOT.validToDate.getTime(),
    rootFingerprint256: PRIMARY_ROOT.fingerprint256,
  };
  const CLASSICAL_LIVE = {
    handle: PROXY_CA_CLASSICAL_HANDLE,
    role: "classical",
    state: "live",
    keyAlgorithm: "EC P-384",
    keyClass: "classical",
    hosts: HOSTS,
    unconstrained: false,
    notBefore: CLASSICAL_CERT.validFromDate.getTime(),
    notAfter: CLASSICAL_END,
    fingerprint256: CLASSICAL_CERT.fingerprint256,
    rootNotAfter: CLASSICAL_ROOT.validToDate.getTime(),
    rootFingerprint256: CLASSICAL_ROOT.fingerprint256,
  };
  const ENDED = 1_000;

  it.each(
    titled<{
      label: string;
      arrange: () => Promise<{ primary?: string; classical?: string }>;
      entries: unknown[];
    }>([
      { label: "both live", arrange: createBoth, entries: [PRIMARY_LIVE, CLASSICAL_LIVE] },
      {
        label: "a primary alone",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          return { primary: await primaryId() };
        },
        entries: [PRIMARY_LIVE],
      },
      {
        label: "an expired primary alone",
        arrange: async () => {
          await engine.createProxyCa(PRIMARY);
          endAt(await primaryId(), ENDED);
          return { primary: await primaryId() };
        },
        entries: [{ ...PRIMARY_LIVE, state: "expired", notAfter: ENDED }],
      },
      {
        label: "the classical CA expired",
        arrange: async () => {
          const ids = await createBoth();
          endAt(ids.classical, ENDED);
          return ids;
        },
        entries: [PRIMARY_LIVE, { ...CLASSICAL_LIVE, state: "expired", notAfter: ENDED }],
      },
      {
        label: "both expired",
        arrange: async () => {
          const ids = await createBoth();
          endAt(ids.primary, ENDED);
          endAt(ids.classical, ENDED);
          return ids;
        },
        entries: [
          { ...PRIMARY_LIVE, state: "expired", notAfter: ENDED },
          { ...CLASSICAL_LIVE, state: "expired", notAfter: ENDED },
        ],
      },
      {
        label: "the primary expired, the classical CA not",
        arrange: async () => {
          const ids = await createBoth();
          endAt(ids.primary, ENDED);
          return ids;
        },
        entries: [
          { ...PRIMARY_LIVE, state: "expired", notAfter: ENDED },
          { ...CLASSICAL_LIVE, state: "not-served" },
        ],
      },
      {
        label: "a classical CA whose primary is gone",
        arrange: async () => {
          const { primary, classical } = await createBoth();
          endPrimaryAlone(primary);
          return { classical };
        },
        entries: [{ ...CLASSICAL_LIVE, state: "not-served" }],
      },
    ]),
  )(
    "%s: one entry and one secret.read row for each CA, no key decrypted",
    async (_label, { arrange, entries }) => {
      const { primary, classical } = await arrange();
      let statuses: unknown;

      expect(await decryptsOf(async () => (statuses = await engine.proxyCaStatus()))).toEqual([]);

      expect(statuses).toEqual(entries);
      expect(
        rows(AuditEventType.SECRET_READ)
          .reverse()
          .map((row) => [row.secret_id, row.success, row.detail]),
      ).toEqual(
        [primary, classical]
          .filter((id) => id !== undefined)
          .map((id) => [id, true, { config: "certificate_pem" }]),
      );
      expect(vaultReads("proxy_ca_status")).toEqual([]);
    },
  );

  it.each(titled(UNSERVED.filter((state) => state.parses)))(
    "%s: the classical CA is not-served, as the load answers none",
    async (_label, { arrange }) => {
      await arrange();

      expect((await engine.proxyCaStatus()).map(({ role, state }) => [role, state])).toEqual([
        ["primary", "live"],
        ["classical", "not-served"],
      ]);
    },
  );

  it("none stored: no entry, one vault.read row found: false and no secret.read row", async () => {
    expect(await engine.proxyCaStatus()).toEqual([]);

    expect(vaultReads("proxy_ca_status")).toEqual([{ operation: "proxy_ca_status", found: false }]);
    expect(rows(AuditEventType.SECRET_READ)).toEqual([]);
  });

  it.each(
    titled([
      {
        label: "a harpoc-ca that is no vault-managed certificate",
        arrange: () => ownSecret("harpoc-ca"),
        code: ErrorCode.CERT_NOT_CONFIGURED,
      },
      {
        label: "a primary without its host row",
        arrange: async () => {
          await createBoth();
          storeOf(engine).deleteMeta("proxy_ca");
        },
        code: ErrorCode.CERT_NOT_CONFIGURED,
      },
      {
        label: "a primary whose certificate does not parse",
        arrange: async () => {
          const { primary } = await createBoth();
          storeOf(engine).updateCertificate(primary, { certificate_pem: UNPARSEABLE });
        },
        code: ErrorCode.CERT_INVALID,
      },
      {
        label: "a primary whose certificate names the point at infinity",
        arrange: async () => {
          const { primary } = await createBoth();
          storeOf(engine).updateCertificate(primary, { certificate_pem: AT_INFINITY });
        },
        code: ErrorCode.CERT_INVALID,
      },
    ]),
  )(
    "refuses, as the load does, %s, with that CA's one failed secret.read row",
    async (_label, { arrange, code }) => {
      await arrange();
      const primary = await primaryId();
      await expectVaultError(() => engine.loadProxyCa(), code);
      expect(rows(AuditEventType.SECRET_READ)).toHaveLength(1);

      await expectVaultError(() => engine.proxyCaStatus(), code);

      const reads = rows(AuditEventType.SECRET_READ);
      expect(reads).toHaveLength(2);
      expect(reads[0]).toMatchObject({ secret_id: primary, success: false });
      expect(reads[0]?.detail).toEqual({ config: "certificate_pem", error: code });
    },
  );

  it.each(titled(UNSERVED.filter((state) => !state.parses)))(
    "a classical CA of %s: refused CERT_INVALID, with that CA's one failed secret.read row alone",
    async (_label, { arrange }) => {
      const { classical } = await arrange();

      await expectVaultError(() => engine.proxyCaStatus(), ErrorCode.CERT_INVALID);

      const reads = rows(AuditEventType.SECRET_READ);
      expect(reads).toMatchObject([{ secret_id: classical, success: false }]);
      expect(reads[0]?.detail).toEqual({
        config: "certificate_pem",
        error: ErrorCode.CERT_INVALID,
      });
    },
  );

  it("a primary whose root does not parse: refused CERT_INVALID, with its one failed secret.read row", async () => {
    const { primary } = await createBoth();
    storeOf(engine).updateCertificate(primary, { chain_pem: UNPARSEABLE });

    await expectVaultError(() => engine.proxyCaStatus(), ErrorCode.CERT_INVALID);

    expect(rows(AuditEventType.SECRET_READ)).toMatchObject([
      { secret_id: primary, success: false },
    ]);
  });
});
