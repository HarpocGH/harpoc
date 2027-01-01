import {
  createDiffieHellmanGroup,
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  X509Certificate,
} from "node:crypto";
import { createServer } from "node:http";
import type { Server } from "node:http";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AAD_CERT_PRIVATE_KEY,
  AuditEventType,
  ErrorCode,
  MAX_PEM_TEXT_BYTES,
  PrincipalType,
  SecretType,
  VaultError,
  injectionPolicyInputSchema,
} from "@harpoc/shared";
import type { CallerContext, Permission, Secret } from "@harpoc/shared";
import {
  atInfinity,
  expectAbsent,
  expectVaultError,
  longScalarKey,
  overPublicKey,
  watchKeyDetails,
} from "@harpoc/test-utils";
import { encrypt } from "./crypto/aes-gcm.js";
import type { SecretManager } from "./secrets/secret-manager.js";
import { VaultEngine } from "./vault-engine.js";
import { decryptedAads, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import {
  registerAgents,
  sealAtNextCall,
  storeInjectionPolicyBlob,
  storeOf,
} from "./__fixtures__/engine-seams.js";
import { nameIndex } from "./__fixtures__/name-index-stub.js";
import { internals, quiet } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { ecdsaParts } from "./injection/__fixtures__/openssh-containers.js";
import {
  dsaPair,
  ECDSA_PEM_FORMS,
  EXPLICIT_EC_FORMS,
  pem as pemOf,
  pkcs8OfLength,
  UNREAD_KEY_PEM,
} from "./injection/__fixtures__/pem-keys.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
  (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

/*
 * The __fixtures__/certs material was generated once with OpenSSL 3.5.3:
 *
 * openssl req -x509 -newkey rsa:2048 -keyout rsa-key.pem -out rsa-cert.pem -days 3650 -nodes \
 *   -subj "/CN=fixture.example.com" \
 *   -addext "subjectAltName=DNS:fixture.example.com,DNS:alt.example.com"
 * openssl req -x509 -newkey rsa:2048 -keyout expired-key.pem -out expired-cert.pem -nodes \
 *   -subj "/CN=expired.example.com" -not_before 20190101000000Z -not_after 20200101000000Z
 * openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout ec-key.pem \
 *   -out ec-cert.pem -days 3650 -nodes -subj "/CN=ec.example.com"
 * openssl genrsa -out other-key.pem 2048
 *
 * rsa-cert-renewed.pem is a second leaf for the SAME rsa-key — the renewal
 * case: different serial, not_after 20 years out instead of 10:
 *
 * openssl req -x509 -key rsa-key.pem -out rsa-cert-renewed.pem -days 7300 \
 *   -subj "/CN=fixture.example.com" \
 *   -addext "subjectAltName=DNS:fixture.example.com,DNS:alt.example.com"
 *
 * openssl req -new -key other-key.pem -out other-request.pem -subj "/CN=other.example.com"
 * openssl req -new -key expired-key.pem -out expired-request.pem -subj "/CN=expired.example.com"
 *
 * The no-subject files hold an empty subject and a critical subjectAltName, as a public CA's
 * certificate without a common name does; second-ca signs them, since a self-signed one would have
 * an empty issuer too:
 *
 * openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out no-subject-key.pem
 * openssl req -new -key no-subject-key.pem -out no-subject-request.pem -subj "/" \
 *   -addext "subjectAltName=critical,DNS:no-subject.example.com"
 * openssl req -x509 -CA second-ca-cert.pem -CAkey second-ca-key.pem -key no-subject-key.pem \
 *   -out no-subject-cert.pem -days 3650 -subj "/" -addext "basicConstraints=critical,CA:FALSE" \
 *   -addext "subjectAltName=critical,DNS:no-subject.example.com"
 *
 * no-subject-cert-renewed.pem: the same with -days 7300.
 *
 * ml-dsa-65-key-seed.pem and ml-dsa-65-key-expanded.pem hold the key of ml-dsa-65-key-both.pem in
 * the two other PKCS#8 forms, the seed alone and the expanded key alone:
 *
 * openssl pkey -in ml-dsa-65-key-both.pem -provparam ml-dsa.output_formats=seed-only \
 *   -out ml-dsa-65-key-seed.pem
 * openssl pkey -in ml-dsa-65-key-both.pem -provparam ml-dsa.output_formats=priv-only \
 *   -out ml-dsa-65-key-expanded.pem
 * openssl req -x509 -key ml-dsa-65-key-both.pem -out ml-dsa-65-cert.pem -days 3650 \
 *   -subj "/CN=pq.example.com"
 * openssl genpkey -algorithm ML-DSA-65 -out ml-dsa-65-other-key.pem
 *
 * The p384 files hold the names of rsa-cert.pem on another key, as a re-key does:
 *
 * openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384-key.pem
 * openssl req -new -key p384-key.pem -out p384-request.pem -subj "/CN=fixture.example.com" \
 *   -addext "subjectAltName=DNS:fixture.example.com,DNS:alt.example.com"
 * openssl req -x509 -key p384-key.pem -out p384-cert.pem -days 3650 \
 *   -subj "/CN=fixture.example.com" \
 *   -addext "subjectAltName=DNS:fixture.example.com,DNS:alt.example.com"
 *
 * The other requests and ml-dsa-65-key-both.pem: crypto/request-key.test.ts.
 */
const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");
const PEM_ARMOR = "PRIVATE KEY";
/** The DER length of each PKCS#8 form of an ML-DSA-65 key. */
const ML_DSA_65_KEY_BYTES = { seed: 54, expanded: 4060, both: 4098 } as const;
const publicHalf = (privateKeyPem: string): string =>
  createPublicKey(privateKeyPem).export({ type: "spki", format: "der" }).toString("base64");

interface StoredCertRow {
  secret_id: string;
  subject: string;
  issuer: string | null;
  serial_number: string | null;
  not_before: number | null;
  not_after: number | null;
  private_key_encrypted: Buffer;
  private_key_iv: Buffer;
  private_key_tag: Buffer;
  certificate_pem: string | null;
  chain_pem: string | null;
  csr_pem: string | null;
  auto_renew: number;
  renew_before_days: number;
  acme_account_encrypted: Buffer | null;
  acme_account_iv: Buffer | null;
  acme_account_tag: Buffer | null;
}

let tempDir: string;
let dbPath: string;
let sessionPath: string;
let engine: VaultEngine;

/**
 * Some row-level assertions read the committed row straight from SQLite — for
 * the encrypted-at-rest checks that must not go through the accessor under
 * test.
 */
function storedCert(secretId: string): StoredCertRow | undefined {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT * FROM certificates WHERE secret_id = ?").get(secretId) as
      StoredCertRow | undefined;
  } finally {
    db.close();
  }
}

/**
 * Backdate a secret's `updated_at` out-of-band, so a bump is observable even
 * when the write lands inside the same millisecond as its setup.
 */
function backdateSecret(secretId: string): void {
  const db = new Database(dbPath);
  try {
    db.prepare("UPDATE secrets SET updated_at = 0 WHERE id = ?").run(secretId);
  } finally {
    db.close();
  }
}

function storedSecretUpdatedAt(secretId: string): number {
  const db = new Database(dbPath, { readonly: true });
  try {
    const row = db.prepare("SELECT updated_at AS t FROM secrets WHERE id = ?").get(secretId) as {
      t: number;
    };
    return row.t;
  } finally {
    db.close();
  }
}

/**
 * The persisted status column, not `getSecretInfo`'s effective status: the
 * renewal census reads the row, so only the row answers whether a lazy EXPIRED
 * transition ran.
 */
function storedSecretStatus(secretId: string): string {
  const db = new Database(dbPath, { readonly: true });
  try {
    const row = db.prepare("SELECT status FROM secrets WHERE id = ?").get(secretId) as {
      status: string;
    };
    return row.status;
  } finally {
    db.close();
  }
}

/** The id of every stored secret, of any status, and of every certificate row, read from the file. */
function storedIds(): { secrets: unknown[]; certificates: unknown[] } {
  const db = new Database(dbPath, { readonly: true });
  try {
    return {
      secrets: db.prepare("SELECT id FROM secrets").pluck().all(),
      certificates: db.prepare("SELECT secret_id FROM certificates").pluck().all(),
    };
  } finally {
    db.close();
  }
}

/**
 * Fault injection for the atomicity claims: let the first `passes` audit
 * inserts through, then break the next one. `passes` skips the rows a method
 * legitimately writes before the transaction under test (updateCertificate
 * reads the private key first, which audits).
 */
function failAuditInsertAfter(passes: number): void {
  const store = storeOf(engine);
  const original = store.insertAuditEvent.bind(store);
  let seen = 0;
  vi.spyOn(store, "insertAuditEvent").mockImplementation((event, rowHmac) => {
    seen += 1;
    if (seen > passes) throw new Error("audit unavailable");
    return original(event, rowHmac);
  });
}

/** Move an encrypted ACME blob onto another secret's row, out-of-band. */
function transplantAcmeBlob(fromSecretId: string, toSecretId: string): void {
  const source = storedCert(fromSecretId) as StoredCertRow;
  const db = new Database(dbPath);
  try {
    db.prepare(
      `UPDATE certificates
         SET acme_account_encrypted = ?, acme_account_iv = ?, acme_account_tag = ?
       WHERE secret_id = ?`,
    ).run(
      source.acme_account_encrypted,
      source.acme_account_iv,
      source.acme_account_tag,
      toSecretId,
    );
  } finally {
    db.close();
  }
}

/** Replace a stored private key out-of-band, encrypted as the engine encrypts it (test seam — private field). */
function replaceStoredKey(secretId: string, pem: string): void {
  const { kek } = internals<{ kek: Uint8Array }>(engine);
  const enc = encrypt(
    kek,
    new Uint8Array(Buffer.from(pem, "utf8")),
    AAD_CERT_PRIVATE_KEY(secretId),
  );
  const db = new Database(dbPath);
  try {
    const { changes }: { changes: number } = db
      .prepare(
        `UPDATE certificates
           SET private_key_encrypted = ?, private_key_iv = ?, private_key_tag = ?
         WHERE secret_id = ?`,
      )
      .run(enc.ciphertext, enc.iv, enc.tag, secretId);
    expect(changes).toBe(1);
  } finally {
    db.close();
  }
}

/**
 * Move a stored certificate's validity out-of-band (idiom:
 * vault-engine-expiring-status.test.ts). The row count is asserted: an UPDATE
 * matching nothing is silent, and the caller would go on asserting about the
 * fixture's own imported validity window while believing it had moved it.
 */
function setValidity(secretId: string, notBefore: number, notAfter: number): void {
  const db = new Database(dbPath);
  try {
    const { changes }: { changes: number } = db
      .prepare("UPDATE certificates SET not_before = ?, not_after = ? WHERE secret_id = ?")
      .run(notBefore, notAfter, secretId);
    expect(changes).toBe(1);
  } finally {
    db.close();
  }
}

/** Replace a stored certificate or request text out-of-band, as {@link setValidity} moves the validity. */
function setPem(secretId: string, column: "certificate_pem" | "csr_pem", pem: string): void {
  const db = new Database(dbPath);
  try {
    const { changes }: { changes: number } = db
      .prepare(`UPDATE certificates SET ${column} = ? WHERE secret_id = ?`)
      .run(pem, secretId);
    expect(changes).toBe(1);
  } finally {
    db.close();
  }
}

beforeEach(() => {
  tempDir = join(tmpdir(), `harpoc-certs-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  dbPath = join(tempDir, "test.vault.db");
  sessionPath = join(tempDir, "session.json");
  engine = new VaultEngine({ dbPath, sessionPath });
});

afterEach(async () => {
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

// Loopback target for the http action: the request counter makes "refused
// before any request" observable, and the captured header makes "the real
// credential still reaches the wire" observable for the legacy shape.
let targetServer: Server;
let targetUrl: string;
let requestCount = 0;
let lastAuthHeader: string | undefined;

beforeAll(async () => {
  targetServer = createServer((req, res) => {
    requestCount += 1;
    lastAuthHeader = req.headers["authorization"];
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end("{}");
  });
  await new Promise<void>((resolve) => {
    targetServer.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = targetServer.address() as { port: number };
  targetUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(() => {
  targetServer.close();
});

beforeEach(() => {
  requestCount = 0;
  lastAuthHeader = undefined;
});

// ---------------------------------------------------------------------------
// importCertificate
// ---------------------------------------------------------------------------

describe("importCertificate", () => {
  beforeEach(async () => {
    await engine.initVault("password");
  });

  it("imports key+cert, parses metadata, sets expires_at, transitions ACTIVE", async () => {
    const { handle, secretId } = await engine.importCertificate("web-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });
    expect(handle).toBe("secret://web-cert");
    expect(secretId).toBeTruthy();

    const secrets = engine.listSecrets();
    const info = secrets.find((x) => x.name === "web-cert") as (typeof secrets)[number];
    expect(info.type).toBe("certificate");
    expect(info.status).toBe("active");
    expect(info.expiresAt).toBeGreaterThan(Date.now());
  });

  it("persists the parsed certificate metadata and an encrypted private key", async () => {
    const { secretId } = await engine.importCertificate("meta-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });

    const row = storedCert(secretId) as StoredCertRow;
    expect(row.subject).toBe("CN=fixture.example.com");
    expect(row.issuer).toBe("CN=fixture.example.com");
    expect(row.serial_number).toBeTruthy();
    expect(row.not_before).toBeLessThanOrEqual(Date.now());
    expect(row.not_after).toBeGreaterThan(Date.now());
    expect(row.certificate_pem).toBe(fx("rsa-cert.pem"));
    expect(row.csr_pem).toBeNull();
    expect(row.auto_renew).toBe(0);
    expect(row.renew_before_days).toBe(30);
    expect(row.acme_account_encrypted).toBeNull();
    expectAbsent(row.private_key_encrypted.toString("utf8"), PEM_ARMOR);
  });

  it("rejects a renewBeforeDays above 365 before any write", async () => {
    await expect(
      engine.importCertificate("cap-cert", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
        renewBeforeDays: 366,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_INPUT });
    expect(engine.listSecrets().find((x) => x.name === "cap-cert")).toBeUndefined();
  });

  it("rejects a non-positive renewBeforeDays", async () => {
    await expect(
      engine.importCertificate("cap-zero", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
        renewBeforeDays: 0,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_INPUT });
  });

  it("accepts the 365-day boundary and stores it", async () => {
    const { secretId } = await engine.importCertificate("cap-max", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 365,
    });
    expect((storedCert(secretId) as StoredCertRow).renew_before_days).toBe(365);
  });

  it("refuses auto_renew on a non-ACME import before any write", async () => {
    await expectVaultError(
      () =>
        engine.importCertificate("manual-auto", fx("rsa-key.pem"), {
          certificatePem: fx("rsa-cert.pem"),
          autoRenew: true,
        }),
      ErrorCode.INVALID_INPUT,
    );
    expect(engine.listSecrets().find((x) => x.name === "manual-auto")).toBeUndefined();
    const denied = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(denied[0]?.detail).toMatchObject({
      name: "manual-auto",
      error: ErrorCode.INVALID_INPUT,
    });
  });

  it("stores auto_renew for an ACME-issued import", async () => {
    const { secretId } = await engine.importCertificate("acme-auto", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      autoRenew: true,
      acmeIssued: true,
    });
    expect((storedCert(secretId) as StoredCertRow).auto_renew).toBe(1);
  });

  it("pqKeyExchange is written with the certificate: the empty policy with pq_key_exchange, one policy.grant row beside secret.create and cert.issue", async () => {
    const { handle, secretId } = await engine.importCertificate(
      "acme-pq",
      fx("rsa-key.pem"),
      { certificatePem: fx("rsa-cert.pem"), acmeIssued: true, pqKeyExchange: true },
      undefined,
      { principal_type: PrincipalType.AGENT, principal_id: "acme-bot", interface: "cli" },
    );

    const rows = engine.queryAudit({ secretId }).reverse();
    expect(rows.map((row) => [row.event_type, row.success, row.principal_id])).toEqual([
      [AuditEventType.SECRET_CREATE, true, "acme-bot"],
      [AuditEventType.CERT_ISSUE, true, "acme-bot"],
      [AuditEventType.POLICY_GRANT, true, "acme-bot"],
    ]);
    expect(rows[2]?.detail).toMatchObject({
      policy: "injection",
      url_count: 0,
      host_count: 0,
      pq_key_exchange: true,
      interface: "cli",
    });
    expect(await engine.getInjectionPolicy(handle)).toStrictEqual({
      ...injectionPolicyInputSchema.parse({}),
      pq_key_exchange: true,
    });
    expect(engine.getCertificatePem(secretId).pqKeyExchange).toBe(true);
    expect(engine.verifyAuditChain().valid).toBe(true);
  });

  it("a policy.grant row that is not written leaves no secret, no certificate and no policy", async () => {
    // Passes 1 and 2 = the secret.create and the cert.issue row of the same transaction.
    failAuditInsertAfter(2);

    await expectUnwritten(() =>
      engine.importCertificate("acme-pq", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
        acmeIssued: true,
        pqKeyExchange: true,
      }),
    );

    vi.restoreAllMocks();
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    const db = new Database(dbPath, { readonly: true });
    const policies = db.prepare("SELECT count(*) FROM injection_policies").pluck().get();
    db.close();
    expect(policies).toBe(0);
  });

  it.each([{ asks: undefined }, { asks: false }])(
    "an ACME-issued import with pqKeyExchange $asks writes no policy",
    async ({ asks }) => {
      const { secretId } = await engine.importCertificate("acme-plain", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
        acmeIssued: true,
        pqKeyExchange: asks,
      });

      expect(storeOf(engine).getInjectionPolicy(secretId)).toBeUndefined();
      expect(engine.queryAudit({ eventType: AuditEventType.POLICY_GRANT })).toEqual([]);
      expect(engine.getCertificatePem(secretId).pqKeyExchange).toBe(false);
    },
  );

  it.each([{ acmeIssued: undefined }, { acmeIssued: false }])(
    "pqKeyExchange on an import that is no ACME issuance ($acmeIssued) is refused INVALID_INPUT, nothing stored",
    async ({ acmeIssued }) => {
      const refusal = await expectVaultError(
        () =>
          engine.importCertificate("manual-pq", fx("rsa-key.pem"), {
            certificatePem: fx("rsa-cert.pem"),
            pqKeyExchange: true,
            acmeIssued,
          }),
        ErrorCode.INVALID_INPUT,
      );

      expect(refusal.message).toBe("pqKeyExchange requires acmeIssued (an ACME issuance)");
      expect(storedIds()).toEqual({ secrets: [], certificates: [] });
      expect(
        engine
          .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
          .map(({ success, secret_id, detail }) => ({ success, secret_id, detail })),
      ).toEqual([
        {
          success: false,
          secret_id: null,
          detail: {
            name: "manual-pq",
            action: "import_certificate",
            error: ErrorCode.INVALID_INPUT,
          },
        },
      ]);
    },
  );

  it("accepts an EC key/cert pair", async () => {
    const { secretId } = await engine.importCertificate("ec-cert", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
    });
    expect(storedCert(secretId)?.subject).toBe("CN=ec.example.com");
  });

  it("a certificate without a subject is imported with an empty subject", async () => {
    const { secretId } = await engine.importCertificate("bare", fx("no-subject-key.pem"), {
      certificatePem: fx("no-subject-cert.pem"),
    });

    expect(engine.getCertificateStatus(secretId)).toMatchObject({
      subject: "",
      issuer: "CN=harpoc-second-ca",
      renewal_status: "ok",
    });
    expect(engine.queryAudit({ eventType: AuditEventType.CERT_ISSUE })).toMatchObject([
      {
        secret_id: secretId,
        success: true,
        detail: { action: "import_certificate", subject: "" },
      },
    ]);
    expect(publicHalf(await engine.getCertificatePrivateKey(secretId))).toBe(
      publicHalf(fx("no-subject-key.pem")),
    );
  });

  it.each(["seed", "expanded", "both"] as const)(
    "each PKCS#8 form of an ML-DSA key imports with its certificate and is read back byte for byte: %s",
    async (form) => {
      const key = fx(`ml-dsa-65-key-${form}.pem`);
      const der = Buffer.from(key.replace(/-----[^-]+-----/g, ""), "base64");
      expect(der.length).toBe(ML_DSA_65_KEY_BYTES[form]);

      const { secretId } = await engine.importCertificate("pq", key, {
        certificatePem: fx("ml-dsa-65-cert.pem"),
      });

      expect(engine.getCertificateStatus(secretId)).toMatchObject({
        subject: "CN=pq.example.com",
        renewal_status: "ok",
        key_algorithm: "ML-DSA-65",
        key_class: "post-quantum",
      });
      const stored = await engine.getCertificatePrivateKey(secretId);
      expect(stored === key).toBe(true);
    },
  );

  it("another ML-DSA key is CERT_PRIVATE_KEY_MISMATCH", async () => {
    await expectVaultError(
      () =>
        engine.importCertificate("pq", fx("ml-dsa-65-other-key.pem"), {
          certificatePem: fx("ml-dsa-65-cert.pem"),
        }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
  });

  it("imports an already-expired certificate with a past not_after", async () => {
    const { secretId } = await engine.importCertificate("old-cert", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
    });
    expect(storedCert(secretId)?.not_after).toBeLessThan(Date.now());
  });

  it("refuses a mismatched key/cert pair", async () => {
    await expect(
      engine.importCertificate("bad", fx("other-key.pem"), { certificatePem: fx("rsa-cert.pem") }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH });
  });

  it("audits a pre-write refusal, with no secret id when nothing was created", async () => {
    await expect(
      engine.importCertificate("bad-audited", fx("other-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH });

    const denials = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.secret_id).toBeNull();
    expectAbsent(JSON.stringify(denials[0]?.detail), PEM_ARMOR);
    expect(denials[0]?.detail).toMatchObject({
      name: "bad-audited",
      action: "import_certificate",
      error: ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    });
    // Nothing was created: the name is still free.
    expect(engine.listSecrets().length).toBe(0);
  });

  it("audits a duplicate-name refusal and leaves the first import intact", async () => {
    const { secretId } = await engine.importCertificate("dup-audited", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });

    await expect(
      engine.importCertificate("dup-audited", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      }),
    ).rejects.toMatchObject({ code: ErrorCode.DUPLICATE_SECRET });

    const denials = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.detail).toMatchObject({
      name: "dup-audited",
      action: "import_certificate",
      error: ErrorCode.DUPLICATE_SECRET,
    });
    // No id: the collision is detected inside the create transaction, before
    // any row of this import exists.
    expect(denials[0]?.secret_id).toBeNull();
    expect(storedCert(secretId)?.certificate_pem).toBe(fx("rsa-cert.pem"));
  });

  it("refuses an unparseable private key", async () => {
    await expect(
      engine.importCertificate("bad-key", "-----BEGIN PRIVATE KEY-----\nnope\n", {
        certificatePem: fx("rsa-cert.pem"),
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_INVALID });
  });

  it("refuses an unparseable certificate", async () => {
    await expect(
      engine.importCertificate("bad-cert", fx("rsa-key.pem"), {
        certificatePem: "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n",
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_INVALID });
  });

  it("refuses import with neither certificate nor csr+subject", async () => {
    await expect(engine.importCertificate("bare", fx("rsa-key.pem"))).rejects.toMatchObject({
      code: ErrorCode.CERT_INVALID,
    });
  });

  it("refuses a csr without a subject", async () => {
    await expect(
      engine.importCertificate("csr-only", fx("rsa-key.pem"), {
        csrPem: fx("rsa-request.pem"),
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_INVALID });
  });

  it("accepts csr+subject without a certificate and stays PENDING with no expires_at", async () => {
    const csr = fx("rsa-request.pem");
    const { secretId } = await engine.importCertificate("pending-csr", fx("rsa-key.pem"), {
      csrPem: csr,
      subject: "CN=pending.example.com",
    });
    const secrets = engine.listSecrets();
    const info = secrets.find((x) => x.name === "pending-csr") as (typeof secrets)[number];
    expect(info.status).toBe("pending");
    expect(info.expiresAt).toBeNull();
    expect(secretId).toBeTruthy();

    const row = storedCert(secretId) as StoredCertRow;
    expect(row.subject).toBe("CN=pending.example.com");
    expect(row.csr_pem).toBe(csr);
    expect(row.certificate_pem).toBeNull();
    expect(row.not_before).toBeNull();
    expect(row.not_after).toBeNull();
  });

  it("a request for another key is refused before any write", async () => {
    const err = await expectVaultError(
      () =>
        engine.importCertificate("r", fx("other-key.pem"), {
          csrPem: fx("rsa-request.pem"),
          subject: "CN=r",
        }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
    expect(err.message).toBe("Private key does not match certificate request");

    expect(engine.listSecrets()).toHaveLength(0);
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    const issues = engine.queryAudit({ eventType: AuditEventType.CERT_ISSUE });
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({
      success: false,
      secret_id: null,
      detail: {
        name: "r",
        action: "import_certificate",
        error: ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      },
    });
  });

  it.each([
    [
      "a pending import",
      {
        csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
        subject: "CN=r",
      },
    ],
    ["an empty text beside a certificate", { csrPem: "", certificatePem: fx("rsa-cert.pem") }],
  ])("a request that does not parse is CERT_INVALID: %s", async (_label, opts) => {
    const err = await expectVaultError(
      () => engine.importCertificate("r", fx("rsa-key.pem"), opts),
      ErrorCode.CERT_INVALID,
    );
    expect(err.message).toBe("Certificate invalid: certificate request PEM is not parseable");
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
        .map((row) => [row.success, row.secret_id, row.detail?.error]),
    ).toEqual([[false, null, ErrorCode.CERT_INVALID]]);
  });

  it.each([
    {
      label: "SEC1, beside its certificate",
      key: longScalarKey(fx("ec-key.pem"), "SEC1"),
      opts: { certificatePem: fx("ec-cert.pem") },
    },
    {
      label: "PKCS#8, beside its certificate",
      key: longScalarKey(fx("p384-key.pem")),
      opts: { certificatePem: fx("p384-cert.pem") },
    },
    {
      label: "PKCS#8, beside its request alone",
      key: longScalarKey(fx("p384-key.pem")),
      opts: { csrPem: fx("p384-request.pem"), subject: "CN=fixture.example.com" },
    },
  ])(
    "a key whose scalar is longer than its curve is refused as one that does not parse, nothing stored: $label",
    async ({ key, opts }) => {
      const err = await expectVaultError(
        () => engine.importCertificate("r", key, opts),
        ErrorCode.CERT_INVALID,
      );

      expect(err.message).toBe("Certificate invalid: private key PEM is not parseable");
      expect(storedIds()).toEqual({ secrets: [], certificates: [] });
      expectOneFailedImport("r");
    },
  );

  /** One failed `cert.issue` row of `CERT_INVALID`, and no secret made. */
  function expectOneFailedImport(name: string): void {
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_CREATE })).toEqual([]);
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
        .map((row) => [row.success, row.secret_id, row.detail]),
    ).toEqual([
      [false, null, { name, action: "import_certificate", error: ErrorCode.CERT_INVALID }],
    ]);
  }

  it("a key of a scalar of zero whose text names no point is refused as one that does not parse, nothing stored and node asked for no details of it", async () => {
    const own = ecdsaParts("nistp384");
    const key = ECDSA_PEM_FORMS["PKCS#8"]({ ...own, d: Buffer.alloc(own.d.length) }, null);
    const details = watchKeyDetails();
    try {
      const err = await expectVaultError(
        () => engine.importCertificate("r", key, { certificatePem: fx("p384-cert.pem") }),
        ErrorCode.CERT_INVALID,
      );

      expect(err.message).toBe("Certificate invalid: private key PEM is not parseable");
      expect(details).toHaveBeenCalledTimes(0);
      expect(storedIds()).toEqual({ secrets: [], certificates: [] });
      expectOneFailedImport("r");
    } finally {
      details.mockRestore();
    }
  });

  it("a key whose curve's parameters stand in full is refused as one that does not parse beside its own certificate, nothing stored", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ec", {
      namedCurve: "P-384",
      paramEncoding: "explicit",
    });
    const certificatePem = overPublicKey(
      fx("p384-cert.pem"),
      publicKey.export({ type: "spki", format: "der" }),
    );
    const key = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
    expect(new X509Certificate(certificatePem).checkPrivateKey(privateKey)).toBe(true);

    const err = await expectVaultError(
      () => engine.importCertificate("r", key, { certificatePem }),
      ErrorCode.CERT_INVALID,
    );

    expect(err.message).toBe("Certificate invalid: private key PEM is not parseable");
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    expectOneFailedImport("r");
  });

  it.each([
    { type: "DSA 3072", make: () => dsaPair(3072) },
    {
      type: "Diffie-Hellman 8192",
      make: () =>
        generateKeyPairSync("dh", { prime: createDiffieHellmanGroup("modp18").getPrime() }),
    },
  ])(
    "a certificate on a key of $type is imported, and takes an attach and a renewal",
    async ({ make }) => {
      const { privateKey, publicKey } = make();
      const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
      const certificate = overPublicKey(
        fx("rsa-cert.pem"),
        publicKey.export({ type: "spki", format: "der" }),
      );

      const { secretId } = await engine.importCertificate("r", keyPem, {
        certificatePem: certificate,
      });
      await engine.updateCertificate(secretId, certificate);
      await engine.updateCertificate(secretId, certificate, undefined, { renewed: true });

      expect(storedSecretStatus(secretId)).toBe("active");
    },
  );

  it("an RSA key's import and attach name its size, and ask node for no details of it", async () => {
    const details = watchKeyDetails();
    try {
      const { secretId } = await engine.importCertificate("r", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      });
      await engine.updateCertificate(secretId, fx("rsa-cert-renewed.pem"));
      expect(engine.getCertificateStatus(secretId).key_algorithm).toBe("RSA 2048");
      expect(details).toHaveBeenCalledTimes(0);

      expect(
        engine
          .queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE })
          .map((row) => row.detail?.key_algorithm),
      ).toEqual(["RSA 2048", "RSA 2048"]);
    } finally {
      details.mockRestore();
    }
  });

  it.each([
    {
      what: "a costly key under a label that node's older reader alone takes",
      front: () =>
        pemOf(
          "dsa PRIVATE KEY",
          pkcs8OfLength(dsaPair(1024).privateKey.export({ type: "pkcs8", format: "der" }), 1153),
        ),
    },
    {
      what: "a block with the shape of a key of which node makes none",
      front: () => UNREAD_KEY_PEM,
    },
  ])(
    "$what in front of the certificate's own key is refused as a key that does not parse, nothing stored",
    async ({ front }) => {
      const err = await expectVaultError(
        () =>
          engine.importCertificate("r", front() + fx("p384-key.pem"), {
            certificatePem: fx("p384-cert.pem"),
          }),
        ErrorCode.CERT_INVALID,
      );

      expect(err.message).toBe("Certificate invalid: private key PEM is not parseable");
      expect(storedIds()).toEqual({ secrets: [], certificates: [] });
      expectOneFailedImport("r");
    },
  );

  it("a private key's text of 262144 bytes is imported and stored as it was given; one of a byte more is refused in words that name the limit alone, nothing stored", async () => {
    const atCap = fx("p384-key.pem").padEnd(MAX_PEM_TEXT_BYTES);
    const certificatePem = fx("p384-cert.pem");

    const err = await expectVaultError(
      () => engine.importCertificate("r", `${atCap} `, { certificatePem }),
      ErrorCode.CERT_INVALID,
    );
    expect(err.message).toBe("Certificate invalid: private key PEM is over 262144 bytes");
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    expectOneFailedImport("r");

    const { secretId } = await engine.importCertificate("r", atCap, { certificatePem });
    expect((await engine.getCertificatePrivateKey(secretId)) === atCap).toBe(true);
  });

  it("a certificate's text of 262144 bytes is imported; one of a byte more is refused in words that name the limit alone, ahead of any reading of it or of the key, nothing stored", async () => {
    const atCap = fx("p384-cert.pem").padEnd(MAX_PEM_TEXT_BYTES);

    const err = await expectVaultError(
      () => engine.importCertificate("r", "no key", { certificatePem: `${atCap} ` }),
      ErrorCode.CERT_INVALID,
    );
    expect(err.message).toBe("Certificate invalid: certificate PEM is over 262144 bytes");
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    expectOneFailedImport("r");

    const { secretId } = await engine.importCertificate("r", fx("p384-key.pem"), {
      certificatePem: atCap,
    });
    expect(storedCert(secretId)?.certificate_pem === atCap).toBe(true);
  });

  it("the cap is a caller's: a certificate's text that a CA answered is imported over it, and so is a chain", async () => {
    const over = fx("p384-cert.pem").padEnd(MAX_PEM_TEXT_BYTES + 1);

    const { secretId: issued } = await engine.importCertificate("issued", fx("p384-key.pem"), {
      certificatePem: over,
      acmeIssued: true,
    });
    const { secretId: chained } = await engine.importCertificate("chained", fx("p384-key.pem"), {
      certificatePem: fx("p384-cert.pem"),
      chainPem: over,
    });

    expect(storedCert(issued)?.certificate_pem === over).toBe(true);
    expect(storedCert(chained)?.chain_pem === over).toBe(true);
  });

  it("a DSA key whose reading would hold the process is refused as one that does not parse, nothing stored", async () => {
    const { privateKey, publicKey } = dsaPair(1024);
    const long = pkcs8OfLength(privateKey.export({ type: "pkcs8", format: "der" }), 1153);

    const err = await expectVaultError(
      () =>
        engine.importCertificate("r", pemOf("PRIVATE KEY", long), {
          certificatePem: overPublicKey(
            fx("rsa-cert.pem"),
            publicKey.export({ type: "spki", format: "der" }),
          ),
        }),
      ErrorCode.CERT_INVALID,
    );

    expect(err.message).toBe("Certificate invalid: private key PEM is not parseable");
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
        .map((row) => [row.success, row.secret_id, row.detail?.error]),
    ).toEqual([[false, null, ErrorCode.CERT_INVALID]]);
  });

  it("a request beside a certificate is held as well", async () => {
    const err = await expectVaultError(
      () =>
        engine.importCertificate("r", fx("rsa-key.pem"), {
          certificatePem: fx("rsa-cert.pem"),
          csrPem: fx("other-request.pem"),
        }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
    expect(err.message).toBe("Private key does not match certificate request");
    expect(storedIds()).toEqual({ secrets: [], certificates: [] });
  });

  it.each(["ec-request.pem", "ml-dsa-65-request.pem"])(
    "a request of another key type is refused, and the next import of a good pair succeeds: %s",
    async (request) => {
      const equals = vi.spyOn(KeyObject.prototype, "equals");
      await expectVaultError(
        () =>
          engine.importCertificate("r", fx("rsa-key.pem"), {
            csrPem: fx(request),
            subject: "CN=r",
          }),
        ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      );
      // Between two key types it leaves an OpenSSL error queued that a later createPrivateKey can
      // throw. The refusal's audit row clears the queue as it draws its IV, so the import below
      // would not show it.
      expect(equals).toHaveBeenCalledTimes(0);

      const { secretId } = await engine.importCertificate("next", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      });
      expect(storedIds()).toEqual({ secrets: [secretId], certificates: [secretId] });
    },
  );

  it("honours autoRenew, renewBeforeDays, chainPem and project", async () => {
    const { handle, secretId } = await engine.importCertificate(
      "opts-cert",
      fx("rsa-key.pem"),
      {
        certificatePem: fx("rsa-cert.pem"),
        chainPem: fx("ec-cert.pem"),
        autoRenew: true,
        acmeIssued: true,
        renewBeforeDays: 14,
      },
      "webops",
    );
    expect(handle).toBe("secret://webops/opts-cert");

    const row = storedCert(secretId) as StoredCertRow;
    expect(row.auto_renew).toBe(1);
    expect(row.renew_before_days).toBe(14);
    expect(row.chain_pem).toBe(fx("ec-cert.pem"));
  });

  it("always writes secret.create and cert.issue, with acme flagging the ACME path", async () => {
    const { secretId: plainId } = await engine.importCertificate("plain-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });
    const { secretId: acmeId } = await engine.importCertificate("acme-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      acmeIssued: true,
    });

    const events = engine.queryAudit({ limit: 50 });
    for (const id of [plainId, acmeId]) {
      const forSecret = events.filter((e) => e.secret_id === id).map((e) => e.event_type);
      expect(forSecret).toContain("secret.create");
      expect(forSecret).toContain("cert.issue");
    }

    const plainIssue = events.find((e) => e.event_type === "cert.issue" && e.secret_id === plainId);
    const acmeIssue = events.find((e) => e.event_type === "cert.issue" && e.secret_id === acmeId);
    expect(plainIssue?.detail?.acme).toBe(false);
    expect(acmeIssue?.detail?.acme).toBe(true);
    expect(plainIssue?.detail?.subject).toBe("CN=fixture.example.com");
  });

  it("writes a cert.issue row for a CSR-only import too", async () => {
    const { secretId } = await engine.importCertificate("csr-audit", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=csr.example.com",
    });
    const issue = engine
      .queryAudit({ limit: 50 })
      .find((e) => e.event_type === "cert.issue" && e.secret_id === secretId);
    expect(issue?.detail?.acme).toBe(false);
    expect(issue?.detail?.not_after).toBeNull();
  });

  it("keeps the private key out of the cert.issue audit detail", async () => {
    const { secretId } = await engine.importCertificate("audit-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      acmeIssued: true,
    });
    const issue = engine
      .queryAudit({ limit: 50 })
      .find((e) => e.event_type === "cert.issue" && e.secret_id === secretId);
    expect(issue).toBeDefined();
    expectAbsent(JSON.stringify(issue?.detail), PEM_ARMOR);
  });

  it("refuses to import while the vault is locked", async () => {
    await engine.lock();
    await expect(
      engine.importCertificate("locked", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      }),
    ).rejects.toMatchObject({ code: ErrorCode.VAULT_LOCKED });
  });

  it("a seal at the import's wait leaves no secret", async () => {
    const opts = { certificatePem: fx("rsa-cert.pem") };
    const begun = nameIndex.started();
    const twin = await engine.importCertificate("twin-cert", fx("rsa-key.pem"), opts);
    const held = nameIndex.hold(nameIndex.started() - begun);
    const importing = quiet(engine.importCertificate("held-cert", fx("rsa-key.pem"), opts));
    try {
      await held.entered;
      await sealAtNextCall(engine);
    } finally {
      held.release();
    }

    await expectVaultError(() => importing, ErrorCode.VAULT_LOCKED);
    await engine.unlock("password");
    expect(storedIds()).toEqual({ secrets: [twin.secretId], certificates: [twin.secretId] });
  });

  // -------------------------------------------------------------------------
  // Attribution parity: `create` is not grantable per secret, so the caller
  // is attribution only — but a token-bearing import must not be
  // indistinguishable from the trusted local path in the trail.
  // -------------------------------------------------------------------------

  const IMPORTER = {
    principal_type: PrincipalType.AGENT,
    principal_id: "cert-importer",
    interface: "cli",
  } as const;

  it("attributes both the secret.create and the cert.issue row to the caller", async () => {
    const { secretId } = await engine.importCertificate(
      "attributed-cert",
      fx("rsa-key.pem"),
      { certificatePem: fx("rsa-cert.pem") },
      undefined,
      IMPORTER,
    );

    const create = engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_CREATE }).at(0);
    expect(create?.principal_type).toBe(PrincipalType.AGENT);
    expect(create?.principal_id).toBe("cert-importer");
    expect(create?.detail).toMatchObject({ interface: "cli" });

    const issue = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE }).at(0);
    expect(issue?.principal_type).toBe(PrincipalType.AGENT);
    expect(issue?.principal_id).toBe("cert-importer");
    expect(issue?.detail).toMatchObject({ interface: "cli", action: "import_certificate" });
  });

  it("leaves both rows NULL-principal on the trusted caller-less path", async () => {
    const { secretId } = await engine.importCertificate("local-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });

    const create = engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_CREATE }).at(0);
    expect(create?.principal_type).toBeNull();
    expect(create?.principal_id).toBeNull();
    expect(create?.detail).not.toHaveProperty("interface");

    const issue = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE }).at(0);
    expect(issue?.principal_type).toBeNull();
    expect(issue?.principal_id).toBeNull();
    expect(issue?.detail).not.toHaveProperty("interface");
  });

  it("attributes the denial row of a refused import", async () => {
    await expect(
      engine.importCertificate(
        "denied-cert",
        fx("other-key.pem"),
        { certificatePem: fx("rsa-cert.pem") },
        undefined,
        IMPORTER,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH });

    const denials = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.principal_type).toBe(PrincipalType.AGENT);
    expect(denials[0]?.principal_id).toBe("cert-importer");
    expect(denials[0]?.detail).toMatchObject({ interface: "cli" });
  });

  it("carries the caller into a CSR-only import as well", async () => {
    const { secretId } = await engine.importCertificate(
      "attributed-csr",
      fx("rsa-key.pem"),
      {
        csrPem: fx("rsa-request.pem"),
        subject: "CN=csr.example.com",
      },
      undefined,
      { principal_type: PrincipalType.TOOL, principal_id: "csr-bot", interface: "rest" },
    );

    const issue = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE }).at(0);
    expect(issue?.principal_type).toBe(PrincipalType.TOOL);
    expect(issue?.principal_id).toBe("csr-bot");
    expect(issue?.detail).toMatchObject({ interface: "rest" });
  });
});

// ---------------------------------------------------------------------------
// Certificate secrets on the generic value paths
// ---------------------------------------------------------------------------

/**
 * A vault-managed certificate's secrets-row payload is empty by construction,
 * so the generic value paths must refuse rather than hand out or inject a
 * zero-length credential. Both the read accessor and the use/injection path
 * are pinned.
 */
describe("certificate secrets are refused on the generic value paths", () => {
  beforeEach(async () => {
    await engine.initVault("password");
    await engine.importCertificate("tls-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });
  });

  it("refuses useSecret with an http action before any request is made", async () => {
    const before = requestCount;
    await expectVaultError(
      () =>
        engine.useSecret("secret://tls-cert", {
          type: "http",
          method: "GET",
          url: `${targetUrl}/x`,
          injection: { type: "bearer" },
        }),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );
    expect(requestCount).toBe(before);

    const denied = engine
      .queryAudit({ eventType: AuditEventType.SECRET_USE })
      .find((e) => e.detail?.error === "CERT_VALUE_UNSUPPORTED");
    expect(denied?.success).toBe(false);
  });

  it("refuses useSecret with a process action before any spawn", async () => {
    await expect(
      engine.useSecret("secret://tls-cert", {
        type: "process",
        command: "node",
        args: ["-e", ""],
        env_var: "TOKEN",
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_VALUE_UNSUPPORTED });
  });

  it("refuses an expired vault-managed certificate without transitioning it", async () => {
    const { secretId } = await engine.importCertificate("exp-managed", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
    });
    const before = requestCount;

    await expectVaultError(
      () =>
        engine.useSecret("secret://exp-managed", {
          type: "http",
          method: "GET",
          url: `${targetUrl}/x`,
          injection: { type: "bearer" },
        }),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );

    expect(requestCount).toBe(before);
    // The renewal census reads `secrets.status`, so a transition here would
    // drop the certificate that most needs renewing.
    expect(storedSecretStatus(secretId)).toBe("active");
    expect(engine.getExpiringCertificates(30).some((r) => r.secret_id === secretId)).toBe(true);

    const uses = engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_USE });
    expect(uses).toHaveLength(1);
    expect(uses[0]?.success).toBe(false);
    expect(uses[0]?.detail).toMatchObject({ error: "CERT_VALUE_UNSUPPORTED" });
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_EXPIRE })).toHaveLength(
      0,
    );
  });

  it("refuses a CSR-pending certificate secret with the certificate code", async () => {
    const { secretId } = await engine.importCertificate("csr-pending-use", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=csr-pending.example.com",
    });

    await expectVaultError(
      () =>
        engine.useSecret("secret://csr-pending-use", {
          type: "http",
          method: "GET",
          url: `${targetUrl}/x`,
          injection: { type: "bearer" },
        }),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );

    expect(storedSecretStatus(secretId)).toBe("pending");
  });

  it("refuses the direct value accessor", async () => {
    await expect(engine.getSecretValue("secret://tls-cert")).rejects.toMatchObject({
      code: ErrorCode.CERT_VALUE_UNSUPPORTED,
    });

    const denied = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .find((e) => e.detail?.error === "CERT_VALUE_UNSUPPORTED");
    expect(denied?.success).toBe(false);
  });

  it("never leaks key material in the refusal message", async () => {
    const err = await engine.getSecretValue("secret://tls-cert").catch((e: unknown) => e);
    expectAbsent((err as Error).message, PEM_ARMOR);
    expect((err as Error).message).toBe(
      "Certificate secrets cannot be used as a raw value: secret://tls-cert",
    );
  });

  it("still allows metadata reads of the certificate secret", async () => {
    const info = await engine.getSecretInfo("secret://tls-cert");
    expect(info.type).toBe("certificate");
    expect(info.status).toBe("active");
  });
});

// ---------------------------------------------------------------------------
// Backward compatibility: generic certificate-typed secrets
// ---------------------------------------------------------------------------

/**
 * `certificate` has always been a legal type on the generic create paths
 * (`secret set -t certificate`, REST createSecretSchema, the MCP create-secret
 * tool), and those secrets carry a real payload. They have no `certificates`
 * row, so the refusal must not touch them — otherwise it strands every
 * credential created that way.
 */
describe("generic certificate-typed secrets keep working", () => {
  // Single-line: a multi-line PEM is not a legal HTTP header value, and the
  // point here is the value path, not what a caller chose to store.
  const legacyValue = "legacy-certificate-credential";

  beforeEach(async () => {
    await engine.initVault("password");
    await engine.createSecret({
      name: "legacy-cert",
      type: SecretType.CERTIFICATE,
      value: new Uint8Array(Buffer.from(legacyValue, "utf8")),
    });
  });

  it("has no certificates row, which is what distinguishes it from an import", () => {
    const id = engine.listSecrets().find((x) => x.name === "legacy-cert")?.handle;
    expect(id).toBe("secret://legacy-cert");
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT COUNT(*) AS n FROM certificates").get() as { n: number };
    db.close();
    expect(rows.n).toBe(0);
  });

  it("returns its value from the direct accessor", async () => {
    const value = await engine.getSecretValue("secret://legacy-cert");
    expect(Buffer.from(value).toString("utf8")).toBe(legacyValue);
  });

  it("injects its value through a useSecret http action", async () => {
    await engine.setInjectionPolicy("secret://legacy-cert", {
      url_allowlist: [`${targetUrl}/*`],
    });
    const res = await engine.useSecret("secret://legacy-cert", {
      type: "http",
      method: "GET",
      url: `${targetUrl}/legacy`,
      injection: { type: "bearer" },
    });
    if (res.type !== "http") throw new Error("expected http result");
    expect(res.status).toBe(200);
    expect(requestCount).toBe(1);
    expect(lastAuthHeader).toBe(`Bearer ${legacyValue}`);
  });

  it("keeps working alongside an imported certificate in the same vault", async () => {
    await engine.importCertificate("managed-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });

    const legacy = await engine.getSecretValue("secret://legacy-cert");
    expect(Buffer.from(legacy).toString("utf8")).toBe(legacyValue);

    await expect(engine.getSecretValue("secret://managed-cert")).rejects.toMatchObject({
      code: ErrorCode.CERT_VALUE_UNSUPPORTED,
    });
  });
});

/**
 * One predicate, four paths. The certificates ROW — not the type — is what
 * marks a secret as vault-managed: `certificate` has always been a legal type
 * on the generic create paths, and those secrets carry a real payload. Each
 * case drives both arms of one path, so keying on the type alone reds all four.
 */
describe("the vault-managed discriminator on all four value paths", () => {
  const LEGACY = new Uint8Array(Buffer.from("legacy-credential", "utf8"));

  beforeEach(async () => {
    await engine.initVault("password");
    await engine.importCertificate("managed", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });
  });

  it("getSecretValue: refuses the managed certificate, returns the generic one", async () => {
    await engine.createSecret({ name: "plain", type: SecretType.CERTIFICATE, value: LEGACY });

    await expectVaultError(
      () => engine.getSecretValue("secret://managed"),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );
    expect(Buffer.from(await engine.getSecretValue("secret://plain")).toString("utf8")).toBe(
      "legacy-credential",
    );
  });

  it("setSecretValue: refuses the managed certificate, accepts the generic one", async () => {
    await engine.createSecret({ name: "plain", type: SecretType.CERTIFICATE });

    await expectVaultError(
      () => engine.setSecretValue("secret://managed", LEGACY),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );
    await engine.setSecretValue("secret://plain", LEGACY);
    expect(engine.listSecrets().find((x) => x.name === "plain")?.status).toBe("active");
  });

  it("rotateSecret: refuses the managed certificate, rotates the generic one", async () => {
    await engine.createSecret({ name: "plain", type: SecretType.CERTIFICATE, value: LEGACY });

    await expectVaultError(
      () => engine.rotateSecret("secret://managed", LEGACY),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );
    await engine.rotateSecret("secret://plain", new Uint8Array(Buffer.from("v2", "utf8")));
    expect(Buffer.from(await engine.getSecretValue("secret://plain")).toString("utf8")).toBe("v2");
  });

  it("useSecret: refuses the managed certificate, injects the generic one", async () => {
    await engine.createSecret({ name: "plain", type: SecretType.CERTIFICATE, value: LEGACY });
    await engine.setInjectionPolicy("secret://plain", { url_allowlist: [`${targetUrl}/*`] });
    await engine.setInjectionPolicy("secret://managed", { url_allowlist: [`${targetUrl}/*`] });
    const action = {
      type: "http",
      method: "GET",
      url: `${targetUrl}/x`,
      injection: { type: "bearer" },
    } as const;

    await expectVaultError(
      () => engine.useSecret("secret://managed", action),
      ErrorCode.CERT_VALUE_UNSUPPORTED,
    );
    const res = await engine.useSecret("secret://plain", action);
    if (res.type !== "http") throw new Error("expected http result");
    expect(lastAuthHeader).toBe("Bearer legacy-credential");
  });
});

// ---------------------------------------------------------------------------
// Certificate read accessors + ACME account storage
// ---------------------------------------------------------------------------

describe("certificate accessors", () => {
  let secretId: string;

  beforeEach(async () => {
    await engine.initVault("password");
    ({ secretId } = await engine.importCertificate("acc-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 30,
    }));
  });

  it("getCertificateStatus reports metadata without decrypting", async () => {
    // Every decrypt under a zeroed KEK fails, so a status read that decrypted
    // anything would throw; the private-key read below is the control.
    internals<{ kek: Uint8Array }>(engine).kek.fill(0);

    const st = engine.getCertificateStatus(secretId);
    expect(st.secret_id).toBe(secretId);
    expect(st.subject).toContain("fixture.example.com");
    expect(st.issuer).toBe("CN=fixture.example.com");
    expect(st.not_before).toBeLessThanOrEqual(Date.now());
    expect(st.not_after).toBeGreaterThan(Date.now());
    expect(st.auto_renew).toBe(false);
    expect(st.renewal_status).toBe("ok");
    await expectVaultError(
      () => engine.getCertificatePrivateKey(secretId),
      ErrorCode.ENCRYPTION_ERROR,
    );
  });

  it("reports auto_renew from the stored row", async () => {
    const { secretId: autoId } = await engine.importCertificate("auto-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      autoRenew: true,
      acmeIssued: true,
    });
    expect(engine.getCertificateStatus(autoId).auto_renew).toBe(true);
  });

  it("renewal_status is expiring_soon inside renew_before_days", async () => {
    const { secretId: soonId } = await engine.importCertificate("soon-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      renewBeforeDays: 30,
    });
    setValidity(soonId, Date.now() - 80 * 86_400_000, Date.now() + 10 * 86_400_000);
    expect(engine.getCertificateStatus(soonId).renewal_status).toBe("expiring_soon");
  });

  it("renewal_status is expired past not_after", async () => {
    const { secretId: expId } = await engine.importCertificate("exp-cert", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
    });
    expect(engine.getCertificateStatus(expId).renewal_status).toBe("expired");
  });

  it("renewal_status is no_certificate for a CSR-only import", async () => {
    const { secretId: csrId } = await engine.importCertificate("csr-status", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=pending.example.com",
    });
    const st = engine.getCertificateStatus(csrId);
    expect(st.renewal_status).toBe("no_certificate");
    expect(st.not_after).toBeNull();
    expect(st.not_before).toBeNull();
    expect(st.issuer).toBeNull();
  });

  it("status names the key from the certificate, or from the request of a pending one, and decrypts nothing", async () => {
    const { secretId: certId } = await engine.importCertificate("ec-status", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
    });
    const { secretId: pendingId } = await engine.importCertificate(
      "pq-status",
      fx("ml-dsa-65-key-both.pem"),
      { csrPem: fx("ml-dsa-65-request.pem"), subject: "CN=pq.example.com" },
    );
    const keyOf = (id: string): (string | null)[] => {
      const { key_algorithm, key_class } = engine.getCertificateStatus(id);
      return [key_algorithm, key_class];
    };
    resetDecrypted();

    expect(keyOf(certId)).toEqual(["EC P-256", "flagged"]);
    expect(keyOf(pendingId)).toEqual(["ML-DSA-65", "post-quantum"]);
    setPem(pendingId, "csr_pem", "not a request");
    expect(keyOf(pendingId)).toEqual([null, null]);
    setPem(pendingId, "csr_pem", fx("ml-dsa-65-request.pem"));
    setPem(pendingId, "certificate_pem", "not a certificate");
    expect(keyOf(pendingId)).toEqual([null, null]);

    expect(decryptedAads()).toEqual([]);
  });

  it("status names no key whose point is the one at infinity, a certificate's or a request's, and asks node for no details of it", async () => {
    const { secretId: id } = await engine.importCertificate("odd", fx("p384-key.pem"), {
      certificatePem: fx("p384-cert.pem"),
      csrPem: fx("p384-request.pem"),
    });
    const odd = atInfinity(
      createPublicKey(fx("p384-key.pem")).export({ type: "spki", format: "der" }),
    );
    const details = watchKeyDetails();
    try {
      setPem(id, "certificate_pem", overPublicKey(fx("p384-cert.pem"), odd));
      expect(engine.getCertificateStatus(id)).toMatchObject({
        subject: "CN=fixture.example.com",
        renewal_status: "ok",
        key_algorithm: null,
        key_class: null,
      });
      setPem(id, "certificate_pem", "");
      setPem(id, "csr_pem", overPublicKey(fx("p384-request.pem"), odd));
      expect(engine.getCertificateStatus(id)).toMatchObject({
        key_algorithm: null,
        key_class: null,
      });
      expect(details).toHaveBeenCalledTimes(0);
    } finally {
      details.mockRestore();
    }
  });

  it("status names a key whose curve's parameters stand in full EC, flagged, a certificate's or a request's, and asks node for no details of it, where the trail names the curve of the private key beside it", async () => {
    const own = ecdsaParts("nistp384");
    const inFull = createPublicKey(EXPLICIT_EC_FORMS["PKCS#8"](own)).export({
      type: "spki",
      format: "der",
    });
    const { secretId: id } = await engine.importCertificate("odd", ECDSA_PEM_FORMS["PKCS#8"](own), {
      certificatePem: overPublicKey(fx("p384-cert.pem"), inFull),
    });
    const details = watchKeyDetails();
    try {
      expect(engine.getCertificateStatus(id)).toMatchObject({
        renewal_status: "ok",
        key_algorithm: "EC",
        key_class: "flagged",
      });
      setPem(id, "certificate_pem", "");
      setPem(id, "csr_pem", overPublicKey(fx("p384-request.pem"), inFull));
      expect(engine.getCertificateStatus(id)).toMatchObject({
        renewal_status: "no_certificate",
        key_algorithm: "EC",
        key_class: "flagged",
      });
      expect(details).toHaveBeenCalledTimes(0);
    } finally {
      details.mockRestore();
    }
    expect(
      engine
        .queryAudit({ secretId: id, eventType: AuditEventType.CERT_ISSUE })
        .map((row) => row.detail?.key_algorithm),
    ).toEqual(["EC P-384"]);
  });

  it("every successful cert.issue row names the key's algorithm", async () => {
    const { secretId: attachedId } = await engine.importCertificate("late", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=fixture.example.com",
    });
    await engine.updateCertificate(attachedId, fx("rsa-cert.pem"));
    await engine.updateCertificate(attachedId, fx("rsa-cert-renewed.pem"), undefined, {
      renewed: true,
    });
    const rowsOf = (id: string, eventType: AuditEventType): (Record<string, unknown> | null)[] =>
      engine
        .queryAudit({ secretId: id, eventType })
        .map((row) => row.detail)
        .reverse();

    const [imported] = rowsOf(secretId, AuditEventType.CERT_ISSUE);
    expect(imported).toMatchObject({ action: "import_certificate", key_algorithm: "RSA 2048" });
    const [pending, attached] = rowsOf(attachedId, AuditEventType.CERT_ISSUE);
    expect(pending).toMatchObject({ action: "import_certificate", key_algorithm: "RSA 2048" });
    expect(attached).toMatchObject({ action: "update_certificate", key_algorithm: "RSA 2048" });
    const renewals = rowsOf(attachedId, AuditEventType.CERT_RENEW);
    expect(renewals).toHaveLength(1);
    expect("key_algorithm" in (renewals[0] as object)).toBe(false);
  });

  it("getCertificateStatus on the trusted (caller-less) path writes one NULL-principal secret.read row", () => {
    engine.getCertificateStatus(secretId);
    const reads = engine.queryAudit({
      eventType: AuditEventType.SECRET_READ,
      secretId,
    });
    expect(reads.length).toBe(1);
    expect(reads[0]?.success).toBe(true);
    expect(reads[0]?.principal_type).toBeNull();
    expect(reads[0]?.detail).toEqual({ config: "certificate_status" });
  });

  it("getCertificatePrivateKey returns the PEM and writes one secret.read audit row", async () => {
    const pem = await engine.getCertificatePrivateKey(secretId);
    expect(pem).toContain("PRIVATE KEY");
    expect(pem).toBe(fx("rsa-key.pem"));

    const reads = engine
      .queryAudit({ limit: 50 })
      .filter(
        (e) =>
          e.event_type === "secret.read" &&
          e.secret_id === secretId &&
          e.detail?.config === "certificate_private_key",
      );
    expect(reads.length).toBe(1);
    expect(reads[0]?.success).toBe(true);
    expectAbsent(JSON.stringify(reads[0]?.detail), PEM_ARMOR);
    expect(reads[0]?.detail).toMatchObject({ config: "certificate_private_key" });
  });

  it("getCertificatePrivateKey round-trips an EC key too", async () => {
    const { secretId: ecId } = await engine.importCertificate("ec-acc", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
    });
    expect(await engine.getCertificatePrivateKey(ecId)).toBe(fx("ec-key.pem"));
  });

  it("getCertificatePem returns cert, chain and csr and audits the read", () => {
    const pems = engine.getCertificatePem(secretId);
    expect(pems.certificatePem).toBe(fx("rsa-cert.pem"));
    expect(pems.chainPem).toBeNull();
    expect(pems.csrPem).toBeNull();
    const reads = engine.queryAudit({
      eventType: AuditEventType.SECRET_READ,
      secretId,
    });
    expect(reads.length).toBe(1);
    expect(reads[0]?.detail).toEqual({ config: "certificate_pem" });
    expect(JSON.stringify(reads[0]?.detail)).not.toContain("CERTIFICATE");
  });

  it("getCertificatePem returns the stored chain and csr when present", async () => {
    const csr = fx("rsa-request.pem");
    const { secretId: fullId } = await engine.importCertificate("full-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      chainPem: fx("ec-cert.pem"),
      csrPem: csr,
    });
    const pems = engine.getCertificatePem(fullId);
    expect(pems.chainPem).toBe(fx("ec-cert.pem"));
    expect(pems.csrPem).toBe(csr);
  });

  it("getCertificatePem answers pqKeyExchange from the stored policy, as each write leaves it", async () => {
    expect(engine.getCertificatePem(secretId).pqKeyExchange).toBe(false);
    await engine.setInjectionPolicy("secret://acc-cert", { pq_key_exchange: true });
    expect(engine.getCertificatePem(secretId).pqKeyExchange).toBe(true);
    await engine.setInjectionPolicy("secret://acc-cert", { pq_key_exchange: false });
    expect(engine.getCertificatePem(secretId).pqKeyExchange).toBe(false);
  });

  it("getCertificatePem refuses a record whose policy does not load, with one failed secret.read row", async () => {
    storeInjectionPolicyBlob(engine, secretId, {}, { raw: "{" });

    await expectVaultError(() => engine.getCertificatePem(secretId), ErrorCode.VAULT_CORRUPTED);

    expect(
      engine
        .queryAudit({ eventType: AuditEventType.SECRET_READ, secretId })
        .map(({ success, detail }) => ({ success, detail })),
    ).toEqual([
      {
        success: false,
        detail: { config: "certificate_pem", error: ErrorCode.VAULT_CORRUPTED },
      },
    ]);
  });

  it("getCertificateStatus on a non-certificate secret throws CERT_NOT_CONFIGURED", async () => {
    await engine.createSecret({
      name: "plain",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from("plain-value", "utf8")),
    });
    const plainId = await engine.resolveSecretId("secret://plain");
    expect(() => engine.getCertificateStatus(plainId)).toThrow(
      expect.objectContaining({ code: ErrorCode.CERT_NOT_CONFIGURED }),
    );
  });

  it("every accessor refuses a secret without a certificates row", async () => {
    await engine.createSecret({
      name: "plain2",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from("v", "utf8")),
    });
    const plainId = await engine.resolveSecretId("secret://plain2");
    const notConfigured = expect.objectContaining({ code: ErrorCode.CERT_NOT_CONFIGURED });

    expect(() => engine.getCertificatePem(plainId)).toThrow(notConfigured);
    await expect(engine.getCertificatePrivateKey(plainId)).rejects.toMatchObject({
      code: ErrorCode.CERT_NOT_CONFIGURED,
    });
    await expectVaultError(() => engine.getAcmeAccount(plainId), ErrorCode.CERT_NOT_CONFIGURED);
  });

  it("an import carrying acmeAccountJson stores the account in the cert.issue transaction", async () => {
    const { secretId: acmeId } = await engine.importCertificate("acme-web", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
      acmeIssued: true,
      acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
    });

    const row = storedCert(acmeId) as StoredCertRow;
    expect(row.acme_account_encrypted).not.toBeNull();
    expect((row.acme_account_encrypted as Buffer).toString("utf8")).not.toContain("accountUrl");
    expect(JSON.parse((await engine.getAcmeAccount(acmeId)) as string)).toEqual({
      privateKeyPem: "k",
      accountUrl: "u",
    });

    const issue = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => e.secret_id === acmeId);
    expect(issue).toHaveLength(1);
    expect(issue[0]?.detail).toMatchObject({ acme: true, acme_account: true });
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.POLICY_GRANT })
        .filter((e) => e.secret_id === acmeId),
    ).toHaveLength(0);
  });

  it("a token-bearing ACME import attributes the cert.issue row and still writes no policy.grant row", async () => {
    const { secretId: acmeId } = await engine.importCertificate(
      "acme-web",
      fx("ec-key.pem"),
      {
        certificatePem: fx("ec-cert.pem"),
        acmeIssued: true,
        acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
      },
      undefined,
      { principal_type: PrincipalType.AGENT, principal_id: "acme-bot", interface: "cli" },
    );

    const issue = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => e.secret_id === acmeId);
    expect(issue).toHaveLength(1);
    expect(issue[0]?.principal_type).toBe(PrincipalType.AGENT);
    expect(issue[0]?.principal_id).toBe("acme-bot");
    expect(issue[0]?.detail).toMatchObject({ acme: true, acme_account: true, interface: "cli" });
    expect(
      engine
        .queryAudit({ eventType: AuditEventType.POLICY_GRANT })
        .filter((e) => e.secret_id === acmeId),
    ).toHaveLength(0);
  });

  it("rolls the ACME account back with the certificate and the secret when the cert.issue write fails", async () => {
    // Pass 1 = the secret.create row, so the break lands on the cert.issue row
    // of the same transaction.
    failAuditInsertAfter(1);

    await expectUnwritten(() =>
      engine.importCertificate("acme-rb", fx("ec-key.pem"), {
        certificatePem: fx("ec-cert.pem"),
        acmeIssued: true,
        acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
      }),
    );

    vi.restoreAllMocks();
    expect(storedIds()).toEqual({ secrets: [secretId], certificates: [secretId] });
  });

  it("a manual import records acme_account: false and stores no account", async () => {
    const { secretId: plainCertId } = await engine.importCertificate(
      "manual-web",
      fx("ec-key.pem"),
      {
        certificatePem: fx("ec-cert.pem"),
      },
    );
    const issue = engine
      .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => e.secret_id === plainCertId);
    expect(issue[0]?.detail).toMatchObject({ acme: false, acme_account: false });
    await expect(engine.getAcmeAccount(plainCertId)).resolves.toBeNull();
  });

  it("acmeAccountJson without acmeIssued is refused before any write", async () => {
    await expectVaultError(
      () =>
        engine.importCertificate("bad-acme", fx("ec-key.pem"), {
          certificatePem: fx("ec-cert.pem"),
          acmeAccountJson: "{}",
        }),
      ErrorCode.INVALID_INPUT,
    );
    await expect(engine.resolveSecretId("secret://bad-acme")).rejects.toMatchObject({
      code: ErrorCode.SECRET_NOT_FOUND,
    });
  });

  it("ACME account roundtrips through KEK encryption and is stored encrypted", async () => {
    await expect(engine.getAcmeAccount(secretId)).resolves.toBeNull();

    const { secretId: acmeId } = await engine.importCertificate(
      "roundtrip-acme",
      fx("ec-key.pem"),
      {
        certificatePem: fx("ec-cert.pem"),
        acmeIssued: true,
        acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
      },
    );
    expect(JSON.parse((await engine.getAcmeAccount(acmeId)) as string)).toEqual({
      privateKeyPem: "k",
      accountUrl: "u",
    });

    const row = storedCert(acmeId) as StoredCertRow;
    expect(row.acme_account_encrypted).not.toBeNull();
    expect((row.acme_account_encrypted as Buffer).toString("utf8")).not.toContain("accountUrl");
  });

  it("getAcmeAccount writes one secret.read row for a stored account", async () => {
    const { secretId: acmeId } = await engine.importCertificate("read-row-acme", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
      acmeIssued: true,
      acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: "u" }),
    });
    await expect(engine.getAcmeAccount(acmeId)).resolves.toContain("accountUrl");

    const reads = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => e.secret_id === acmeId && e.detail?.config === "acme_account");
    expect(reads.length).toBe(1);
    expect(reads[0]?.success).toBe(true);
    expect(reads[0]?.detail).toMatchObject({ config: "acme_account" });
    expect(JSON.stringify(reads[0]?.detail)).not.toContain("privateKeyPem");
  });

  it("getAcmeAccount writes no secret.read row when no account is stored", async () => {
    await expect(engine.getAcmeAccount(secretId)).resolves.toBeNull();
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_READ }).length).toBe(0);
  });

  it("an ACME account blob is bound to its own secret by AAD", async () => {
    const { secretId: acmeId } = await engine.importCertificate("aad-acme", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
      acmeIssued: true,
      acmeAccountJson: JSON.stringify({ accountUrl: "u" }),
    });
    const { secretId: otherId } = await engine.importCertificate("other-acme", fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
    });
    transplantAcmeBlob(acmeId, otherId);
    await expectVaultError(() => engine.getAcmeAccount(otherId), ErrorCode.ENCRYPTION_ERROR);
  });

  it("getExpiringCertificates finds the expired fixture within 30 days", async () => {
    await engine.importCertificate("exp2", fx("expired-key.pem"), {
      certificatePem: fx("expired-cert.pem"),
    });
    const rows = engine.getExpiringCertificates(30);
    expect(rows.some((r) => r.subject.includes("expired.example.com"))).toBe(true);
    expect(rows.some((r) => r.subject.includes("fixture.example.com"))).toBe(false);
  });

  it("getExpiringCertificates widens with the window", () => {
    expect(engine.getExpiringCertificates(30).length).toBe(0);
    const wide = engine.getExpiringCertificates(4000);
    expect(wide.some((r) => r.subject.includes("fixture.example.com"))).toBe(true);
  });

  it("getExpiringCertificates skips a CSR-only certificate", async () => {
    await engine.importCertificate("csr-expiring", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=csr-expiring.example.com",
    });
    const rows = engine.getExpiringCertificates(4000);
    expect(rows.some((r) => r.subject.includes("csr-expiring.example.com"))).toBe(false);
  });

  it("every accessor refuses while the vault is locked", async () => {
    await engine.lock();
    const locked = expect.objectContaining({ code: ErrorCode.VAULT_LOCKED });

    expect(() => engine.getCertificateStatus(secretId)).toThrow(locked);
    expect(() => engine.getCertificatePem(secretId)).toThrow(locked);
    await expect(engine.getCertificatePrivateKey(secretId)).rejects.toMatchObject({
      code: ErrorCode.VAULT_LOCKED,
    });
    expect(() => engine.getExpiringCertificates(30)).toThrow(locked);
    await expectVaultError(() => engine.getAcmeAccount(secretId), ErrorCode.VAULT_LOCKED);
  });
});

// ---------------------------------------------------------------------------
// Certificate secrets on the generic value-write path
// ---------------------------------------------------------------------------

/**
 * The read side already refuses (`getSecretValue`); both write sides must too.
 * Without it `secret set` hands a CSR-pending certificate an unrelated payload
 * and flips it ACTIVE — a certificate that reports itself issued while the
 * certificates row still has no leaf — and `secret rotate` plants an
 * unreachable payload under a `secret.rotate` row claiming the credential
 * changed. A certificate is re-credentialed through `updateCertificate` only.
 */
describe("certificate secrets are refused on the generic value-write path", () => {
  beforeEach(async () => {
    await engine.initVault("password");
  });

  it("refuses setSecretValue on a CSR-pending certificate and leaves it PENDING", async () => {
    const { secretId } = await engine.importCertificate("csr-set", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=pending.example.com",
    });

    await expect(
      engine.setSecretValue("secret://csr-set", new Uint8Array(Buffer.from("attacker", "utf8"))),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_VALUE_UNSUPPORTED });

    expect(engine.listSecrets().find((x) => x.name === "csr-set")?.status).toBe("pending");

    // The denial row is addressed by secret id, not only by its detail.
    const denials = engine
      .queryAudit({ secretId, eventType: AuditEventType.SECRET_CREATE })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.detail).toMatchObject({
      handle: "secret://csr-set",
      action: "set_value",
      error: ErrorCode.CERT_VALUE_UNSUPPORTED,
    });
  });

  it("refuses setSecretValue on an active imported certificate too", async () => {
    const { secretId } = await engine.importCertificate("active-set", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });

    await expect(
      engine.setSecretValue("secret://active-set", new Uint8Array(Buffer.from("x", "utf8"))),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_VALUE_UNSUPPORTED });

    expect(
      engine
        .queryAudit({ secretId, eventType: AuditEventType.SECRET_CREATE })
        .filter((e) => !e.success).length,
    ).toBe(1);
  });

  it("refuses rotateSecret on an imported certificate", async () => {
    const { secretId } = await engine.importCertificate("rotate-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });

    await expect(
      engine.rotateSecret("secret://rotate-cert", new Uint8Array(Buffer.from("planted", "utf8"))),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_VALUE_UNSUPPORTED });

    // No misleading success row, and the denial carries the secret id.
    const rotates = engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_ROTATE });
    expect(rotates.length).toBe(1);
    expect(rotates[0]?.success).toBe(false);
    expect(rotates[0]?.detail).toMatchObject({
      handle: "secret://rotate-cert",
      error: ErrorCode.CERT_VALUE_UNSUPPORTED,
    });

    // The key is untouched and still the legitimate read path's answer.
    expect(await engine.getCertificatePrivateKey(secretId)).toBe(fx("rsa-key.pem"));
  });

  it("still rotates a certificate-typed secret with no certificates row", async () => {
    await engine.createSecret({
      name: "legacy-rotate",
      type: SecretType.CERTIFICATE,
      value: new Uint8Array(Buffer.from("legacy-v1", "utf8")),
    });

    await engine.rotateSecret(
      "secret://legacy-rotate",
      new Uint8Array(Buffer.from("legacy-v2", "utf8")),
    );

    const value = await engine.getSecretValue("secret://legacy-rotate");
    expect(Buffer.from(value).toString("utf8")).toBe("legacy-v2");
    expect(
      engine.queryAudit({ eventType: AuditEventType.SECRET_ROTATE }).filter((e) => e.success)
        .length,
    ).toBe(1);
  });

  it("never leaks key material in the refusal message", async () => {
    await engine.importCertificate("msg-set", fx("rsa-key.pem"), {
      csrPem: fx("rsa-request.pem"),
      subject: "CN=m",
    });
    const err = await engine
      .setSecretValue("secret://msg-set", new Uint8Array(Buffer.from("x", "utf8")))
      .catch((e: unknown) => e);
    expect((err as Error).message).toBe(
      "Certificate secrets cannot be used as a raw value: secret://msg-set",
    );
  });

  it("still accepts a value for a certificate-typed secret with no certificates row", async () => {
    await engine.createSecret({ name: "legacy-pending", type: SecretType.CERTIFICATE });

    await engine.setSecretValue(
      "secret://legacy-pending",
      new Uint8Array(Buffer.from("legacy-value", "utf8")),
    );

    expect(engine.listSecrets().find((x) => x.name === "legacy-pending")?.status).toBe("active");
    const value = await engine.getSecretValue("secret://legacy-pending");
    expect(Buffer.from(value).toString("utf8")).toBe("legacy-value");
  });
});

// ---------------------------------------------------------------------------
// updateCertificate
// ---------------------------------------------------------------------------

describe("updateCertificate", () => {
  beforeEach(async () => {
    await engine.initVault("password");
  });

  /**
   * A CSR-pending import — the state an issuance completion lands on. The
   * placeholder subject deliberately differs from every fixture certificate's
   * subject, so "the parsed certificate overwrites the CSR's subject" is
   * observable rather than coincidentally equal.
   */
  async function pending(name: string, key = "rsa"): Promise<string> {
    const { secretId } = await engine.importCertificate(name, fx(`${key}-key.pem`), {
      csrPem: fx(`${key}-request.pem`),
      subject: "CN=pending-other.example.com",
    });
    return secretId;
  }

  it("attaches a certificate to a CSR-pending secret and activates it", async () => {
    const secretId = await pending("csr-then-cert");
    expect(storedCert(secretId)?.subject).toBe("CN=pending-other.example.com");

    await engine.updateCertificate(secretId, fx("rsa-cert.pem"));

    const info = engine.listSecrets().find((x) => x.name === "csr-then-cert");
    expect(info?.status).toBe("active");
    expect(engine.getCertificateStatus(secretId).renewal_status).toBe("ok");

    const row = storedCert(secretId) as StoredCertRow;
    expect(row.certificate_pem).toBe(fx("rsa-cert.pem"));
    // Rewritten from the parsed leaf, not the CSR placeholder above.
    expect(row.subject).toBe("CN=fixture.example.com");
    expect(row.issuer).toBe("CN=fixture.example.com");
    expect(row.serial_number).toBeTruthy();
    expect(row.not_before).toBeLessThanOrEqual(Date.now());
    expect(row.not_after).toBeGreaterThan(Date.now());
    expect(info?.expiresAt).toBe(row.not_after);
    // The CSR stays: renewal reuses it.
    expect(row.csr_pem).toBe(fx("rsa-request.pem"));
  });

  it("bumps the secret's updated_at", async () => {
    const secretId = await pending("touch-cert");
    backdateSecret(secretId);
    await engine.updateCertificate(secretId, fx("rsa-cert.pem"));
    expect(storedSecretUpdatedAt(secretId)).toBeGreaterThan(0);
  });

  it("refuses a certificate that does not match the stored key and writes nothing", async () => {
    const secretId = await pending("renew-mismatch", "other");

    await expect(engine.updateCertificate(secretId, fx("rsa-cert.pem"))).rejects.toMatchObject({
      code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    });

    expect(storedCert(secretId)?.certificate_pem).toBeNull();
    expect(engine.listSecrets().find((x) => x.name === "renew-mismatch")?.status).toBe("pending");
    // The verification really read the key, so the read stays on the record.
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_READ }).length).toBe(1);

    const denials = engine
      .queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.detail).toMatchObject({
      action: "update_certificate",
      error: ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    });
  });

  it("a stored key that does not parse answers VAULT_CORRUPTED, its failed row the same", async () => {
    const secretId = await pending("corrupt-key");
    replaceStoredKey(secretId, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----");

    const err = await expectVaultError(
      () => engine.updateCertificate(secretId, fx("rsa-cert.pem")),
      ErrorCode.VAULT_CORRUPTED,
    );

    expect(err.message).toBe("Vault corrupted: the stored certificate key does not parse");
    expect(
      engine
        .queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE, success: false })
        .map((e) => e.detail?.error),
    ).toEqual([ErrorCode.VAULT_CORRUPTED]);
  });

  it.each([
    { what: "an attach", renewed: false, eventType: AuditEventType.CERT_ISSUE },
    { what: "a renewal", renewed: true, eventType: AuditEventType.CERT_RENEW },
  ])(
    "a stored key whose scalar is longer than its curve answers as one that does not parse, at $what",
    async ({ renewed, eventType }) => {
      const secretId = await pending("long-key", "ec");
      replaceStoredKey(secretId, longScalarKey(fx("ec-key.pem")));
      const before = storedCert(secretId);

      const err = await expectVaultError(
        () => engine.updateCertificate(secretId, fx("ec-cert.pem"), undefined, { renewed }),
        ErrorCode.VAULT_CORRUPTED,
      );

      expect(err.message).toBe("Vault corrupted: the stored certificate key does not parse");
      expect(storedCert(secretId)).toEqual(before);
      expect(storedSecretStatus(secretId)).toBe("pending");
      expect(
        engine
          .queryAudit({ secretId, eventType, success: false })
          .map((e) => [e.detail?.action, e.detail?.error]),
      ).toEqual([["update_certificate", ErrorCode.VAULT_CORRUPTED]]);
    },
  );

  it.each([
    { what: "an attach", renewed: false, eventType: AuditEventType.CERT_ISSUE },
    { what: "a renewal", renewed: true, eventType: AuditEventType.CERT_RENEW },
  ])(
    "a sound stored key whose text is a byte over the cap is refused CERT_INVALID in words that name the limit alone, never as a corrupted vault, at $what; at the cap it is read",
    async ({ renewed, eventType }) => {
      const secretId = await pending("long-text", "ec");
      const atCap = fx("ec-key.pem").padEnd(MAX_PEM_TEXT_BYTES);
      replaceStoredKey(secretId, `${atCap} `);
      const before = storedCert(secretId);
      const update = (): Promise<unknown> =>
        engine.updateCertificate(secretId, fx("ec-cert.pem"), undefined, { renewed });

      const err = await expectVaultError(update, ErrorCode.CERT_INVALID);

      expect(err.message).toBe("Certificate invalid: private key PEM is over 262144 bytes");
      // Not toEqual: its red would print the stored key's 256 KiB of ciphertext twice.
      expect(storedCert(secretId)?.certificate_pem).toBeNull();
      expect(
        storedCert(secretId)?.private_key_encrypted.equals(before?.private_key_encrypted as Buffer),
      ).toBe(true);
      expect(storedSecretStatus(secretId)).toBe("pending");
      expect(
        engine
          .queryAudit({ secretId, eventType, success: false })
          .map((e) => [e.detail?.action, e.detail?.error]),
      ).toEqual([["update_certificate", ErrorCode.CERT_INVALID]]);

      replaceStoredKey(secretId, atCap);
      await update();
      expect(storedSecretStatus(secretId)).toBe("active");
    },
  );

  it("a certificate's text of a byte over the cap is refused at an attach in words that name the limit alone, before it or the stored key is read; at the cap it is attached", async () => {
    const secretId = await pending("long-cert");
    const atCap = fx("rsa-cert.pem").padEnd(MAX_PEM_TEXT_BYTES);

    for (const over of [`${atCap} `, "x".repeat(MAX_PEM_TEXT_BYTES + 1)]) {
      const err = await expectVaultError(
        () => engine.updateCertificate(secretId, over),
        ErrorCode.CERT_INVALID,
      );
      expect(err.message).toBe("Certificate invalid: certificate PEM is over 262144 bytes");
    }
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_READ })).toEqual([]);
    expect(storedCert(secretId)?.certificate_pem).toBeNull();
    expect(
      engine
        .queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE, success: false })
        .map((e) => e.detail?.error),
    ).toEqual([ErrorCode.CERT_INVALID, ErrorCode.CERT_INVALID]);

    await engine.updateCertificate(secretId, atCap);
    expect(storedCert(secretId)?.certificate_pem === atCap).toBe(true);
  });

  it("the cap is a caller's: a renewal stores a certificate's text over it, whose status then reads it, and an attach stores a chain over it", async () => {
    const secretId = await pending("long-answer");
    const over = fx("rsa-cert.pem").padEnd(MAX_PEM_TEXT_BYTES + 1);

    await engine.updateCertificate(secretId, over, undefined, { renewed: true });
    expect(storedCert(secretId)?.certificate_pem === over).toBe(true);
    expect(engine.getCertificateStatus(secretId)).toMatchObject({
      renewal_status: "ok",
      key_algorithm: "RSA 2048",
    });

    await engine.updateCertificate(secretId, fx("rsa-cert.pem"), over);
    expect(storedCert(secretId)?.chain_pem === over).toBe(true);
  });

  it("audits every pre-write refusal", async () => {
    const csrId = await pending("audited-refusals");
    await engine.revokeSecret("secret://audited-refusals");
    await expect(engine.updateCertificate(csrId, fx("rsa-cert.pem"))).rejects.toMatchObject({
      code: ErrorCode.SECRET_REVOKED,
    });
    expect(
      engine
        .queryAudit({ secretId: csrId, eventType: AuditEventType.CERT_ISSUE })
        .filter((e) => !e.success)
        .map((e) => e.detail?.error),
    ).toEqual([ErrorCode.SECRET_REVOKED]);

    const parseId = await pending("audited-parse");
    await expect(
      engine.updateCertificate(parseId, "-----BEGIN CERTIFICATE-----\nx\n", undefined, {
        renewed: true,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_INVALID });
    const parseDenials = engine
      .queryAudit({ secretId: parseId, eventType: AuditEventType.CERT_RENEW })
      .filter((e) => !e.success);
    expect(parseDenials.length).toBe(1);
    expect(parseDenials[0]?.detail).toMatchObject({
      action: "update_certificate",
      error: ErrorCode.CERT_INVALID,
    });

    await engine.createSecret({
      name: "audited-noconfig",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from("v", "utf8")),
    });
    const plainId = await engine.resolveSecretId("secret://audited-noconfig");
    await expect(engine.updateCertificate(plainId, fx("rsa-cert.pem"))).rejects.toMatchObject({
      code: ErrorCode.CERT_NOT_CONFIGURED,
    });
    const noConfig = engine
      .queryAudit({ secretId: plainId, eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(noConfig.length).toBe(1);
    expect(noConfig[0]?.detail).toMatchObject({ error: ErrorCode.CERT_NOT_CONFIGURED });
  });

  it("replaces an existing leaf with a new one for the same key", async () => {
    const { secretId } = await engine.importCertificate("real-renewal", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    });
    const before = storedCert(secretId) as StoredCertRow;

    await engine.updateCertificate(secretId, fx("rsa-cert-renewed.pem"), undefined, {
      renewed: true,
    });

    const after = storedCert(secretId) as StoredCertRow;
    expect(after.certificate_pem).toBe(fx("rsa-cert-renewed.pem"));
    expect(after.serial_number).not.toBe(before.serial_number);
    expect(after.not_after).toBeGreaterThan(before.not_after as number);
    expect(after.subject).toBe("CN=fixture.example.com");

    const info = engine.listSecrets().find((x) => x.name === "real-renewal");
    expect(info?.status).toBe("active");
    expect(info?.expiresAt).toBe(after.not_after);
    // The stored key is unchanged — a renewal re-certifies it, never replaces it.
    expect(await engine.getCertificatePrivateKey(secretId)).toBe(fx("rsa-key.pem"));

    const renews = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW });
    expect(renews.length).toBe(1);
    expect(renews[0]?.detail?.not_after).toBe(after.not_after);
  });

  it("a certificate without a subject is attached to a pending record", async () => {
    const secretId = await pending("late-bare", "no-subject");

    await engine.updateCertificate(secretId, fx("no-subject-cert.pem"));

    expect(engine.getCertificateStatus(secretId)).toMatchObject({
      subject: "",
      issuer: "CN=harpoc-second-ca",
      renewal_status: "ok",
    });
    expect(storedSecretStatus(secretId)).toBe("active");
    const [attached] = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE });
    expect(attached).toMatchObject({
      success: true,
      detail: { action: "update_certificate", subject: "" },
    });
  });

  it("a certificate without a subject replaces a certificate at a renewal", async () => {
    const { secretId } = await engine.importCertificate("bare", fx("no-subject-key.pem"), {
      certificatePem: fx("no-subject-cert.pem"),
    });

    await engine.updateCertificate(secretId, fx("no-subject-cert-renewed.pem"), undefined, {
      renewed: true,
    });

    expect(engine.getCertificateStatus(secretId).subject).toBe("");
    expect(storedCert(secretId)?.certificate_pem).toBe(fx("no-subject-cert-renewed.pem"));
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW })).toMatchObject([
      { success: true, detail: { action: "update_certificate", subject: "" } },
    ]);
  });

  it("refuses an unparseable certificate before the private key is read", async () => {
    const secretId = await pending("renew-garbage");

    await expect(
      engine.updateCertificate(
        secretId,
        "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.CERT_INVALID });

    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_READ }).length).toBe(0);
  });

  it("logs cert.renew when opts.renewed", async () => {
    const secretId = await pending("renew-me");
    await engine.updateCertificate(secretId, fx("rsa-cert.pem"), undefined, { renewed: true });

    const renews = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW });
    expect(renews.length).toBe(1);
    expect(renews[0]?.success).toBe(true);
    expect(renews[0]?.detail).toMatchObject({ subject: "CN=fixture.example.com" });
    expect(renews[0]?.detail?.not_after).toBeGreaterThan(Date.now());
  });

  it("auditCertRenewFailure writes one failed cert.renew row naming the code", async () => {
    const secretId = await pending("renew-fail");

    engine.auditCertRenewFailure(secretId, VaultError.certAcmeFailed("no ACME account"));
    engine.auditCertRenewFailure(secretId, new Error("raw"));

    const rows = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW });
    expect(rows).toHaveLength(2);
    expect(rows.every((r) => r.success === false)).toBe(true);
    expect(rows.every((r) => r.detail?.action === "scheduled_renewal")).toBe(true);
    expect(rows.map((r) => r.detail?.error).sort()).toEqual(
      [ErrorCode.CERT_ACME_FAILED, ErrorCode.INTERNAL_ERROR].sort(),
    );
    expect(rows.every((r) => r.principal_id === null)).toBe(true);
  });

  it("logs cert.issue when the completion is not a renewal", async () => {
    const secretId = await pending("complete-me");
    // The CSR-only import already wrote one cert.issue (order placed, no leaf).
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE }).length).toBe(1);

    await engine.updateCertificate(secretId, fx("rsa-cert.pem"));

    const issues = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE });
    expect(issues.length).toBe(2);
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW }).length).toBe(0);

    // The `action` discriminator is what separates the two rows: the CSR
    // import's (no leaf, no not_after) from this completion's.
    const byAction = issues.map((e) => e.detail?.action).sort();
    expect(byAction).toEqual(["import_certificate", "update_certificate"]);
    const completion = issues.find((e) => e.detail?.action === "update_certificate");
    expect(completion?.detail?.not_after).toBeGreaterThan(Date.now());
    const imported = issues.find((e) => e.detail?.action === "import_certificate");
    expect(imported?.detail?.not_after).toBeNull();
  });

  it("keeps key and certificate material out of the audit detail", async () => {
    const secretId = await pending("renew-audit");
    await engine.updateCertificate(secretId, fx("rsa-cert.pem"), fx("ec-cert.pem"), {
      renewed: true,
    });

    const renew = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW })[0];
    const detail = JSON.stringify(renew?.detail);
    expectAbsent(detail, PEM_ARMOR);
    expect(detail).not.toContain("BEGIN CERTIFICATE");
  });

  it("keeps the stored chain when chainPem is omitted and replaces it when given", async () => {
    const { secretId } = await engine.importCertificate("chain-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      chainPem: fx("ec-cert.pem"),
    });

    await engine.updateCertificate(secretId, fx("rsa-cert.pem"));
    expect(storedCert(secretId)?.chain_pem).toBe(fx("ec-cert.pem"));

    await engine.updateCertificate(secretId, fx("rsa-cert.pem"), fx("expired-cert.pem"));
    expect(storedCert(secretId)?.chain_pem).toBe(fx("expired-cert.pem"));
  });

  it("an already-expired replacement stays inside the ordinary expiry machinery", async () => {
    const secretId = await pending("stale-renewal", "expired");
    await engine.updateCertificate(secretId, fx("expired-cert.pem"), undefined, { renewed: true });

    expect(engine.listSecrets().find((x) => x.name === "stale-renewal")?.status).toBe("expired");
    expect(engine.getCertificateStatus(secretId).renewal_status).toBe("expired");
  });

  it("refuses to revive a revoked secret", async () => {
    const secretId = await pending("revoked-renewal");
    await engine.revokeSecret("secret://revoked-renewal");

    await expect(engine.updateCertificate(secretId, fx("rsa-cert.pem"))).rejects.toMatchObject({
      code: ErrorCode.SECRET_REVOKED,
    });

    expect(storedCert(secretId)?.certificate_pem).toBeNull();
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_READ }).length).toBe(0);
  });

  it("refuses a secret without a certificates row", async () => {
    await engine.createSecret({
      name: "plain-update",
      type: SecretType.API_KEY,
      value: new Uint8Array(Buffer.from("v", "utf8")),
    });
    const plainId = await engine.resolveSecretId("secret://plain-update");

    await expect(engine.updateCertificate(plainId, fx("rsa-cert.pem"))).rejects.toMatchObject({
      code: ErrorCode.CERT_NOT_CONFIGURED,
    });
  });

  it("refuses while the vault is locked", async () => {
    const secretId = await pending("locked-update");
    await engine.lock();

    await expect(engine.updateCertificate(secretId, fx("rsa-cert.pem"))).rejects.toMatchObject({
      code: ErrorCode.VAULT_LOCKED,
    });
  });

  it("refuses an ungranted caller before the private key is read", async () => {
    const secretId = await pending("gated-renewal");
    registerAgents(engine, "renewer");
    engine.grantPolicy(
      {
        secretId,
        principalType: PrincipalType.AGENT,
        principalId: "renewer",
        permissions: ["rotate"] as Permission[],
      },
      "test-setup",
    );

    await expect(
      engine.updateCertificate(secretId, fx("rsa-cert.pem"), undefined, undefined, {
        principal_type: PrincipalType.AGENT,
        principal_id: "other-agent",
        interface: "cli",
      }),
    ).rejects.toMatchObject({ code: ErrorCode.SECRET_NOT_FOUND });

    expect(engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_READ }).length).toBe(0);
    expect(storedCert(secretId)?.certificate_pem).toBeNull();

    const denials = engine
      .queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.principal_id).toBe("other-agent");
    expect(denials[0]?.detail).toMatchObject({ action: "update_certificate" });
  });

  it("lets a rotate-granted caller complete the renewal and attributes the row", async () => {
    const secretId = await pending("granted-renewal");
    registerAgents(engine, "renewer");
    engine.grantPolicy(
      {
        secretId,
        principalType: PrincipalType.AGENT,
        principalId: "renewer",
        permissions: ["rotate"] as Permission[],
      },
      "test-setup",
    );

    await engine.updateCertificate(
      secretId,
      fx("rsa-cert.pem"),
      undefined,
      { renewed: true },
      { principal_type: PrincipalType.AGENT, principal_id: "renewer", interface: "cli" },
    );

    expect(engine.listSecrets().find((x) => x.name === "granted-renewal")?.status).toBe("active");

    const renews = engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW });
    expect(renews.length).toBe(1);
    expect(renews[0]?.principal_id).toBe("renewer");
    expect(renews[0]?.detail).toMatchObject({ interface: "cli" });
  });

  it("rolls the certificate and status write back when the audit write fails", async () => {
    const secretId = await pending("atomic-renewal");
    // Pass 1 = the secret.read row the internal private-key read writes.
    failAuditInsertAfter(1);

    await expectUnwritten(() => engine.updateCertificate(secretId, fx("rsa-cert.pem")));

    vi.restoreAllMocks();
    expect(storedCert(secretId)?.certificate_pem).toBeNull();
    expect(engine.listSecrets().find((x) => x.name === "atomic-renewal")?.status).toBe("pending");
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE }).length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// updateCertificate with a new key
// ---------------------------------------------------------------------------

describe("updateCertificate: a re-key", () => {
  interface Rekey {
    privateKeyPem: string;
    csrPem: string;
    acmeAccountJson: string;
  }

  const FIRST_ACCOUNT = JSON.stringify({ privateKeyPem: "k", accountUrl: "u/acct/1" });
  const rekeyWith = (key: string, account = "u/acct/2"): Rekey => ({
    privateKeyPem: fx(`${key}-key.pem`),
    csrPem: fx(`${key}-request.pem`),
    acmeAccountJson: JSON.stringify({ privateKeyPem: "k", accountUrl: account }),
  });

  let secretId: string;

  beforeEach(async () => {
    await engine.initVault("password");
    ({ secretId } = await engine.importCertificate("web", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      chainPem: fx("second-ca-cert.pem"),
      csrPem: fx("rsa-request.pem"),
      acmeIssued: true,
      acmeAccountJson: FIRST_ACCOUNT,
      autoRenew: true,
      renewBeforeDays: 14,
    }));
  });

  function storedSecret(id = secretId): unknown {
    const db = new Database(dbPath, { readonly: true });
    try {
      return db.prepare("SELECT * FROM secrets WHERE id = ?").get(id);
    } finally {
      db.close();
    }
  }

  const renewRows = (): { success: boolean; detail: Record<string, unknown> | null }[] =>
    engine
      .queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW })
      .map(({ success, detail }) => ({ success, detail }))
      .reverse();

  const refusedRow = (error: ErrorCode, detail: Record<string, unknown> = {}) => ({
    success: false,
    detail: { action: "update_certificate", ...detail, error },
  });

  let other: VaultEngine | undefined;

  afterEach(async () => {
    await other?.destroy();
    other = undefined;
  });

  async function secondEngine(): Promise<VaultEngine> {
    other = new VaultEngine({ dbPath, sessionPath });
    await expect(other.loadSession()).resolves.toBe(true);
    return other;
  }

  /** Run `step` between the next update's read of the stored key and its write (test seam — private method). */
  function betweenReadAndWrite(step: () => Promise<unknown>): void {
    const reader = internals<{
      readCertificatePrivateKey: (...args: unknown[]) => Promise<unknown>;
    }>(engine);
    const read = reader.readCertificatePrivateKey.bind(engine);
    vi.spyOn(reader, "readCertificatePrivateKey").mockImplementationOnce(async (...args) => {
      const answer = await read(...args);
      await step();
      return answer;
    });
  }

  it.each([
    { label: "no chain", chainPem: undefined, storedChain: null },
    { label: "a chain", chainPem: fx("ec-cert.pem"), storedChain: fx("ec-cert.pem") },
  ])(
    "replaces key, request, certificate, chain and account with one cert.renew row, the answer holding $label",
    async ({ chainPem, storedChain }) => {
      backdateSecret(secretId);
      const rekey = rekeyWith("p384");

      await engine.updateCertificate(secretId, fx("p384-cert.pem"), chainPem, {
        renewed: true,
        rekey,
      });

      const row = storedCert(secretId) as StoredCertRow;
      expect(row).toMatchObject({
        certificate_pem: fx("p384-cert.pem"),
        chain_pem: storedChain,
        csr_pem: fx("p384-request.pem"),
        auto_renew: 1,
        renew_before_days: 14,
      });
      expect(storedSecret()).toMatchObject({ status: "active", expires_at: row.not_after });
      expect(storedSecretUpdatedAt(secretId)).toBeGreaterThan(0);
      expect(renewRows()).toEqual([
        {
          success: true,
          detail: {
            action: "update_certificate",
            rekey: true,
            subject: "CN=fixture.example.com",
            not_after: row.not_after,
            key_algorithm: "EC P-384",
          },
        },
      ]);
      expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE })).toHaveLength(1);
      expect(engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_READ })).toEqual([]);
      expectAbsent(row.private_key_encrypted.toString("latin1"), PEM_ARMOR);

      const storedKey = await engine.getCertificatePrivateKey(secretId);
      expect(Object.is(storedKey, rekey.privateKeyPem)).toBe(true);
      expect(await engine.getAcmeAccount(secretId)).toBe(rekey.acmeAccountJson);
    },
  );

  it("is a cert.renew without `renewed` too", async () => {
    await engine.updateCertificate(secretId, fx("p384-cert.pem"), undefined, {
      rekey: rekeyWith("p384"),
    });

    expect(renewRows()).toMatchObject([{ success: true, detail: { rekey: true } }]);
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_ISSUE })).toHaveLength(1);
  });

  it.each([
    {
      label: "a leaf of the stored key",
      certificate: "rsa-cert-renewed.pem",
      given: {},
      code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      message: "Private key does not match certificate",
    },
    {
      label: "a request of the stored key",
      certificate: "p384-cert.pem",
      given: { csrPem: fx("rsa-request.pem") },
      code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      message: "Private key does not match certificate request",
    },
    {
      label: "a request that does not parse",
      certificate: "p384-cert.pem",
      given: { csrPem: "not a request" },
      code: ErrorCode.CERT_INVALID,
      message: "Certificate invalid: certificate request PEM is not parseable",
    },
    {
      label: "a key that does not parse",
      certificate: "p384-cert.pem",
      given: { privateKeyPem: "not a key" },
      code: ErrorCode.CERT_INVALID,
      message: "Certificate invalid: private key PEM is not parseable",
    },
    {
      label: "a key whose scalar is longer than its curve",
      certificate: "p384-cert.pem",
      given: { privateKeyPem: longScalarKey(fx("p384-key.pem")) },
      code: ErrorCode.CERT_INVALID,
      message: "Certificate invalid: private key PEM is not parseable",
    },
  ])(
    "$label is refused $code, every column as before",
    async ({ certificate, given, code, message }) => {
      const before = [storedCert(secretId), storedSecret()];

      const err = await expectVaultError(
        () =>
          engine.updateCertificate(secretId, fx(certificate), undefined, {
            renewed: true,
            rekey: { ...rekeyWith("p384"), ...given },
          }),
        code,
      );

      expect(err.message).toBe(message);
      expect([storedCert(secretId), storedSecret()]).toEqual(before);
      expect(renewRows()).toEqual([refusedRow(code, { rekey: true })]);
    },
  );

  it("a renewal that began before a re-key committed is refused", async () => {
    await engine.updateCertificate(secretId, fx("p384-cert.pem"), undefined, {
      renewed: true,
      rekey: rekeyWith("p384"),
    });
    const rekeyed = [storedCert(secretId), storedSecret()];

    await expectVaultError(
      () =>
        engine.updateCertificate(secretId, fx("rsa-cert-renewed.pem"), undefined, {
          renewed: true,
        }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );

    expect([storedCert(secretId), storedSecret()]).toEqual(rekeyed);
    expect(renewRows()).toEqual([
      expect.objectContaining({ success: true }),
      refusedRow(ErrorCode.CERT_PRIVATE_KEY_MISMATCH),
    ]);
  });

  it.each([
    { from: "the same engine", engineOf: () => Promise.resolve(engine) },
    { from: "a second engine on the same file", engineOf: secondEngine },
  ])(
    "a re-key that commits between an update's read and its write refuses the update: from $from",
    async ({ engineOf }) => {
      const rekeying = await engineOf();
      const rekeyed: unknown[] = [];
      betweenReadAndWrite(async () => {
        await rekeying.updateCertificate(secretId, fx("p384-cert.pem"), undefined, {
          renewed: true,
          rekey: rekeyWith("p384"),
        });
        rekeyed.push(storedCert(secretId), storedSecret());
      });

      await expectVaultError(
        () =>
          engine.updateCertificate(secretId, fx("rsa-cert-renewed.pem"), fx("ec-cert.pem"), {
            renewed: true,
          }),
        ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      );

      expect(rekeyed).toMatchObject([{ certificate_pem: fx("p384-cert.pem") }, {}]);
      expect([storedCert(secretId), storedSecret()]).toEqual(rekeyed);
      expect(renewRows()).toEqual([
        expect.objectContaining({ success: true }),
        refusedRow(ErrorCode.CERT_PRIVATE_KEY_MISMATCH),
      ]);
      expect(engine.verifyAuditChain().valid).toBe(true);
    },
  );

  it("a re-key that commits between another re-key's read and its write refuses it", async () => {
    const rekeying = await secondEngine();
    const store = storeOf(engine);
    const transaction = store.transaction.bind(store);
    let first: Promise<unknown> | undefined;
    vi.spyOn(store, "transaction").mockImplementationOnce((run) => {
      // A re-key has no wait before its commit, so this one has committed when the call returns.
      first = rekeying.updateCertificate(secretId, fx("ec-cert.pem"), undefined, {
        renewed: true,
        rekey: rekeyWith("ec", "u/acct/3"),
      });
      return transaction(run);
    });

    await expectVaultError(
      () =>
        engine.updateCertificate(secretId, fx("p384-cert.pem"), undefined, {
          renewed: true,
          rekey: rekeyWith("p384"),
        }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );

    await first;
    expect(storedCert(secretId)).toMatchObject({
      certificate_pem: fx("ec-cert.pem"),
      csr_pem: fx("ec-request.pem"),
    });
    expect(await engine.getAcmeAccount(secretId)).toBe(rekeyWith("ec", "u/acct/3").acmeAccountJson);
    expect(renewRows()).toEqual([
      expect.objectContaining({ success: true }),
      refusedRow(ErrorCode.CERT_PRIVATE_KEY_MISMATCH, { rekey: true }),
    ]);
  });

  it.each([
    { update: "a renewal", from: "the same engine", renewed: true, second: false },
    { update: "a renewal", from: "a second engine on the same file", renewed: true, second: true },
    { update: "an attach", from: "the same engine", renewed: false, second: false },
    { update: "an attach", from: "a second engine on the same file", renewed: false, second: true },
  ])(
    "a revoke that commits between the read and the write of $update refuses it: from $from",
    async ({ renewed, second }) => {
      const name = renewed ? "web" : "pending";
      if (!renewed) {
        await engine.importCertificate(name, fx("rsa-key.pem"), {
          csrPem: fx("rsa-request.pem"),
          subject: "CN=pending.example.com",
        });
      }
      const id = await engine.resolveSecretId(`secret://${name}`);
      const revoking = second ? await secondEngine() : engine;
      const revoked: unknown[] = [];
      betweenReadAndWrite(async () => {
        await revoking.revokeSecret(`secret://${name}`);
        revoked.push(storedCert(id), storedSecret(id));
      });

      const err = await expectVaultError(
        () =>
          engine.updateCertificate(id, fx("rsa-cert-renewed.pem"), fx("ec-cert.pem"), { renewed }),
        ErrorCode.SECRET_REVOKED,
      );

      expect(err.message).toBe("Secret revoked");
      expect(revoked).toMatchObject([{}, { status: "revoked" }]);
      expect([storedCert(id), storedSecret(id)]).toEqual(revoked);
      const eventType = renewed ? AuditEventType.CERT_RENEW : AuditEventType.CERT_ISSUE;
      expect(
        engine
          .queryAudit({ secretId: id, eventType })
          .filter(({ detail }) => detail?.action === "update_certificate")
          .map(({ success, detail }) => ({ success, detail })),
      ).toEqual([refusedRow(ErrorCode.SECRET_REVOKED)]);
      expect(engine.verifyAuditChain().valid).toBe(true);
    },
  );

  it("a revoke that commits between the read and the write of a re-key refuses it", async () => {
    const revoking = internals<{ secretManager: SecretManager }>(await secondEngine());
    const store = storeOf(engine);
    const transaction = store.transaction.bind(store);
    const revoked: unknown[] = [];
    vi.spyOn(store, "transaction").mockImplementationOnce((run) => {
      // A re-key has no wait before its transaction, so the revoke is the synchronous half of
      // `revokeSecret`, through the second engine's own connection.
      revoking.secretManager.revokeResolved(store.getSecret(secretId) as Secret);
      revoked.push(storedCert(secretId), storedSecret());
      return transaction(run);
    });

    const err = await expectVaultError(
      () =>
        engine.updateCertificate(secretId, fx("p384-cert.pem"), undefined, {
          renewed: true,
          rekey: rekeyWith("p384"),
        }),
      ErrorCode.SECRET_REVOKED,
    );

    expect(err.message).toBe("Secret revoked");
    expect(revoked).toMatchObject([{}, { status: "revoked" }]);
    expect([storedCert(secretId), storedSecret()]).toEqual(revoked);
    expect(renewRows()).toEqual([refusedRow(ErrorCode.SECRET_REVOKED, { rekey: true })]);
  });

  it("a renewal without a chain keeps the chain another one committed between its read and its write", async () => {
    const first = await secondEngine();
    betweenReadAndWrite(() =>
      first.updateCertificate(secretId, fx("rsa-cert.pem"), fx("ec-cert.pem"), { renewed: true }),
    );

    await engine.updateCertificate(secretId, fx("rsa-cert-renewed.pem"), undefined, {
      renewed: true,
    });

    expect(storedCert(secretId)).toMatchObject({
      certificate_pem: fx("rsa-cert-renewed.pem"),
      chain_pem: fx("ec-cert.pem"),
    });
  });

  it("asks the rotate grant, its refused row a re-key's", async () => {
    const before = [storedCert(secretId), storedSecret()];

    await expectVaultError(
      () =>
        engine.updateCertificate(
          secretId,
          fx("p384-cert.pem"),
          undefined,
          { renewed: true, rekey: rekeyWith("p384") },
          { principal_type: PrincipalType.AGENT, principal_id: "other-agent", interface: "cli" },
        ),
      ErrorCode.SECRET_NOT_FOUND,
    );

    expect([storedCert(secretId), storedSecret()]).toEqual(before);
    expect(renewRows()).toMatchObject([
      { success: false, detail: { action: "update_certificate", rekey: true } },
    ]);
  });
});

// ---------------------------------------------------------------------------
// What updateCertificate answers
// ---------------------------------------------------------------------------

describe("updateCertificate answers the status it stored, from its own transaction", () => {
  const caller: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "renewer",
    interface: "cli",
  };

  beforeEach(async () => {
    await engine.initVault("password");
    registerAgents(engine, "renewer");
  });

  /** A certificate with its request, on which `renewer` holds `permissions`. */
  async function granted(...permissions: Permission[]): Promise<string> {
    const { secretId } = await engine.importCertificate("web", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
      csrPem: fx("rsa-request.pem"),
      acmeIssued: true,
      autoRenew: true,
      renewBeforeDays: 14,
    });
    engine.grantPolicy(
      { secretId, principalType: PrincipalType.AGENT, principalId: "renewer", permissions },
      "test-setup",
    );
    return secretId;
  }

  const readsOfStatus = (secretId: string): unknown[] =>
    engine
      .queryAudit({ secretId, eventType: AuditEventType.SECRET_READ })
      .filter((row) => row.detail?.config === "certificate_status");

  it.each([
    { what: "an attach", certificate: "rsa-cert-renewed.pem", opts: undefined },
    { what: "a renewal", certificate: "rsa-cert-renewed.pem", opts: { renewed: true } },
    {
      what: "a re-key",
      certificate: "p384-cert.pem",
      opts: {
        renewed: true,
        rekey: {
          privateKeyPem: fx("p384-key.pem"),
          csrPem: fx("p384-request.pem"),
          acmeAccountJson: "{}",
        },
      },
    },
  ])(
    "$what: what a status read answers behind it, with no row of a read",
    async ({ certificate, opts }) => {
      const secretId = await granted("rotate");

      const answer = await engine.updateCertificate(
        secretId,
        fx(certificate),
        undefined,
        opts,
        caller,
      );

      expect(readsOfStatus(secretId)).toEqual([]);
      expect(answer.not_after).toBe(storedCert(secretId)?.not_after);
      expect(answer).toStrictEqual(engine.getCertificateStatus(secretId));
      expect(answer.auto_renew).toBe(true);
    },
  );
});

// ---------------------------------------------------------------------------
// The checks ahead of an ACME order
// ---------------------------------------------------------------------------

describe("assertCertificateUpdatable", () => {
  const AGENT: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "renewer",
    interface: "rest",
  };
  const HANDLE = "secret://web";

  beforeEach(async () => {
    await engine.initVault("password");
    registerAgents(engine, "renewer");
  });

  function grant(secretId: string, ...permissions: Permission[]): void {
    engine.grantPolicy(
      { secretId, principalType: PrincipalType.AGENT, principalId: "renewer", permissions },
      "test-setup",
    );
  }

  const imported = async (): Promise<string> =>
    (
      await engine.importCertificate("web", fx("rsa-key.pem"), {
        certificatePem: fx("rsa-cert.pem"),
      })
    ).secretId;

  /** Every row since `mark`, oldest first. */
  const rowsSince = (mark: number): unknown[] =>
    engine
      .queryAudit({})
      .filter(({ id }) => id > mark)
      .reverse()
      .map((row) => [
        row.event_type,
        row.success,
        row.secret_id,
        row.principal_id,
        row.detail as unknown,
      ]);
  const lastRow = (): number =>
    storeOf(engine).db.prepare("SELECT MAX(id) FROM audit_log").pluck().get() as number;
  const keyReads = (): string[] =>
    decryptedAads().filter((aad) => aad.startsWith(AAD_CERT_PRIVATE_KEY("")));

  it.each([
    { held: [] as Permission[], code: ErrorCode.SECRET_NOT_FOUND, lacks: "rotate" },
    { held: ["list"] as Permission[], code: ErrorCode.ACCESS_DENIED, lacks: "rotate" },
    { held: ["read"] as Permission[], code: ErrorCode.ACCESS_DENIED, lacks: "rotate" },
    { held: ["rotate"] as Permission[], code: ErrorCode.SECRET_NOT_FOUND, lacks: "read" },
    { held: ["rotate", "list"] as Permission[], code: ErrorCode.ACCESS_DENIED, lacks: "read" },
  ])(
    "a holder of $held is refused $code for the want of $lacks, ahead of the decrypt of the stored key",
    async ({ held, code, lacks }) => {
      const secretId = await imported();
      if (held.length > 0) grant(secretId, ...held);
      const mark = lastRow();
      resetDecrypted();

      const err = await expectVaultError(
        () => engine.assertCertificateUpdatable(secretId, {}, AGENT, HANDLE),
        code,
      );

      expect(keyReads()).toEqual([]);
      expect(err.message).toBe(
        code === ErrorCode.SECRET_NOT_FOUND
          ? `Secret not found: ${HANDLE}`
          : `Access denied: Principal lacks '${lacks}' permission on this secret`,
      );
      expect(rowsSince(mark)).toStrictEqual([
        [
          AuditEventType.CERT_RENEW,
          false,
          secretId,
          "renewer",
          {
            action: "acme_renew",
            required_permission: lacks,
            error: ErrorCode.ACCESS_DENIED,
            interface: "rest",
          },
        ],
      ]);
    },
  );

  it.each([{ rekey: false }, { rekey: true }])(
    "a revoked secret, one without a certificate and a Harpoc CA's are refused in the update's words ahead of the decrypt of the stored key, a re-key: $rekey",
    async ({ rekey }) => {
      const revoked = await imported();
      await engine.revokeSecret(HANDLE);
      await engine.createSecret({ name: "plain", type: SecretType.API_KEY });
      const plain = await engine.resolveSecretId("secret://plain");
      await engine.createProxyCa({
        certPem: fx("proxy-ca-intermediate.pem"),
        keyPem: fx("proxy-ca-intermediate-key.pem"),
        rootPem: fx("proxy-ca-root.pem"),
        hosts: ["api.github.com"],
      });
      const ca = await engine.resolveSecretId("secret://harpoc-ca");
      const detail = { action: "acme_renew", ...(rekey ? { rekey: true } : {}) };
      resetDecrypted();

      for (const [secretId, code] of [
        [revoked, ErrorCode.SECRET_REVOKED],
        [plain, ErrorCode.CERT_NOT_CONFIGURED],
        [ca, ErrorCode.INVALID_INPUT],
      ] as const) {
        const own = await expectVaultError(
          () => engine.updateCertificate(secretId, fx("rsa-cert-renewed.pem")),
          code,
        );
        const mark = lastRow();
        const err = await expectVaultError(
          () => engine.assertCertificateUpdatable(secretId, { rekey }),
          code,
        );
        expect(err.message).toBe(own.message);
        expect(rowsSince(mark)).toStrictEqual([
          [AuditEventType.CERT_RENEW, false, secretId, null, { ...detail, error: code }],
        ]);
      }
      expect(keyReads()).toEqual([]);
    },
  );

  it("where it passes it writes no row of its own: a renewal leaves the trusted path's read of the stored key, a re-key nothing", async () => {
    const secretId = await imported();
    grant(secretId, "read", "rotate");
    resetDecrypted();
    const mark = lastRow();

    await engine.assertCertificateUpdatable(secretId, { rekey: true }, AGENT, HANDLE);

    expect(rowsSince(mark)).toEqual([]);
    expect(keyReads()).toEqual([]);
    const second = lastRow();

    await engine.assertCertificateUpdatable(secretId, {}, AGENT, HANDLE);

    expect(rowsSince(second)).toStrictEqual([
      [AuditEventType.SECRET_READ, true, secretId, null, { config: "certificate_private_key" }],
    ]);
    expect(keyReads()).toEqual([AAD_CERT_PRIVATE_KEY(secretId)]);
  });

  it("an expired secret passes and its expiry is not stamped", async () => {
    const secretId = await imported();
    const db = new Database(dbPath);
    try {
      db.prepare("UPDATE secrets SET expires_at = 1 WHERE id = ?").run(secretId);
    } finally {
      db.close();
    }

    await engine.assertCertificateUpdatable(secretId, {});

    expect(storedSecretStatus(secretId)).toBe("active");
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE })).toEqual([]);
  });

  it("a stored grant that does not parse is VAULT_CORRUPTED without a row, as at the update", async () => {
    const secretId = await imported();
    grant(secretId, "read", "rotate");
    storeOf(engine)
      .db.prepare("UPDATE access_policies SET permissions = 'no list' WHERE secret_id = ?")
      .run(secretId);

    const asked = [
      () => engine.assertCertificateUpdatable(secretId, {}, AGENT, HANDLE),
      () =>
        engine.updateCertificate(
          secretId,
          fx("rsa-cert-renewed.pem"),
          undefined,
          { renewed: true, handle: HANDLE },
          AGENT,
        ),
    ];
    const texts: string[] = [];
    for (const call of asked) {
      texts.push((await expectVaultError(call, ErrorCode.VAULT_CORRUPTED)).message);
    }

    expect(texts[0]).toBe(texts[1]);
    expect(engine.queryAudit({ secretId, eventType: AuditEventType.CERT_RENEW })).toEqual([]);
  });
});

describe("assertCertificateImportable", () => {
  beforeEach(async () => {
    await engine.initVault("password");
  });

  async function taken(status: "active" | "pending" | "expired" | "revoked"): Promise<void> {
    await engine.createSecret({
      name: "taken",
      type: SecretType.API_KEY,
      ...(status === "pending" ? {} : { value: new Uint8Array([1]) }),
    });
    if (status === "revoked") await engine.revokeSecret("secret://taken");
    if (status === "expired") {
      storeOf(engine).db.prepare("UPDATE secrets SET status = 'expired', expires_at = 1").run();
    }
  }

  const ASKS: {
    what: string;
    asked: { name: string; project?: string; renewBeforeDays?: number };
    holder?: "active" | "pending" | "expired";
    code: ErrorCode;
  }[] = [
    {
      what: "renewBeforeDays 0",
      asked: { name: "web", renewBeforeDays: 0 },
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "renewBeforeDays 366",
      asked: { name: "web", renewBeforeDays: 366 },
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "renewBeforeDays 1.5",
      asked: { name: "web", renewBeforeDays: 1.5 },
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "renewBeforeDays NaN",
      asked: { name: "web", renewBeforeDays: Number.NaN },
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "a name with a blank",
      asked: { name: "no name" },
      code: ErrorCode.INVALID_SECRET_NAME,
    },
    { what: "an empty name", asked: { name: "" }, code: ErrorCode.INVALID_SECRET_NAME },
    {
      what: "a name of 256 characters",
      asked: { name: "n".repeat(256) },
      code: ErrorCode.INVALID_SECRET_NAME,
    },
    {
      what: "a project with a blank",
      asked: { name: "web", project: "no project" },
      code: ErrorCode.INVALID_PROJECT_NAME,
    },
    {
      what: "a name an active secret holds",
      asked: { name: "taken" },
      holder: "active",
      code: ErrorCode.DUPLICATE_SECRET,
    },
    {
      what: "a name a pending secret holds",
      asked: { name: "taken" },
      holder: "pending",
      code: ErrorCode.DUPLICATE_SECRET,
    },
    {
      what: "a name an expired secret holds",
      asked: { name: "taken" },
      holder: "expired",
      code: ErrorCode.DUPLICATE_SECRET,
    },
    {
      what: "renewBeforeDays and the name",
      asked: { name: "no name", renewBeforeDays: 0 },
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "renewBeforeDays and the project",
      asked: { name: "web", project: "no project", renewBeforeDays: 0 },
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "renewBeforeDays and a taken name",
      asked: { name: "taken", renewBeforeDays: 0 },
      holder: "active",
      code: ErrorCode.INVALID_INPUT,
    },
    {
      what: "the name and the project",
      asked: { name: "no name", project: "no project" },
      code: ErrorCode.INVALID_SECRET_NAME,
    },
    {
      what: "the project, the name taken outside it",
      asked: { name: "taken", project: "no project" },
      holder: "active",
      code: ErrorCode.INVALID_PROJECT_NAME,
    },
  ];

  it.each(ASKS)(
    "$what: $code in the import's own words and order, one failed cert.issue row with the name as given",
    async ({ asked, holder, code }) => {
      if (holder !== undefined) await taken(holder);
      const { project, ...rest } = asked;

      const err = await expectVaultError(() => engine.assertCertificateImportable(asked), code);
      const own = await expectVaultError(
        () =>
          engine.importCertificate(
            asked.name,
            fx("rsa-key.pem"),
            { certificatePem: fx("rsa-cert.pem"), renewBeforeDays: rest.renewBeforeDays },
            project,
          ),
        code,
      );

      expect(err.message).toBe(own.message);
      expect(
        engine
          .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
          .reverse()
          .map(({ success, secret_id, detail }) => [success, secret_id, detail]),
      ).toStrictEqual([
        [false, null, { name: asked.name, action: "acme_issue", error: code }],
        [false, null, { name: asked.name, action: "import_certificate", error: code }],
      ]);
      expect(
        engine.queryAudit({ eventType: AuditEventType.VAULT_READ }).map((row) => row.detail),
      ).not.toContainEqual(expect.objectContaining({ operation: "acme_issue" }));
    },
  );

  it.each([
    { what: "a name nobody holds", asked: { name: "web", renewBeforeDays: 365 } },
    { what: "a name a revoked secret holds", asked: { name: "taken" } },
    { what: "a name held outside the project", asked: { name: "elsewhere", project: "web" } },
  ])(
    "$what passes with the row of its read under the caller, and stores nothing",
    async ({ asked }) => {
      await taken("revoked");
      await engine.createSecret({ name: "elsewhere", type: SecretType.API_KEY });
      const before = storedIds();
      const caller: CallerContext = {
        principal_type: PrincipalType.AGENT,
        principal_id: "issuer",
        interface: "cli",
      };

      await engine.assertCertificateImportable(asked, caller);

      const rows = engine
        .queryAudit({ eventType: AuditEventType.VAULT_READ })
        .filter((row) => row.principal_id === "issuer")
        .map(({ success, secret_id, detail }) => [success, secret_id, detail]);
      expect(rows).toStrictEqual([
        [true, null, { operation: "acme_issue", found: false, interface: "cli" }],
      ]);
      expect(engine.queryAudit({ eventType: AuditEventType.CERT_ISSUE })).toEqual([]);
      expect(storedIds()).toEqual(before);
    },
  );
});

describe("auditCertificateFailure", () => {
  const SEEN = "zq-order-text-marker";
  const ISSUER: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "issuer",
    interface: "cli",
    remote_address: "203.0.113.9",
  };
  let secretId: string;

  beforeEach(async () => {
    await engine.initVault("password");
    ({ secretId } = await engine.importCertificate("web", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    }));
  });

  type Operation = Parameters<VaultEngine["auditCertificateFailure"]>[0];
  const OPERATIONS: {
    what: string;
    operation: () => Operation;
    type: AuditEventType;
    on: () => string | null;
    detail: Record<string, unknown>;
  }[] = [
    {
      what: "an issuance",
      operation: () => ({ kind: "issue", name: "no name", project: SEEN }),
      type: AuditEventType.CERT_ISSUE,
      on: () => null,
      detail: { name: "no name", action: "acme_issue" },
    },
    {
      what: "a renewal",
      operation: () => ({ kind: "renew", secretId }),
      type: AuditEventType.CERT_RENEW,
      on: () => secretId,
      detail: { action: "acme_renew" },
    },
    {
      what: "a re-key",
      operation: () => ({ kind: "rekey", secretId }),
      type: AuditEventType.CERT_RENEW,
      on: () => secretId,
      detail: { action: "acme_renew", rekey: true },
    },
  ];
  const ERRORS: { error: string; thrown: unknown; code: ErrorCode }[] = [
    {
      error: "a VaultError",
      thrown: VaultError.pqKeyExchangeRequired("context"),
      code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    },
    {
      error: "an error of another make",
      thrown: Object.assign(new TypeError(SEEN), { code: SEEN, name: SEEN }),
      code: ErrorCode.INTERNAL_ERROR,
    },
    { error: "a text", thrown: SEEN, code: ErrorCode.INTERNAL_ERROR },
  ];

  const lastRow = (): number => engine.queryAudit({ limit: 1 })[0]?.id as number;

  it.each(OPERATIONS.flatMap((operation) => ERRORS.map((error) => ({ ...operation, ...error }))))(
    "$what that ended with $error: one failed $type row that holds the code $code alone, under the caller",
    ({ operation, type, on, detail, thrown, code }) => {
      const before = lastRow();

      engine.auditCertificateFailure(operation(), thrown, ISSUER);
      engine.auditCertificateFailure(operation(), thrown);

      expect(
        engine
          .queryAudit({ excludeEventType: AuditEventType.VAULT_READ })
          .filter(({ id }) => id > before)
          .reverse()
          .map((row) => [
            row.event_type,
            row.success,
            row.secret_id,
            row.principal_type,
            row.principal_id,
            row.ip_address,
            row.detail,
          ]),
      ).toStrictEqual([
        [
          type,
          false,
          on(),
          PrincipalType.AGENT,
          "issuer",
          "203.0.113.9",
          { ...detail, error: code, interface: "cli" },
        ],
        [type, false, on(), null, null, null, { ...detail, error: code }],
      ]);
    },
  );

  it.each(OPERATIONS)(
    "$what on a sealed vault is refused VAULT_LOCKED, no row written",
    async ({ operation, type }) => {
      const asked = operation();
      await engine.lock();

      await expectVaultError(
        () => engine.auditCertificateFailure(asked, VaultError.certAcmeFailed("no order")),
        ErrorCode.VAULT_LOCKED,
      );

      await engine.unlock("password");
      expect(engine.queryAudit({ eventType: type }).filter((row) => !row.success)).toEqual([]);
    },
  );
});

// ---------------------------------------------------------------------------
// Caller policy enforcement on the certificate accessors
// ---------------------------------------------------------------------------

describe("certificate accessors — caller policy enforcement", () => {
  let secretId: string;

  beforeEach(async () => {
    await engine.initVault("password");
    ({ secretId } = await engine.importCertificate("pol-cert", fx("rsa-key.pem"), {
      certificatePem: fx("rsa-cert.pem"),
    }));
    // Presence-gates the secret: any caller now needs a matching grant.
    registerAgents(engine, "reader");
    engine.grantPolicy(
      {
        secretId,
        principalType: PrincipalType.AGENT,
        principalId: "reader",
        permissions: ["read"] as Permission[],
      },
      "test-setup",
    );
  });

  const gatedAcmeCert = async (name: string, accountJson: string): Promise<string> => {
    const { secretId: id } = await engine.importCertificate(name, fx("ec-key.pem"), {
      certificatePem: fx("ec-cert.pem"),
      acmeIssued: true,
      acmeAccountJson: accountJson,
    });
    engine.grantPolicy(
      {
        secretId: id,
        principalType: PrincipalType.AGENT,
        principalId: "reader",
        permissions: ["read"] as Permission[],
      },
      "test-setup",
    );
    return id;
  };

  it("getCertificateStatus refuses an ungranted caller and allows a read-granted one", async () => {
    await expectVaultError(
      () =>
        engine.getCertificateStatus(secretId, {
          principal_type: PrincipalType.AGENT,
          principal_id: "other-agent",
          interface: "cli",
        }),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const denials = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.principal_id).toBe("other-agent");
    expect(denials[0]?.detail).toMatchObject({ config: "certificate_status" });

    const st = engine.getCertificateStatus(secretId, {
      principal_type: PrincipalType.AGENT,
      principal_id: "reader",
      interface: "cli",
    });
    expect(st.subject).toBe("CN=fixture.example.com");
    expect(engine.getCertificateStatus(secretId).subject).toBe("CN=fixture.example.com");
  });

  it("names the handle the interface resolved with, byte-identical to an unknown handle", async () => {
    const err = await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.getCertificateStatus(
            secretId,
            { principal_type: PrincipalType.AGENT, principal_id: "other-agent" },
            "secret://gated-cert",
          ),
        ),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(err.message).toBe("Secret not found: secret://gated-cert");

    const bare = await expectVaultError(
      () =>
        Promise.resolve().then(() =>
          engine.getCertificateStatus(secretId, {
            principal_type: PrincipalType.AGENT,
            principal_id: "other-agent",
          }),
        ),
      ErrorCode.SECRET_NOT_FOUND,
    );
    expect(bare.message).toBe("Secret not found");
  });

  it("getCertificatePrivateKey refuses an ungranted caller before decrypting", async () => {
    await expect(
      engine.getCertificatePrivateKey(secretId, {
        principal_type: PrincipalType.AGENT,
        principal_id: "other-agent",
        interface: "cli",
      }),
    ).rejects.toMatchObject({ code: ErrorCode.SECRET_NOT_FOUND });

    const denials = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expectAbsent(JSON.stringify(denials[0]?.detail), PEM_ARMOR);
    expect(denials[0]?.detail).toMatchObject({ config: "certificate_private_key" });
  });

  it("getCertificatePrivateKey attributes the granted read to its caller", async () => {
    const pem = await engine.getCertificatePrivateKey(secretId, {
      principal_type: PrincipalType.AGENT,
      principal_id: "reader",
      interface: "cli",
    });
    expect(pem).toBe(fx("rsa-key.pem"));

    const reads = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => e.success && e.detail?.config === "certificate_private_key");
    expect(reads.length).toBe(1);
    expect(reads[0]?.principal_id).toBe("reader");
    expect(reads[0]?.detail).toMatchObject({
      config: "certificate_private_key",
      interface: "cli",
    });
  });

  it("getAcmeAccount refuses an ungranted caller before decrypting", async () => {
    const acmeId = await gatedAcmeCert("pol-acme-denied", JSON.stringify({ privateKeyPem: "k" }));

    await expectVaultError(
      () =>
        engine.getAcmeAccount(acmeId, {
          principal_type: PrincipalType.AGENT,
          principal_id: "other-agent",
          interface: "cli",
        }),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const denials = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.detail).toMatchObject({ config: "acme_account" });
    expect(JSON.stringify(denials[0]?.detail)).not.toContain("privateKeyPem");
  });

  it("getAcmeAccount attributes the granted read to its caller", async () => {
    const acmeId = await gatedAcmeCert("pol-acme-granted", "account-blob");

    await expect(
      engine.getAcmeAccount(acmeId, {
        principal_type: PrincipalType.AGENT,
        principal_id: "reader",
        interface: "cli",
      }),
    ).resolves.toBe("account-blob");

    const reads = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => e.success && e.detail?.config === "acme_account");
    expect(reads.length).toBe(1);
    expect(reads[0]?.principal_id).toBe("reader");
    expect(reads[0]?.detail).toMatchObject({ config: "acme_account", interface: "cli" });
  });

  it("getCertificatePem refuses an ungranted caller and audits the granted read", () => {
    expect(() =>
      engine.getCertificatePem(secretId, {
        principal_type: PrincipalType.AGENT,
        principal_id: "other-agent",
        interface: "cli",
      }),
    ).toThrow(expect.objectContaining({ code: ErrorCode.SECRET_NOT_FOUND }));

    const denials = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => !e.success);
    expect(denials.length).toBe(1);
    expect(denials[0]?.detail).toMatchObject({ config: "certificate_pem" });

    const pems = engine.getCertificatePem(secretId, {
      principal_type: PrincipalType.AGENT,
      principal_id: "reader",
      interface: "cli",
    });
    expect(pems.certificatePem).toBe(fx("rsa-cert.pem"));
    const granted = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((e) => e.success);
    expect(granted.length).toBe(1);
    expect(granted[0]?.principal_id).toBe("reader");
    expect(granted[0]?.detail).toMatchObject({
      config: "certificate_pem",
      interface: "cli",
    });
  });

  it("no caller stays the trusted path", async () => {
    expect(engine.getCertificateStatus(secretId).renewal_status).toBe("ok");
    await expect(engine.getCertificatePrivateKey(secretId)).resolves.toContain("PRIVATE KEY");
    expect(engine.getCertificatePem(secretId).certificatePem).toBe(fx("rsa-cert.pem"));
    await expect(engine.getAcmeAccount(secretId)).resolves.toBeNull();
  });
});
