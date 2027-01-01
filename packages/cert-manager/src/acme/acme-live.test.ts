import { createPrivateKey, X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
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
  AuditEventType,
  ErrorCode,
  HARPOC_VERSION,
  SecretStatus,
  VaultError,
} from "@harpoc/shared";
import { VaultEngine, vaultFetch } from "@harpoc/core";
import { CertManager } from "../cert-manager.js";
import { buildCsr } from "../csr-generator.js";
import { generateCertKeyPair } from "../key-pair.js";
import { AcmeClient, AcmeProblemError } from "./acme-client.js";
import { publicJwk } from "./jws.js";
import { startAcmeDouble } from "../__fixtures__/acme-double.js";
import type { AcmeDouble, AcmeDoubleOptions, AcmeUrlRole } from "../__fixtures__/acme-double.js";
import { freePort } from "../__fixtures__/free-port.js";
import {
  expectAbsent,
  expectVaultError,
  listenOnLoopback,
  pqPeerOptions,
  storeDbOf,
  stubbedDerivations,
} from "@harpoc/test-utils";

const PEM_ARMOR = "PRIVATE KEY";
const CORE_CERTS = join(
  import.meta.dirname,
  "..",
  "..",
  "..",
  "core",
  "src",
  "__fixtures__",
  "certs",
);
const TLS_PAIR = {
  cert: readFileSync(join(CORE_CERTS, "second-ca-cert.pem"), "utf8"),
  key: readFileSync(join(CORE_CERTS, "second-ca-key.pem"), "utf8"),
};

vi.mock("../../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, vaultFetch: vi.fn(actual.vaultFetch) };
});

const fx = (name: string): string =>
  readFileSync(join(import.meta.dirname, "..", "__fixtures__", "certs", name), "utf8");

function algsOf(requests: AcmeDouble["requests"]): unknown[] {
  return requests.filter((r) => r.protectedHeader !== null).map((r) => r.protectedHeader?.alg);
}

function newAccountsOf(requests: AcmeDouble["requests"]): AcmeDouble["requests"] {
  return requests.filter((r) => r.path === "/new-account");
}

function spkiOf(pem: string): Buffer {
  return new X509Certificate(pem).publicKey.export({ type: "spki", format: "der" });
}

// ACME issuance and renewal composed end to end — the real AcmeClient, the
// real http-01 responder and a real engine — against a local CA double, where
// every other suite stubs one of the three.
describe("CertManager against a local ACME CA double", () => {
  let tempDir: string;
  let engine: VaultEngine;
  let double: AcmeDouble;
  let stopDouble: (() => Promise<void>) | undefined;
  let httpPort: number;
  let manager: CertManager;

  const trusted = getCACertificates("default");
  beforeAll(() => setDefaultCACertificates([...trusted, TLS_PAIR.cert]));
  afterAll(() => setDefaultCACertificates(trusted));

  beforeEach(async () => {
    tempDir = join(
      tmpdir(),
      `harpoc-acme-live-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(tempDir, { recursive: true });
    engine = new VaultEngine({
      dbPath: join(tempDir, "test.vault.db"),
      sessionPath: join(tempDir, "session.json"),
    });
    await engine.initVault("password");
    httpPort = await freePort();
    double = await startAcmeDouble({ httpPort });
    stopDouble = double.close;
    manager = new CertManager(engine, { directoryUrl: double.directoryUrl });
  });

  afterEach(async () => {
    await stopDouble?.();
    stopDouble = undefined;
    await engine.destroy();
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  const issueOptions = (): Parameters<CertManager["issueWithAcme"]>[1] => ({
    domains: ["localhost"],
    email: "ops@example.com",
    httpPort,
    algorithm: "ec",
  });

  async function doubleWith(options: Omit<AcmeDoubleOptions, "httpPort">): Promise<AcmeDouble> {
    const started = await startAcmeDouble({ httpPort, ...options });
    onTestFinished(started.close);
    return started;
  }

  const refusingDouble = (
    refuseAccount: NonNullable<AcmeDoubleOptions["refuseAccount"]>,
  ): Promise<AcmeDouble> => doubleWith({ refuseAccount });

  async function storedAccountKey(secretId: string): Promise<string> {
    const account = JSON.parse((await engine.getAcmeAccount(secretId)) as string) as {
      privateKeyPem: string;
    };
    return account.privateKeyPem;
  }

  it("the Argon2 stub answers the engine's key derivations", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it("issueWithAcme stores an active certificate the double's CA signed, with its ACME account", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());

    expect(double.requests.map((r) => `${r.method} ${r.path.replace(/\/\d+$/, "/:id")}`)).toEqual([
      "GET /directory",
      "HEAD /new-nonce",
      "POST /new-account",
      "POST /new-order",
      "POST /authz/:id",
      "POST /chall/:id",
      "POST /finalize/:id",
      "POST /order/:id",
      "POST /cert/:id",
    ]);
    expect(algsOf(double.requests)).toEqual(Array.from({ length: 7 }, () => "ES384"));
    expect(issued.accountKeyAlgorithm).toBe("EC P-384");
    expect((await engine.getSecretInfo(issued.handle)).status).toBe(SecretStatus.ACTIVE);
    const material = engine.getCertificatePem(issued.secretId);
    const leaf = new X509Certificate(material.certificatePem as string);
    expect(leaf.verify(double.caCertificate.publicKey)).toBe(true);
    expect(leaf.checkIssued(double.caCertificate)).toBe(true);
    expect(leaf.issuer).toBe(double.caCertificate.subject);
    expect(leaf.subjectAltName).toBe("DNS:localhost");
    expect(material.chainPem?.trim()).toBe(double.caPem.trim());
    expect(issued.status.issuer).toBe(double.caCertificate.subject);

    // The key never crossed the wire: the CA signed the CSR's public key and
    // the engine accepted the leaf against the key it holds. No recorded
    // request carries a PEM private key, and the one JWK sent (newAccount's
    // account key) carries no private `d` member.
    expect(spkiOf(leaf.toString())).toEqual(double.csrPublicKeys[0]);
    expectAbsent(JSON.stringify(double.requests), PEM_ARMOR);
    const jwks = double.requests
      .map((r) => r.protectedHeader?.jwk)
      .filter((jwk) => jwk !== undefined);
    expect("d" in (jwks[0] as object)).toBe(false);
    expect(jwks).toHaveLength(1);

    const rows = engine.queryAudit({
      secretId: issued.secretId,
      eventType: AuditEventType.CERT_ISSUE,
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(true);
    expect(rows[0]?.detail).toMatchObject({ acme: true, acme_account: true });
    const account = JSON.parse((await engine.getAcmeAccount(issued.secretId)) as string) as {
      accountUrl: string;
    };
    expect(account.accountUrl).toBe(`${new URL(double.directoryUrl).origin}/acct/1`);
  });

  it.each([
    { key: "P-256", options: { algorithm: "ec", namedCurve: "P-256" } },
    { key: "RSA 3072", options: { algorithm: "rsa", modulusLength: 3072 } },
  ] as const)(
    "the CA takes the request of a key named by the caller: $key",
    async ({ options }) => {
      const issued = await manager.issueWithAcme("acme-live", { ...issueOptions(), ...options });

      const leaf = new X509Certificate(
        engine.getCertificatePem(issued.secretId).certificatePem as string,
      );
      expect(leaf.verify(double.caCertificate.publicKey)).toBe(true);
      expect(spkiOf(leaf.toString())).toEqual(double.csrPublicKeys[0]);
    },
  );

  it("renewCertificate re-orders on the stored account: a new serial, the same key, the cert.renew row", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());
    const first = new X509Certificate(
      engine.getCertificatePem(issued.secretId).certificatePem as string,
    );
    const { accountUrl } = JSON.parse((await engine.getAcmeAccount(issued.secretId)) as string) as {
      accountUrl: string;
    };
    const issuance = double.requests.length;

    const status = await manager.renewCertificate(issued.secretId, { httpPort });

    const renewal = double.requests.slice(issuance);
    expect(renewal.map((r) => `${r.method} ${r.path.replace(/\/\d+$/, "/:id")}`)).toEqual([
      "GET /directory",
      "HEAD /new-nonce",
      "POST /new-order",
      "POST /authz/:id",
      "POST /chall/:id",
      "POST /finalize/:id",
      "POST /order/:id",
      "POST /cert/:id",
    ]);
    const signed = renewal.filter((r) => r.protectedHeader !== null);
    expect(signed.map((r) => r.protectedHeader?.kid)).toEqual(signed.map(() => accountUrl));

    const second = new X509Certificate(
      engine.getCertificatePem(issued.secretId).certificatePem as string,
    );
    expect(second.serialNumber).not.toBe(first.serialNumber);
    expect(second.verify(double.caCertificate.publicKey)).toBe(true);
    expect(spkiOf(second.toString())).toEqual(spkiOf(first.toString()));
    expect(double.csrPublicKeys).toHaveLength(2);
    expect(double.csrPublicKeys[1]).toEqual(double.csrPublicKeys[0]);
    expect(status.renewal_status).toBe("ok");

    const rows = engine.queryAudit({
      secretId: issued.secretId,
      eventType: AuditEventType.CERT_RENEW,
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(true);
  });

  it("a re-key replaces key, request, certificate and account, and the next renewal runs on them", async () => {
    const issued = await manager.issueWithAcme("acme-live", {
      ...issueOptions(),
      namedCurve: "P-256",
      autoRenew: true,
      renewBeforeDays: 14,
    });
    expect(issued.status.key_algorithm).toBe("EC P-256");
    const first = engine.getCertificatePem(issued.secretId);
    const firstAccountKey = await storedAccountKey(issued.secretId);
    const issuance = double.requests.length;

    const rekeyed = await manager.rekeyCertificate(issued.secretId, {
      email: "ops@example.com",
      httpPort,
      handle: issued.handle,
    });

    const { origin } = new URL(double.directoryUrl);
    const [newAccount, ...signed] = double.requests
      .slice(issuance)
      .filter((r) => r.protectedHeader !== null);
    expect(newAccount).toMatchObject({
      path: "/new-account",
      payload: { contact: ["mailto:ops@example.com"] },
    });
    expect(signed.map((r) => r.protectedHeader?.kid)).toEqual(
      Array.from({ length: 6 }, () => `${origin}/acct/2`),
    );
    expect(rekeyed.accountKeyAlgorithm).toBe("EC P-384");
    expect(rekeyed.status).toMatchObject({
      subject: "CN=localhost",
      key_algorithm: "EC P-384",
      auto_renew: true,
      renewal_status: "ok",
    });
    const second = engine.getCertificatePem(issued.secretId);
    const leaf = new X509Certificate(second.certificatePem as string);
    expect(leaf.verify(double.caCertificate.publicKey)).toBe(true);
    expect(leaf.subjectAltName).toBe("DNS:localhost");
    expect(spkiOf(leaf.toString())).toEqual(double.csrPublicKeys[1]);
    expect(double.csrPublicKeys[1]?.equals(double.csrPublicKeys[0] as Buffer)).toBe(false);
    expect(second.csrPem).not.toBe(first.csrPem);
    const stored = await storedAccountKey(issued.secretId);
    expect(Object.is(stored, firstAccountKey)).toBe(false);
    expect(newAccount?.protectedHeader?.jwk).toEqual(publicJwk(stored));
    const account = JSON.parse((await engine.getAcmeAccount(issued.secretId)) as string) as {
      accountUrl: string;
    };
    expect(account.accountUrl).toBe(`${origin}/acct/2`);
    expect(engine.listSecrets().map((secret) => secret.handle)).toEqual([issued.handle]);
    const rekey = double.requests.length;

    await manager.renewCertificate(issued.secretId, { httpPort });

    const renewal = double.requests.slice(rekey).filter((r) => r.protectedHeader !== null);
    expect(renewal.map((r) => r.protectedHeader?.kid)).toEqual(
      Array.from({ length: 6 }, () => `${origin}/acct/2`),
    );
    const third = new X509Certificate(
      engine.getCertificatePem(issued.secretId).certificatePem as string,
    );
    expect(third.serialNumber).not.toBe(leaf.serialNumber);
    expect(spkiOf(third.toString())).toEqual(spkiOf(leaf.toString()));
    const rows = engine.queryAudit({
      secretId: issued.secretId,
      eventType: AuditEventType.CERT_RENEW,
    });
    expect(rows.map((row) => [row.success, row.detail?.rekey, row.detail?.key_algorithm])).toEqual([
      [true, undefined, undefined],
      [true, true, "EC P-384"],
    ]);
  });

  it("an issuance under a required key exchange is refused before a request at a CA without TLS, and nothing is stored", async () => {
    await expectVaultError(
      () => manager.issueWithAcme("acme-live", { ...issueOptions(), pqKeyExchange: true }),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(double.requests).toEqual([]);
    expect(engine.listSecrets()).toEqual([]);
  });

  it("the requirement an issuance stores holds its renewal and its re-key, until the policy drops it", async () => {
    // The double has no TLS: its first issuance alone is let through.
    vi.mocked(vaultFetch).mockReturnValueOnce(fetch);
    const issued = await manager.issueWithAcme("acme-live", {
      ...issueOptions(),
      pqKeyExchange: true,
    });
    expect((await engine.getInjectionPolicy(issued.handle)).pq_key_exchange).toBe(true);
    const stored = engine.getCertificatePem(issued.secretId);
    const issuance = double.requests.length;

    for (const again of [
      () => manager.renewCertificate(issued.secretId, { httpPort }),
      () => manager.rekeyCertificate(issued.secretId, { email: "ops@example.com", httpPort }),
    ]) {
      await expectVaultError(again, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    }

    expect(double.requests).toHaveLength(issuance);
    expect(engine.getCertificatePem(issued.secretId)).toEqual(stored);
    await engine.setInjectionPolicy(issued.handle, {});
    await manager.renewCertificate(issued.secretId, { httpPort });
    expect(double.requests.length).toBeGreaterThan(issuance);
  });

  it("an issuance, a renewal and a re-key refused under the requirement leave one failed row each, which does not name it", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());
    await engine.setInjectionPolicy(issued.handle, { pq_key_exchange: true });

    for (const call of [
      () => manager.issueWithAcme("second", { ...issueOptions(), pqKeyExchange: true }),
      () => manager.renewCertificate(issued.secretId, { httpPort }),
      () => manager.rekeyCertificate(issued.secretId, { email: "ops@example.com", httpPort }),
    ]) {
      await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    }

    const error = ErrorCode.PQ_KEY_EXCHANGE_REQUIRED;
    expect(
      engine
        .queryAudit({ success: false })
        .reverse()
        .map((row) => [row.event_type, row.secret_id, row.detail]),
    ).toStrictEqual([
      [AuditEventType.CERT_ISSUE, null, { name: "second", action: "acme_issue", error }],
      [AuditEventType.CERT_RENEW, issued.secretId, { action: "acme_renew", error }],
      [AuditEventType.CERT_RENEW, issued.secretId, { action: "acme_renew", rekey: true, error }],
    ]);
  });

  it("a manager with a fetch of its embedder's refuses an issuance, a renewal and a re-key under the requirement, and never calls it", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());
    const issuance = double.requests.length;
    const foreign = vi.fn<typeof fetch>((...args) => fetch(...args));
    const embedded = new CertManager(engine, {
      directoryUrl: double.directoryUrl,
      fetchImpl: foreign,
    });
    await engine.setInjectionPolicy(issued.handle, { pq_key_exchange: true });

    for (const call of [
      () => embedded.issueWithAcme("second", { ...issueOptions(), pqKeyExchange: true }),
      () => embedded.renewCertificate(issued.secretId, { httpPort }),
      () => embedded.rekeyCertificate(issued.secretId, { email: "ops@example.com", httpPort }),
    ]) {
      const refusal = await expectVaultError(call, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
    }

    expect(foreign).toHaveBeenCalledTimes(0);
    expect(double.requests).toHaveLength(issuance);
    expect(engine.listSecrets().map(({ handle }) => handle)).toEqual([issued.handle]);
    await engine.setInjectionPolicy(issued.handle, {});
    await embedded.renewCertificate(issued.secretId, { httpPort });
    expect(foreign.mock.calls.length).toBeGreaterThan(0);
  });

  describe("an answer's URL on a local port of the vault host", () => {
    /** `asked` is the request that a client of a plain HTTP directory sends there. */
    const ROLES: { role: AcmeUrlRole; asked: string[]; named: string }[] = [
      {
        role: "newNonce",
        asked: ["HEAD /elsewhere"],
        named: "the directory response's newNonce member",
      },
      {
        role: "newAccount",
        asked: ["POST /elsewhere"],
        named: "the directory response's newAccount member",
      },
      {
        role: "newOrder",
        asked: ["POST /elsewhere"],
        named: "the directory response's newOrder member",
      },
      { role: "account", asked: [], named: "the newAccount response's Location header" },
      {
        role: "order",
        asked: ["POST /elsewhere"],
        named: "the newOrder response's Location header",
      },
      {
        role: "authorization",
        asked: ["POST /elsewhere"],
        named: "the order response's authorizations entry",
      },
      {
        role: "finalize",
        asked: ["POST /elsewhere"],
        named: "the order response's finalize member",
      },
      {
        role: "challenge",
        asked: ["POST /elsewhere"],
        named: "the challenge response's url member",
      },
      {
        role: "certificate",
        asked: ["POST /elsewhere"],
        named: "the order response's certificate member",
      },
    ];

    /** Counts what reaches it: the connections, and each request by its method and path. */
    async function localPort(): Promise<{ url: string; connections: number; requests: string[] }> {
      const reached = { url: "", connections: 0, requests: [] as string[] };
      const server = createHttpServer((req, res) => {
        reached.requests.push(`${req.method} ${req.url}`);
        res.writeHead(404);
        res.end();
      });
      server.on("connection", () => {
        reached.connections += 1;
      });
      const { port, close } = await listenOnLoopback(server);
      onTestFinished(close);
      reached.url = `http://127.0.0.1:${port}/elsewhere`;
      return reached;
    }

    it.each(ROLES)(
      "under an HTTPS directory $role is refused by its role, and nothing reaches that port",
      async ({ role, named }) => {
        const local = await localPort();
        const ca = await doubleWith({ tls: TLS_PAIR, named: { [role]: local.url } });
        const overTls = new CertManager(engine, { directoryUrl: ca.directoryUrl });

        const outcome = await overTls
          .issueWithAcme("acme-live", issueOptions())
          .catch((err: unknown) => err);

        expect([local.connections, local.requests]).toEqual([0, []]);
        expect(outcome).toMatchObject({
          code: ErrorCode.CERT_ACME_FAILED,
          message: `ACME operation failed: ${named} must use HTTPS (plain HTTP is allowed under a plain HTTP directory only)`,
        });
        expect(ca.requests[0]).toMatchObject({ method: "GET", path: "/directory" });
        expect(engine.listSecrets()).toEqual([]);
      },
    );

    it.each(ROLES)(
      "control: under a plain HTTP directory $role is taken there",
      async ({ role, asked }) => {
        const local = await localPort();
        const ca = await doubleWith({ named: { [role]: local.url } });
        const plain = new CertManager(engine, { directoryUrl: ca.directoryUrl });

        const err = await expectVaultError(
          () => plain.issueWithAcme("acme-live", issueOptions()),
          ErrorCode.CERT_ACME_FAILED,
        );

        expect(local.requests).toEqual(asked);
        expect(err.message).toContain("server rejected the ");
      },
    );
  });

  it.each([
    {
      what: "the default fetch",
      managerAt: async () => manager,
      pqKeyExchange: false,
      userAgent: `harpoc/${HARPOC_VERSION} undici`,
    },
    {
      what: "a required key exchange",
      managerAt: async () => {
        double = await doubleWith({ tls: { ...TLS_PAIR, ...pqPeerOptions("hybrid-only") } });
        return new CertManager(engine, { directoryUrl: double.directoryUrl });
      },
      pqKeyExchange: true,
      userAgent: `harpoc/${HARPOC_VERSION} undici`,
    },
    {
      what: "an embedder's fetch",
      managerAt: async () =>
        new CertManager(engine, {
          directoryUrl: double.directoryUrl,
          fetchImpl: (...args) => fetch(...args),
        }),
      pqKeyExchange: false,
      userAgent: `harpoc/${HARPOC_VERSION}`,
    },
  ])(
    "each request of an issuance, a renewal and a re-key names the client to the CA: $what",
    async ({ managerAt, pqKeyExchange, userAgent }) => {
      const at = await managerAt();
      const sent = ({ posts }: { posts: number }): string[] =>
        ["GET", "HEAD", ...Array.from({ length: posts }, () => "POST")].map(
          (method) => `${method} ${userAgent}`,
        );

      const issued = await at.issueWithAcme("acme-live", { ...issueOptions(), pqKeyExchange });
      await at.renewCertificate(issued.secretId, { httpPort });
      await at.rekeyCertificate(issued.secretId, { email: "ops@example.com", httpPort });

      expect(double.requests.map((r) => `${r.method} ${r.userAgent}`)).toEqual([
        ...sent({ posts: 7 }),
        ...sent({ posts: 6 }),
        ...sent({ posts: 7 }),
      ]);
    },
  );

  it("a renewal ordered before a re-key is refused when it lands after it", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());
    const update = engine.updateCertificate.bind(engine);
    let rekeyed: ReturnType<typeof engine.getCertificatePem> | undefined;
    vi.spyOn(engine, "updateCertificate").mockImplementationOnce(async (...args) => {
      await manager.rekeyCertificate(issued.secretId, { email: "ops@example.com", httpPort });
      rekeyed = engine.getCertificatePem(issued.secretId);
      return update(...args);
    });

    await expectVaultError(
      () => manager.renewCertificate(issued.secretId, { httpPort }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );

    expect(rekeyed).toBeDefined();
    expect(engine.getCertificatePem(issued.secretId)).toEqual(rekeyed);
  });

  it("an issuance and a renewal at a server that offers a challenge without a token beside its own", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());
    await manager.renewCertificate(issued.secretId, { httpPort });

    expect(double.tokenlessPosts).toBe(0);
    const { origin } = new URL(double.directoryUrl);
    const account = new AcmeClient({
      directoryUrl: double.directoryUrl,
      accountKeyPem: await storedAccountKey(issued.secretId),
    });
    account.accountUrl = `${origin}/acct/1`;
    for (const id of [0, 1]) {
      const { challenges } = await account.getAuthorization(`${origin}/authz/${id}`);
      expect(challenges).toStrictEqual([
        { type: "http-01", url: `${origin}/chall/${id}`, token: expect.any(String) },
        { type: "dns-persist-01", url: `${origin}/persist/${id}` },
      ]);
    }
    const err = await expectVaultError(
      () => account.respondChallenge(`${origin}/persist/1`),
      ErrorCode.CERT_ACME_FAILED,
    );
    expect(err).toMatchObject({
      problem: "urn:ietf:params:acme:error:malformed",
      problemStatus: 400,
    });
    expect(double.tokenlessPosts).toBe(1);
  });

  it("a renewal sends a stored request that stands behind an empty block, without armor", async () => {
    const issued = await manager.issueWithAcme("acme-live", issueOptions());
    const { csrPem } = engine.getCertificatePem(issued.secretId);
    const [begin, ...rest] = (csrPem as string).trim().split("\n");
    const base64 = rest.slice(0, -1).join("\n");
    storeDbOf<{ prepare(sql: string): { run(...params: unknown[]): unknown } }>(engine)
      .prepare("UPDATE certificates SET csr_pem = ? WHERE secret_id = ?")
      .run(`${begin}\n${rest.at(-1)}\n${base64}\n`, issued.secretId);

    await manager.renewCertificate(issued.secretId, { httpPort });

    expect(double.csrPublicKeys).toHaveLength(2);
    expect(double.csrPublicKeys[1]).toEqual(double.csrPublicKeys[0]);
  });

  it("renewCertificate signs with a stored P-256 account key, ES256 throughout", async () => {
    const accountKeyPem = generateCertKeyPair({
      algorithm: "ec",
      namedCurve: "P-256",
    }).privateKeyPem;
    const client = new AcmeClient({ directoryUrl: double.directoryUrl, accountKeyPem });
    const accountUrl = await client.ensureAccount("ops@example.com");
    const privateKeyPem = fx("rsa-key.pem");
    const { pem: csrPem } = buildCsr({
      privateKeyPem,
      commonName: "fixture.example.com",
      sans: ["fixture.example.com", "alt.example.com"],
    });
    const { secretId } = await engine.importCertificate("p256-account", privateKeyPem, {
      certificatePem: fx("rsa-cert.pem"),
      csrPem,
      acmeIssued: true,
      acmeAccountJson: JSON.stringify({ privateKeyPem: accountKeyPem, accountUrl }),
    });

    await manager.renewCertificate(secretId, { httpPort });

    const renewed = new X509Certificate(
      engine.getCertificatePem(secretId).certificatePem as string,
    );
    expect(renewed.verify(double.caCertificate.publicKey)).toBe(true);
    const algs = algsOf(double.requests);
    expect(new Set(algs)).toEqual(new Set(["ES256"]));
    expect(algs.length).toBeGreaterThan(1);
  });

  it("an issuance on an ML-DSA-44 account", async () => {
    const issued = await manager.issueWithAcme("acme-live", {
      ...issueOptions(),
      accountKey: "ml-dsa-44",
    });

    expect(algsOf(double.requests)).toEqual(Array.from({ length: 7 }, () => "ML-DSA-44"));
    expect(newAccountsOf(double.requests)).toHaveLength(1);
    expect(issued.accountKeyAlgorithm).toBe("ML-DSA-44");
    const accountKey = await storedAccountKey(issued.secretId);
    expect(createPrivateKey(accountKey).asymmetricKeyType).toBe("ml-dsa-44");
    expect(newAccountsOf(double.requests)[0]?.protectedHeader?.jwk).toEqual(publicJwk(accountKey));
    const first = new X509Certificate(
      engine.getCertificatePem(issued.secretId).certificatePem as string,
    );
    expect(first.verify(double.caCertificate.publicKey)).toBe(true);
    expect(issued.status.key_algorithm).toBe("EC P-384");
    const issuance = double.requests.length;

    await manager.renewCertificate(issued.secretId, { httpPort });

    const renewal = double.requests.slice(issuance);
    expect(algsOf(renewal)).toEqual(Array.from({ length: 6 }, () => "ML-DSA-44"));
    expect(newAccountsOf(renewal)).toEqual([]);
    const second = new X509Certificate(
      engine.getCertificatePem(issued.secretId).certificatePem as string,
    );
    expect(second.serialNumber).not.toBe(first.serialNumber);
    expect(spkiOf(second.toString())).toEqual(spkiOf(first.toString()));
  });

  it.each(["badSignatureAlgorithm", "badPublicKey"])(
    "%s at newAccount: one retry on P-384",
    async (type) => {
      const refusing = await refusingDouble({ alg: "ML-DSA-44", type });

      const issued = await new CertManager(engine, {
        directoryUrl: refusing.directoryUrl,
      }).issueWithAcme("acme-live", { ...issueOptions(), accountKey: "ml-dsa-44" });

      const accounts = newAccountsOf(refusing.requests);
      expect(accounts.map((r) => r.protectedHeader?.alg)).toEqual(["ML-DSA-44", "ES384"]);
      expect(new Set(algsOf(refusing.requests).slice(2))).toEqual(new Set(["ES384"]));
      expect(issued.accountKeyAlgorithm).toBe("EC P-384");
      const accountKey = await storedAccountKey(issued.secretId);
      expect(createPrivateKey(accountKey).asymmetricKeyDetails).toMatchObject({
        namedCurve: "secp384r1",
      });
      expect(accounts[1]?.protectedHeader?.jwk).toEqual(publicJwk(accountKey));
      expect((await engine.getSecretInfo(issued.handle)).status).toBe(SecretStatus.ACTIVE);
    },
  );

  it.each([
    { accountKey: "ml-dsa-44", alg: "ML-DSA-44", type: "rateLimited" },
    { accountKey: "ml-dsa-44", alg: "ML-DSA-44", type: "malformed" },
    { accountKey: "ml-dsa-44", alg: "ML-DSA-44", type: "unauthorized" },
    { accountKey: "p-384", alg: "ES384", type: "badPublicKey" },
  ] as const)(
    "any other refusal fails: $type for a $accountKey account",
    async ({ accountKey, alg, type }) => {
      const refusing = await refusingDouble({ alg, type });
      const refused = new CertManager(engine, { directoryUrl: refusing.directoryUrl });

      const err = await expectVaultError(
        () => refused.issueWithAcme("acme-live", { ...issueOptions(), accountKey }),
        ErrorCode.CERT_ACME_FAILED,
      );

      const urn = `urn:ietf:params:acme:error:${type}`;
      const keyTold =
        accountKey === "ml-dsa-44"
          ? " — the account key was ML-DSA-44; the default is EC P-384"
          : "";
      expect(err.message).toBe(
        `ACME operation failed: server rejected the request: ${urn} (status 400)${keyTold}`,
      );
      expect(err).toBeInstanceOf(AcmeProblemError);
      expect((err as AcmeProblemError).problem).toBe(urn);
      expect(newAccountsOf(refusing.requests).map((r) => r.protectedHeader?.alg)).toEqual([alg]);
      expect(engine.listSecrets()).toEqual([]);
    },
  );
});
