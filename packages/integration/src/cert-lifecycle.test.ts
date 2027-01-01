import { generateKeyPairSync } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { McpServer } from "@modelcontextprotocol/server";
import { CertManager, generateCertKeyPair } from "@harpoc/cert-manager";
import { createMcpServer } from "@harpoc/mcp-server";
import { DirectClient, RestClient } from "@harpoc/sdk";
import { AuditEventType, ErrorCode, SecretStatus, SecretType } from "@harpoc/shared";
import type { CertificateStatus, Permission } from "@harpoc/shared";
import {
  createTestVault,
  destroyTestVault,
  grantOn,
  registerAgents,
} from "./helpers/engine-factory.js";
import type { TestVault } from "./helpers/engine-factory.js";
import { startPlainServer } from "./helpers/plain-server.js";
import type { PlainServer } from "./helpers/plain-server.js";
import { startTestServer } from "./helpers/rest-helpers.js";
import type { TestServer } from "./helpers/rest-helpers.js";
import { callTool } from "./helpers/mcp-helpers.js";
import {
  KEY_PEM,
  CERT_PEM,
  ML_DSA_CERT_PEM,
  ML_DSA_KEY_PEM,
  ML_DSA_OTHER_KEY_PEM,
  OTHER_KEY_PEM,
  OTHER_REQUEST_PEM,
  RENEWED_CERT_PEM,
  REQUEST_PEM,
} from "./helpers/cert-fixtures.js";
import {
  expectAbsent,
  expectVaultError,
  silenceAuditLines,
  silenceTokenlessWarning,
} from "@harpoc/test-utils";

silenceAuditLines();
silenceTokenlessWarning();

/**
 * Certificate lifecycle across the wired surfaces: REST import →
 * status, the same status through both SDK clients, REST CSR generation, the
 * MCP renewal refusal on a non-ACME certificate, and the encrypted-key import
 * refusal on REST and in the SDK, then the attach step: a CSR-pending secret
 * completed through both SDK clients (DirectClient in process, RestClient over
 * the REST route), moving `pending` → `active` with its `cert.issue` row, and
 * the key-mismatch refusal on both legs, then an ML-DSA pair imported over REST
 * and by both SDK clients. Every status response is asserted
 * over its serialized form, because the invariant is about what reaches the
 * wire: a certificate secret holds a private key, and no status projection of
 * it may carry PEM material.
 *
 * One ordered lifecycle over a single vault and one REST server: later tests
 * read the secrets the earlier ones created, so the file runs as a whole.
 */

const PASSWORD = "cert-lifecycle-pw";
const PRINCIPAL = "cert-agent";
const IMPORTED_NAME = "web-cert";
const CSR_NAME = "csr-pending";
const CSR_SUBJECT = "csr.example.com";
const ENCRYPTED_REST_NAME = "enc-rest";
const ENCRYPTED_DIRECT_NAME = "enc-direct";
const ATTACH_DIRECT_NAME = "attach-direct";
const ATTACH_REST_NAME = "attach-rest";
const ATTACH_MISMATCH_NAME = "attach-mismatch";

const FIXTURE_SUBJECT = "CN=fixture.example.com";
const FIXTURE_NOT_AFTER = new Date("2036-08-13T19:46:24Z").getTime();
const RENEWED_NOT_AFTER = new Date("2046-08-11T21:30:27Z").getTime();
const PEM_ARMOR = "-----BEGIN";
const PRIVATE_KEY_ARMOR = "PRIVATE KEY";

let vault: TestVault;
let rest: TestServer;
let token: string;
let importedStatus: CertificateStatus;

/**
 * A real passphrase-protected PKCS#8 key: the refusal is detected from the PEM
 * header, so a genuine `node:crypto` export is what proves the path rather
 * than a hand-typed marker.
 */
function encryptedEcPrivateKeyPem(): string {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase: "pw",
  }) as string;
}

function authHeaders(): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

function post(path: string, body: unknown): Promise<Response> {
  return fetch(`${rest.baseUrl}/api/v1/certificates${path}`, {
    method: "POST",
    headers: { ...authHeaders(), "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

/**
 * A CSR-pending certificate secret over a key the test knows — the state
 * `cert csr` leaves (the engine's own CSR-pending import, the path
 * CertManager.generateCsr takes with a key it generates), so a certificate
 * issued for that key can complete it.
 */
async function pendingOver(name: string, keyPem: string, requestPem: string): Promise<string> {
  const { handle } = await vault.engine.importCertificate(name, keyPem, {
    csrPem: requestPem,
    subject: `CN=${name}.example.com`,
  });
  await grantOn(vault.engine, handle, PRINCIPAL, ["read", "rotate"]);
  expect((await vault.engine.getSecretInfo(handle)).status).toBe(SecretStatus.PENDING);
  return handle;
}

/** The `update_certificate` audit rows of one secret under one event type. */
async function attachRows(handle: string, eventType: AuditEventType) {
  const secretId = await vault.engine.resolveSecretId(handle);
  return vault.engine
    .queryAudit({ secretId, eventType })
    .filter((row) => row.detail?.action === "update_certificate");
}

/**
 * Every status read sweeps the whole serialized response, not just the fields
 * its caller goes on to assert: the secret this status describes holds a
 * private key, and neither it nor the certificate may ride along on the status
 * projection.
 */
async function getStatus(name: string): Promise<CertificateStatus> {
  const res = await fetch(`${rest.baseUrl}/api/v1/certificates/${name}/status`, {
    headers: authHeaders(),
  });
  expect(res.status).toBe(200);
  const raw = await res.text();
  expectAbsent(raw, PEM_ARMOR);
  return (JSON.parse(raw) as { data: CertificateStatus }).data;
}

beforeAll(async () => {
  vault = createTestVault();
  await vault.engine.initVault(PASSWORD);
  registerAgents(vault.engine, PRINCIPAL);
  rest = startTestServer(vault.engine);
  token = vault.engine.createToken(PRINCIPAL, ["create", "read", "rotate"]);
});

afterAll(async () => {
  await rest.close();
  await destroyTestVault(vault);
});

describe("certificate lifecycle across REST, SDK and MCP", () => {
  it("1. REST import answers 201 and its status carries the parsed metadata, no PEM", async () => {
    const res = await post("/import", {
      name: IMPORTED_NAME,
      private_key_pem: KEY_PEM,
      certificate_pem: CERT_PEM,
    });

    expect(res.status).toBe(201);
    const created = (await res.json()) as { data: { handle: string; secret_id: string } };
    await grantOn(vault.engine, created.data.handle, PRINCIPAL, ["read", "rotate", "admin"]);
    // Wire names are snake_case: the route projects the manager's camelCase
    // `secretId` onto `secret_id`, the same field name the status route uses.
    expect(Object.keys(created.data).sort()).toEqual(["handle", "secret_id"]);
    expect(created.data.handle).toBe(`secret://${IMPORTED_NAME}`);
    expect(created.data.secret_id).toBe(await vault.engine.resolveSecretId(created.data.handle));

    const status = await getStatus(IMPORTED_NAME);
    importedStatus = status;
    expect(status.secret_id).toBe(created.data.secret_id);
    expect(status.subject).toBe(FIXTURE_SUBJECT);
    expect(status.issuer).toBe(FIXTURE_SUBJECT);
    expect(status.not_after).toBe(FIXTURE_NOT_AFTER);
    expect(status.not_before).toBeLessThan(status.not_after as number);
    expect(status.auto_renew).toBe(false);
    expect(status.renewal_status).toBe("ok");
    expect(status.key_algorithm).toBe("RSA 2048");
    expect(status.key_class).toBe("flagged");

    const info = await vault.engine.getSecretInfo(created.data.handle);
    expect(info.type).toBe(SecretType.CERTIFICATE);
    expect(info.status).toBe(SecretStatus.ACTIVE);
    expect(info.expiresAt).toBe(FIXTURE_NOT_AFTER);
  });

  it("2. both SDK clients report the same status REST does, and neither leaks PEM", async () => {
    const direct = new DirectClient(vault.engine);
    const directStatus = await direct.getCertificateStatus(`secret://${IMPORTED_NAME}`);
    expect(directStatus).toEqual(importedStatus);

    const restClient = new RestClient({ baseUrl: rest.baseUrl, token });
    const restClientStatus = await restClient.getCertificateStatus(`secret://${IMPORTED_NAME}`);
    expectAbsent(JSON.stringify(directStatus), PEM_ARMOR, "the DirectClient status");
    expectAbsent(JSON.stringify(restClientStatus), PEM_ARMOR, "the RestClient status");
    expect(restClientStatus).toEqual(importedStatus);
  });

  it("3. REST CSR generation returns the request and leaves the secret PENDING", async () => {
    const res = await post("/csr", { name: CSR_NAME, subject: CSR_SUBJECT });

    expect(res.status).toBe(201);
    const created = (await res.json()) as { data: { handle: string; csr_pem: string } };
    await grantOn(vault.engine, created.data.handle, PRINCIPAL, ["read", "rotate", "admin"]);
    // The response carries the handle and the request, and nothing else — the
    // key the CSR was built from stays in the vault.
    expect(Object.keys(created.data).sort()).toEqual(["csr_pem", "handle"]);
    expect(created.data.handle).toBe(`secret://${CSR_NAME}`);
    // The CSR is public material and is the one payload that legitimately
    // carries PEM armor — it exists to be handed to a CA.
    expect(created.data.csr_pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----")).toBe(true);
    expectAbsent(created.data.csr_pem, PRIVATE_KEY_ARMOR);
    expect(created.data.csr_pem).toContain("-----END CERTIFICATE REQUEST-----");

    // CSR-only: the subject and the key come from the request, and there is no
    // validity window until an issued certificate arrives.
    const status = await getStatus(CSR_NAME);
    expect(status.subject).toBe(`CN=${CSR_SUBJECT}`);
    expect(status.issuer).toBeNull();
    expect(status.not_before).toBeNull();
    expect(status.not_after).toBeNull();
    expect(status.renewal_status).toBe("no_certificate");
    expect(status.key_algorithm).toBe("EC P-384");
    expect(status.key_class).toBe("classical");

    const info = await vault.engine.getSecretInfo(`secret://${CSR_NAME}`);
    expect(info.type).toBe(SecretType.CERTIFICATE);
    expect(info.status).toBe(SecretStatus.PENDING);
    expect(info.expiresAt).toBeNull();
  });

  it("4. renewal of the imported certificate is refused — no ACME account to renew against", async () => {
    const mcpServer: McpServer = createMcpServer({
      engine: vault.engine,
      allowTokenless: true,
    });
    try {
      const result = await callTool(mcpServer, "renew_certificate", {
        handle: `secret://${IMPORTED_NAME}`,
      });

      expect(result.isError).toBe(true);
      const text = result.content[0]?.text ?? "";
      expect(text).toContain("ACME operation failed");
      expect(text).toContain("no ACME account for this certificate");

      // The tool result carries the message only, so the code is pinned where it
      // is observable: CERT_ACME_FAILED (not CERT_NOT_CONFIGURED) is what
      // CertManager.renewCertificate throws on the no-account path.
      await expect(
        new DirectClient(vault.engine).renewCertificate(`secret://${IMPORTED_NAME}`),
      ).rejects.toMatchObject({ code: ErrorCode.CERT_ACME_FAILED });

      const renewOverRest = await post(`/${IMPORTED_NAME}/renew`, {});
      expect(renewOverRest.status).toBe(502);
      const failure = (await renewOverRest.json()) as { error: string };
      expect(failure.error).toBe(ErrorCode.CERT_ACME_FAILED);

      // A refused renewal changes nothing about the certificate it was asked to
      // replace.
      const status = await getStatus(IMPORTED_NAME);
      expect(status).toEqual(importedStatus);
    } finally {
      await mcpServer.close();
    }
  });

  it("5. a passphrase-protected key is refused on both write paths, and nothing is created", async () => {
    const res = await post("/import", {
      name: ENCRYPTED_REST_NAME,
      private_key_pem: encryptedEcPrivateKeyPem(),
      certificate_pem: CERT_PEM,
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string; message: string };
    expect(body.error).toBe(ErrorCode.ENCRYPTED_KEY_UNSUPPORTED);
    expect(body.message).toContain("harpoc cert import");
    await expect(vault.engine.resolveSecretId(`secret://${ENCRYPTED_REST_NAME}`)).rejects.toThrow();

    // The SDK's own check, in front of its manager: injecting a real CertManager
    // is what makes "untouched" observable — the refusal must land before any
    // manager call, not be undone by one.
    const manager = new CertManager(vault.engine);
    const importSpy = vi.spyOn(manager, "importCertificate");
    const direct = new DirectClient(vault.engine, { certManager: manager });

    await expect(
      direct.importCertificate(ENCRYPTED_DIRECT_NAME, {
        private_key_pem: encryptedEcPrivateKeyPem(),
        certificate_pem: CERT_PEM,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.ENCRYPTED_KEY_UNSUPPORTED });

    expect(importSpy).toHaveBeenCalledTimes(0);
    await expect(
      vault.engine.resolveSecretId(`secret://${ENCRYPTED_DIRECT_NAME}`),
    ).rejects.toThrow();

    // The two refusals are the only writes attempted since test 3, so the
    // vault still holds exactly the imported and the pending secret.
    const names = (await vault.engine.listSecrets()).map((s) => s.name).sort();
    expect(names).toEqual([CSR_NAME, IMPORTED_NAME].sort());
  });

  it("6. auto_renew on an imported certificate is refused 400 and creates nothing", async () => {
    const res = await post("/import", {
      name: "auto-renew-refused",
      private_key_pem: KEY_PEM,
      certificate_pem: CERT_PEM,
      auto_renew: true,
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string; message: string };
    expect(body.error).toBe(ErrorCode.INVALID_INPUT);
    expect(body.message).toContain("harpoc cert issue");
    await expect(vault.engine.resolveSecretId("secret://auto-renew-refused")).rejects.toThrow();

    // auto_renew is ACME-only; the refusal is ahead of every write, so
    // the vault still holds exactly what case 5 left.
    const names = (await vault.engine.listSecrets()).map((s) => s.name).sort();
    expect(names).toEqual([CSR_NAME, IMPORTED_NAME].sort());
  });

  // The attach step on the real engine — a
  // pending secret completed through each SDK client (DirectClient in process,
  // RestClient over the served route with the `rotate`-scoped token), and the
  // key-mismatch refusal on both legs.
  it("7. DirectClient.attachCertificate moves a pending secret to active and writes cert.issue", async () => {
    const handle = await pendingOver(ATTACH_DIRECT_NAME, KEY_PEM, REQUEST_PEM);

    const status = await new DirectClient(vault.engine).attachCertificate(handle, {
      certificate_pem: RENEWED_CERT_PEM,
    });

    expect(status.secret_id).toBe(await vault.engine.resolveSecretId(handle));
    expectAbsent(JSON.stringify(status), PEM_ARMOR);
    expect(status.subject).toBe(FIXTURE_SUBJECT);
    expect(status.not_after).toBe(RENEWED_NOT_AFTER);
    expect(status.renewal_status).toBe("ok");
    const info = await vault.engine.getSecretInfo(handle);
    expect(info.status).toBe(SecretStatus.ACTIVE);
    expect(info.expiresAt).toBe(RENEWED_NOT_AFTER);

    // The trusted local path: a cert.issue row, not cert.renew, and no principal.
    const rows = await attachRows(handle, AuditEventType.CERT_ISSUE);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: true, principal_type: null, principal_id: null });
    expect(await attachRows(handle, AuditEventType.CERT_RENEW)).toEqual([]);
  });

  it("8. RestClient.attachCertificate does the same over the route, attributed to the token's principal", async () => {
    const handle = await pendingOver(ATTACH_REST_NAME, KEY_PEM, REQUEST_PEM);

    const status = await new RestClient({ baseUrl: rest.baseUrl, token }).attachCertificate(
      handle,
      { certificate_pem: CERT_PEM },
    );

    expectAbsent(JSON.stringify(status), PEM_ARMOR);
    expect(status.subject).toBe(FIXTURE_SUBJECT);
    expect(status.not_after).toBe(FIXTURE_NOT_AFTER);
    expect(status.renewal_status).toBe("ok");
    expect((await vault.engine.getSecretInfo(handle)).status).toBe(SecretStatus.ACTIVE);
    expect(await getStatus(ATTACH_REST_NAME)).toEqual(status);

    const rows = await attachRows(handle, AuditEventType.CERT_ISSUE);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      success: true,
      principal_type: "agent",
      principal_id: PRINCIPAL,
      detail: expect.objectContaining({ interface: "rest" }) as unknown,
    });
  });

  it("9. a certificate for another key is refused on both legs and the secret stays pending", async () => {
    const handle = await pendingOver(ATTACH_MISMATCH_NAME, OTHER_KEY_PEM, OTHER_REQUEST_PEM);

    await expectVaultError(
      () => new DirectClient(vault.engine).attachCertificate(handle, { certificate_pem: CERT_PEM }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
    const res = await post(`/${ATTACH_MISMATCH_NAME}/attach`, { certificate_pem: CERT_PEM });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe(
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );

    expect((await vault.engine.getSecretInfo(handle)).status).toBe(SecretStatus.PENDING);
    const status = await getStatus(ATTACH_MISMATCH_NAME);
    expect(status.not_after).toBeNull();
    expect(status.renewal_status).toBe("no_certificate");
    const rows = await attachRows(handle, AuditEventType.CERT_ISSUE);
    // Sorted by row id (insertion order; queryAudit orders by timestamp DESC,
    // which can tie within a millisecond): the Direct refusal first, then REST.
    expect(
      [...rows]
        .sort((a, b) => a.id - b.id)
        .map((row) => [row.success, row.principal_type, row.principal_id]),
    ).toEqual([
      [false, null, null],
      [false, "agent", PRINCIPAL],
    ]);
  });

  it("10. an ML-DSA pair imports over REST and the SDK, status ML-DSA-65; a mismatch is refused on both and creates nothing", async () => {
    const pair = { private_key_pem: ML_DSA_KEY_PEM, certificate_pem: ML_DSA_CERT_PEM };
    const mismatch = { ...pair, private_key_pem: ML_DSA_OTHER_KEY_PEM };
    const direct = new DirectClient(vault.engine);
    const restClient = new RestClient({ baseUrl: rest.baseUrl, token });
    const imports = {
      "pq-rest": async (name: string) => {
        const res = await post("/import", { name, ...pair });
        expect(res.status).toBe(201);
      },
      "pq-direct": (name: string) => direct.importCertificate(name, pair),
      "pq-rest-client": (name: string) => restClient.importCertificate(name, pair),
    };

    for (const [name, importPair] of Object.entries(imports)) {
      await importPair(name);
      await grantOn(vault.engine, `secret://${name}`, PRINCIPAL, ["read"]);
      expect(await getStatus(name)).toMatchObject({
        subject: "CN=pq.example.com",
        renewal_status: "ok",
        key_algorithm: "ML-DSA-65",
        key_class: "post-quantum",
      });
    }

    const names = (): string[] => vault.engine.listSecrets().map((secret) => secret.name);
    const before = names();
    expect(before).toEqual(expect.arrayContaining(Object.keys(imports)));
    const res = await post("/import", { name: "pq-mismatch", ...mismatch });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe(
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
    for (const client of [direct, restClient]) {
      await expectVaultError(
        () => client.importCertificate("pq-mismatch", mismatch),
        ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      );
    }
    expect(names()).toEqual(before);
  });
});

// The CA is a server that records each request and answers none of them, so that what the route
// asks of a CA is counted; an issuance counted whole is cert-manager's `cert-authority.test.ts`.
describe("POST /certificates/:handle/renew and what it asks of the CA", () => {
  const NAME = "ordered-rest";
  let ca: PlainServer;
  let served: TestServer;
  let handle: string;

  beforeAll(async () => {
    ca = await startPlainServer((_url, res) => {
      res.writeHead(404);
      res.end();
    });
    const origin = `http://127.0.0.1:${String(ca.port)}`;
    ({ handle } = await vault.engine.importCertificate(NAME, KEY_PEM, {
      certificatePem: CERT_PEM,
      csrPem: REQUEST_PEM,
      acmeIssued: true,
      acmeAccountJson: JSON.stringify({
        privateKeyPem: generateCertKeyPair({ algorithm: "ec", namedCurve: "P-384" }).privateKeyPem,
        accountUrl: `${origin}/acct/1`,
      }),
    }));
    served = startTestServer(vault.engine, {
      certManager: new CertManager(vault.engine, { directoryUrl: `${origin}/directory` }),
    });
  });

  afterAll(async () => {
    await served.close();
    await ca.close();
  });

  it.each([
    {
      held: ["read"] as Permission[],
      status: 403,
      error: ErrorCode.ACCESS_DENIED,
      requests: [] as string[],
    },
    {
      held: ["read", "rotate"] as Permission[],
      status: 502,
      error: ErrorCode.CERT_ACME_FAILED,
      requests: ["GET /directory"],
    },
  ])(
    "a token of the scope rotate whose principal holds $held: $status $error, the CA asked $requests",
    async ({ held, ...answered }) => {
      const name = `renewer-${held.length}`;
      await grantOn(vault.engine, handle, name, held);
      const before = ca.requests.length;

      const res = await fetch(`${served.baseUrl}/api/v1/certificates/${NAME}/renew`, {
        method: "POST",
        headers: { authorization: `Bearer ${vault.engine.createToken(name, ["rotate"])}` },
      });

      const { error } = (await res.json()) as { error?: string };
      expect({
        status: res.status,
        error,
        requests: ca.requests.slice(before).map(({ method, url }) => `${method} ${url}`),
      }).toStrictEqual(answered);
    },
  );
});
