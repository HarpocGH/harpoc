import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { Hono } from "hono";
import { createCa } from "@harpoc/cert-manager";
import { PROXY_CA_HANDLE, VaultEngine } from "@harpoc/core";
import {
  AuditEventType,
  ENCRYPTED_KEY_IMPORT_REFUSAL,
  ErrorCode,
  MAX_PEM_TEXT_BYTES,
  VaultError,
} from "@harpoc/shared";
import type { CertificateStatus, VaultApiToken } from "@harpoc/shared";
import { authMiddleware } from "../middleware/auth.js";
import { errorHandler } from "../middleware/error-handler.js";
import { RateLimiter } from "../middleware/rate-limit.js";
import { createApp } from "../app.js";
import { createCertificateRoutes } from "./certificates.js";
import type { HarpocEnv } from "../types.js";
import {
  atInfinity,
  longScalarKey,
  overPublicKey,
  silenceAuditLines,
  storeDbOf,
  stubbedDerivations,
  watchKeyDetails,
} from "@harpoc/test-utils";

vi.mock("../../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

type DataBody = { data: unknown };

/** Core's certificate fixtures, read where they stand and never copied. */
const CORE_CERTS = new URL("../../../core/src/__fixtures__/certs/", import.meta.url);
const coreCert = (name: string): string => readFileSync(new URL(name, CORE_CERTS), "utf8");

const MOCK_TOKEN: VaultApiToken = {
  sub: "test-agent",
  vault_id: "vault-1",
  scope: ["list", "read", "create", "rotate", "revoke", "use"],
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 3600,
  jti: "jti-1",
  principal_type: "agent",
};

const EXPECTED_CALLER = {
  principal_type: "agent",
  principal_id: "test-agent",
  token_id: MOCK_TOKEN.jti,
  token_expires_at: MOCK_TOKEN.exp * 1000,
  interface: "rest",
};

const PRIVATE_KEY_PEM =
  "-----BEGIN PRIVATE KEY-----\nMIIFakePrivateKey\n-----END PRIVATE KEY-----\n";
const CERTIFICATE_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIFakeCertificate\n-----END CERTIFICATE-----\n";
const CSR_PEM =
  "-----BEGIN CERTIFICATE REQUEST-----\nMIIFakeCsr\n-----END CERTIFICATE REQUEST-----\n";

const CERT_STATUS: CertificateStatus = {
  secret_id: "secret-uuid-1",
  subject: "CN=example.com",
  issuer: "CN=example.com",
  not_before: 1_700_000_000_000,
  not_after: 1_800_000_000_000,
  auto_renew: false,
  renewal_status: "ok",
  key_algorithm: "EC P-384",
  key_class: "classical",
};

/**
 * A real passphrase-protected PKCS#8 PEM (not a fixture string): the route
 * must detect it via `isEncryptedPrivateKeyPem`, which matches on the PEM
 * header, so a genuine `node:crypto` export is what proves the detection
 * path rather than a hand-typed marker.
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

function createMockEngine() {
  return {
    verifyToken: vi.fn().mockReturnValue(MOCK_TOKEN),
    auditScopeRefusal: vi.fn(),
    resolveSecretId: vi.fn().mockResolvedValue("secret-uuid-1"),
    getCertificateStatus: vi.fn().mockReturnValue(CERT_STATUS),
    updateCertificate: vi.fn().mockResolvedValue(CERT_STATUS),
    // Only reached when `createApp` builds its own default `CertManager`: a
    // real one calls this first, before any PEM parsing that would otherwise
    // hide whether the engine was ever reached.
    importCertificate: vi.fn().mockRejectedValue(VaultError.invalidInput("stub engine")),
  };
}

function createMockCertManager() {
  return {
    importCertificate: vi.fn().mockResolvedValue({
      handle: "secret://my-cert",
      secretId: "secret-uuid-1",
    }),
    generateCsr: vi.fn().mockResolvedValue({
      handle: "secret://my-csr",
      secretId: "secret-uuid-2",
      csrPem: CSR_PEM,
    }),
    renewCertificate: vi.fn().mockResolvedValue(CERT_STATUS),
  };
}

let app: Hono<HarpocEnv>;
let engine: ReturnType<typeof createMockEngine>;
let certManager: ReturnType<typeof createMockCertManager>;
let limiter: RateLimiter;

beforeEach(() => {
  engine = createMockEngine();
  certManager = createMockCertManager();
  limiter = new RateLimiter();
  app = new Hono<HarpocEnv>();
  app.onError(errorHandler);
  app.use("*", async (c, next) => {
    c.set("engine", engine as never);
    c.set("limiter", limiter);
    c.set("certManager", certManager as never);
    await next();
  });
  app.use("/api/v1/certificates/*", authMiddleware);
  app.route("/api/v1/certificates", createCertificateRoutes());
});

const AUTH = { authorization: "Bearer valid-jwt" };
const JSON_HEADERS = { ...AUTH, "content-type": "application/json" };

function post(path: string, body: unknown): Response | Promise<Response> {
  return app.request(path, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(body),
  });
}

const IMPORT_BODY = {
  name: "my-cert",
  private_key_pem: PRIVATE_KEY_PEM,
  certificate_pem: CERTIFICATE_PEM,
};

describe("POST /api/v1/certificates/import", () => {
  it("returns 201 with the handle and a snake_case secret_id", async () => {
    const res = await post("/api/v1/certificates/import", IMPORT_BODY);
    expect(res.status).toBe(201);
    const body = (await res.json()) as DataBody;
    expect(body.data).toEqual({ handle: "secret://my-cert", secret_id: "secret-uuid-1" });
  });

  it("maps the snake_case body onto the camelCase manager input, with a rest caller", async () => {
    await post("/api/v1/certificates/import", {
      ...IMPORT_BODY,
      chain_pem: "-----BEGIN CERTIFICATE-----\nMIIFakeChain\n-----END CERTIFICATE-----\n",
      project: "myproj",
      auto_renew: true,
      renew_before_days: 45,
    });

    expect(certManager.importCertificate).toHaveBeenCalledWith("my-cert", {
      privateKeyPem: PRIVATE_KEY_PEM,
      certificatePem: CERTIFICATE_PEM,
      chainPem: "-----BEGIN CERTIFICATE-----\nMIIFakeChain\n-----END CERTIFICATE-----\n",
      project: "myproj",
      autoRenew: true,
      renewBeforeDays: 45,
      caller: EXPECTED_CALLER,
    });
  });

  it("rejects a passphrase-protected private key naming 'harpoc cert import' (manager untouched)", async () => {
    const res = await post("/api/v1/certificates/import", {
      ...IMPORT_BODY,
      private_key_pem: encryptedEcPrivateKeyPem(),
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string; message: string };
    expect(body.error).toBe(ErrorCode.ENCRYPTED_KEY_UNSUPPORTED);
    expect(body.message).toBe(ENCRYPTED_KEY_IMPORT_REFUSAL);
    expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
  });

  it.each(["private_key_pem", "certificate_pem"] as const)(
    "takes %s of 262144 bytes, and refuses one of a byte more SCHEMA_VALIDATION_ERROR in words that name the limit alone (manager untouched)",
    async (field) => {
      const atCap = IMPORT_BODY[field].padEnd(MAX_PEM_TEXT_BYTES);

      const res = await post("/api/v1/certificates/import", {
        ...IMPORT_BODY,
        [field]: `${atCap} `,
      });
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: `${field}: Too big: expected string to have <=262144 characters`,
      });
      expect(certManager.importCertificate).toHaveBeenCalledTimes(0);

      const taken = await post("/api/v1/certificates/import", { ...IMPORT_BODY, [field]: atCap });
      expect(taken.status).toBe(201);
    },
  );

  it("rejects a body without certificate_pem (manager untouched)", async () => {
    const withoutCert: Record<string, unknown> = { ...IMPORT_BODY };
    delete withoutCert.certificate_pem;
    const res = await post("/api/v1/certificates/import", withoutCert);
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("rejects a token without the create scope (403, manager untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read", "rotate"] });
    const res = await post("/api/v1/certificates/import", IMPORT_BODY);
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("rejects a cross-project request from a project-scoped token", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, project: "other" });
    const res = await post("/api/v1/certificates/import", { ...IMPORT_BODY, project: "myproj" });
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("rejects a name outside the token's secret-name patterns (403, audited, manager untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, secrets: ["db-*"] });
    const res = await post("/api/v1/certificates/import", IMPORT_BODY);
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(engine.auditScopeRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "test-agent", interface: "rest" }),
      "POST /api/v1/certificates/import",
      "secret",
    );
    expect(certManager.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("defaults auto_renew to false and renew_before_days to 30 when omitted", async () => {
    await post("/api/v1/certificates/import", IMPORT_BODY);
    expect(certManager.importCertificate).toHaveBeenCalledWith(
      "my-cert",
      expect.objectContaining({ autoRenew: false, renewBeforeDays: 30 }),
    );
  });
});

// The wire `subject` is the bare common name: the manager prefixes `CN=`
// itself when it stores the CSR's subject, so a `CN=`-carrying request models
// a certificate that would be stored as `CN=CN=example.com`.
const CSR_BODY = {
  name: "my-csr",
  subject: "example.com",
};

describe("POST /api/v1/certificates/csr", () => {
  it("returns 201 with the handle and csr_pem", async () => {
    const res = await post("/api/v1/certificates/csr", CSR_BODY);
    expect(res.status).toBe(201);
    const body = (await res.json()) as DataBody;
    expect(body.data).toEqual({ handle: "secret://my-csr", csr_pem: CSR_PEM });
  });

  it("maps subject/bits/curve onto commonName/modulusLength/namedCurve", async () => {
    await post("/api/v1/certificates/csr", {
      name: "my-csr",
      subject: "example.com",
      sans: ["www.example.com"],
      algorithm: "rsa",
      bits: 4096,
      project: "myproj",
    });

    expect(certManager.generateCsr).toHaveBeenCalledWith("my-csr", {
      commonName: "example.com",
      sans: ["www.example.com"],
      algorithm: "rsa",
      modulusLength: 4096,
      namedCurve: undefined,
      project: "myproj",
      caller: EXPECTED_CALLER,
    });
  });

  it("maps a curve for the ec algorithm", async () => {
    await post("/api/v1/certificates/csr", {
      name: "my-csr",
      subject: "example.com",
      algorithm: "ec",
      curve: "P-384",
    });

    expect(certManager.generateCsr).toHaveBeenCalledWith(
      "my-csr",
      expect.objectContaining({ namedCurve: "P-384", modulusLength: undefined }),
    );
  });

  it("a request without an algorithm passes none on", async () => {
    await post("/api/v1/certificates/csr", {
      name: "my-csr",
      subject: "example.com",
      curve: "P-256",
    });

    expect(certManager.generateCsr).toHaveBeenCalledTimes(1);
    expect(certManager.generateCsr.mock.calls[0]?.[1]).toMatchObject({
      algorithm: undefined,
      namedCurve: "P-256",
    });
  });

  it("parameter_set reaches the manager as parameterSet", async () => {
    await post("/api/v1/certificates/csr", {
      name: "my-csr",
      subject: "example.com",
      algorithm: "ml-dsa",
      parameter_set: 87,
    });

    expect(certManager.generateCsr).toHaveBeenCalledWith("my-csr", {
      commonName: "example.com",
      algorithm: "ml-dsa",
      parameterSet: 87,
      caller: EXPECTED_CALLER,
    });
  });

  it("names the listed sizes to a request with another one (manager untouched)", async () => {
    const res = await post("/api/v1/certificates/csr", {
      ...CSR_BODY,
      algorithm: "rsa",
      bits: 1024,
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({
      error: ErrorCode.SCHEMA_VALIDATION_ERROR,
      message: "bits: must be one of 2048, 3072, 4096",
    });
    expect(certManager.generateCsr).toHaveBeenCalledTimes(0);
  });

  it("rejects bits paired without algorithm rsa (manager untouched)", async () => {
    const res = await post("/api/v1/certificates/csr", {
      name: "my-csr",
      subject: "example.com",
      bits: 2048,
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(certManager.generateCsr).toHaveBeenCalledTimes(0);
  });

  it("rejects a token without the create scope (403, manager untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read", "rotate"] });
    const res = await post("/api/v1/certificates/csr", CSR_BODY);
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(certManager.generateCsr).toHaveBeenCalledTimes(0);
  });

  it("rejects a name outside the token's secret-name patterns (403, audited, manager untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, secrets: ["db-*"] });
    const res = await post("/api/v1/certificates/csr", CSR_BODY);
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(engine.auditScopeRefusal).toHaveBeenCalledWith(
      expect.objectContaining({ principal_id: "test-agent", interface: "rest" }),
      "POST /api/v1/certificates/csr",
      "secret",
    );
    expect(certManager.generateCsr).toHaveBeenCalledTimes(0);
  });
});

describe("POST /api/v1/certificates/:handle/renew", () => {
  it("returns 200 with the certificate status", async () => {
    const res = await post("/api/v1/certificates/my-cert/renew", {});
    expect(res.status).toBe(200);
    const body = (await res.json()) as DataBody;
    expect(body.data).toEqual(CERT_STATUS);
    expect(certManager.renewCertificate).toHaveBeenCalledWith("secret-uuid-1", {
      caller: EXPECTED_CALLER,
      handle: "secret://my-cert",
    });
  });

  it("probes the handle as cert.renew, not secret.read", async () => {
    await post("/api/v1/certificates/my-cert/renew", {});
    expect(engine.resolveSecretId).toHaveBeenCalledWith(
      "secret://my-cert",
      EXPECTED_CALLER,
      AuditEventType.CERT_RENEW,
    );
  });

  it("charges the per-secret rate limiter on the handle, before resolution", async () => {
    const checkSecret = vi.spyOn(limiter, "checkSecret");
    await post("/api/v1/certificates/my-cert/renew", {});
    expect(checkSecret).toHaveBeenCalledWith("secret://my-cert");
    expect(checkSecret.mock.invocationCallOrder[0]).toBeLessThan(
      engine.resolveSecretId.mock.invocationCallOrder[0] as number,
    );
  });

  it("requires the rotate scope (403, manager untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read", "create"] });
    const res = await post("/api/v1/certificates/my-cert/renew", {});
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(certManager.renewCertificate).toHaveBeenCalledTimes(0);
  });

  it("a bodyless POST renews (the route reads no body)", async () => {
    const res = await app.request("/api/v1/certificates/my-cert/renew", {
      method: "POST",
      headers: AUTH,
    });
    expect(res.status).toBe(200);
    expect(certManager.renewCertificate).toHaveBeenCalledWith("secret-uuid-1", {
      caller: EXPECTED_CALLER,
      handle: "secret://my-cert",
    });
  });

  it("a body carrying http_port is ignored — the port is a CLI affordance", async () => {
    const res = await post("/api/v1/certificates/my-cert/renew", {
      http_port: 8080,
    });
    expect(res.status).toBe(200);
    expect(certManager.renewCertificate).toHaveBeenCalledWith("secret-uuid-1", {
      caller: EXPECTED_CALLER,
      handle: "secret://my-cert",
    });
  });
});

describe("GET /api/v1/certificates/:handle/status", () => {
  it("returns the certificate status for the resolved secret id", async () => {
    const res = await app.request("/api/v1/certificates/my-cert/status", { headers: AUTH });
    expect(res.status).toBe(200);
    const body = (await res.json()) as DataBody;
    expect(body.data).toEqual(CERT_STATUS);
    expect(engine.resolveSecretId).toHaveBeenCalledWith("secret://my-cert", EXPECTED_CALLER);
    expect(engine.getCertificateStatus).toHaveBeenCalledWith(
      "secret-uuid-1",
      EXPECTED_CALLER,
      "secret://my-cert",
    );
  });

  it("charges the per-secret rate limiter on the handle, before resolution", async () => {
    const checkSecret = vi.spyOn(limiter, "checkSecret");
    await app.request("/api/v1/certificates/my-cert/status", { headers: AUTH });
    expect(checkSecret).toHaveBeenCalledWith("secret://my-cert");
    expect(checkSecret.mock.invocationCallOrder[0]).toBeLessThan(
      engine.resolveSecretId.mock.invocationCallOrder[0] as number,
    );
  });

  it("requires the read scope (403, engine untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["create"] });
    const res = await app.request("/api/v1/certificates/my-cert/status", { headers: AUTH });
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(engine.getCertificateStatus).toHaveBeenCalledTimes(0);
  });

  it("resolves a project-qualified handle", async () => {
    await app.request("/api/v1/certificates/myproj%2Fmy-cert/status", { headers: AUTH });
    expect(engine.resolveSecretId).toHaveBeenCalledWith("secret://myproj/my-cert", EXPECTED_CALLER);
  });
});

// The attach step of a `cert csr` secret —
// the issued certificate (and its chain) handed to the engine's
// updateCertificate; every refusal is the engine's own, mapped by the handler.
const CHAIN_PEM = "-----BEGIN CERTIFICATE-----\nMIIFakeChain\n-----END CERTIFICATE-----\n";
const ATTACH_PATH = "/api/v1/certificates/my-cert/attach";
const ATTACH_BODY = { certificate_pem: CERTIFICATE_PEM, chain_pem: CHAIN_PEM };

describe("POST /api/v1/certificates/:handle/attach", () => {
  it("hands the certificate and chain to updateCertificate and answers 200 with the status", async () => {
    const res = await post(ATTACH_PATH, ATTACH_BODY);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ data: CERT_STATUS });
    expect(engine.updateCertificate).toHaveBeenCalledTimes(1);
    expect(engine.updateCertificate).toHaveBeenCalledWith(
      "secret-uuid-1",
      CERTIFICATE_PEM,
      CHAIN_PEM,
      { renewed: false, handle: "secret://my-cert" },
      EXPECTED_CALLER,
    );
    expect(engine.getCertificateStatus).toHaveBeenCalledTimes(0);
  });

  it("takes a certificate_pem of 262144 bytes, and refuses one of a byte more SCHEMA_VALIDATION_ERROR in words that name the limit alone (engine untouched)", async () => {
    const atCap = CERTIFICATE_PEM.padEnd(MAX_PEM_TEXT_BYTES);

    const res = await post(ATTACH_PATH, { ...ATTACH_BODY, certificate_pem: `${atCap} ` });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: ErrorCode.SCHEMA_VALIDATION_ERROR,
      message: "certificate_pem: Too big: expected string to have <=262144 characters",
    });
    expect(engine.updateCertificate).toHaveBeenCalledTimes(0);

    const taken = await post(ATTACH_PATH, { ...ATTACH_BODY, certificate_pem: atCap });
    expect(taken.status).toBe(200);
  });

  it("forwards an omitted chain_pem as undefined, so the stored chain is kept", async () => {
    const res = await post(ATTACH_PATH, { certificate_pem: CERTIFICATE_PEM });
    expect(res.status).toBe(200);
    expect(engine.updateCertificate).toHaveBeenCalledWith(
      "secret-uuid-1",
      CERTIFICATE_PEM,
      undefined,
      { renewed: false, handle: "secret://my-cert" },
      EXPECTED_CALLER,
    );
  });

  it("probes the handle as cert.issue, the event the attach writes", async () => {
    await post(ATTACH_PATH, ATTACH_BODY);
    expect(engine.resolveSecretId).toHaveBeenCalledWith(
      "secret://my-cert",
      EXPECTED_CALLER,
      AuditEventType.CERT_ISSUE,
    );
  });

  it("charges the per-secret rate limiter on the handle, before resolution", async () => {
    const checkSecret = vi.spyOn(limiter, "checkSecret");
    await post(ATTACH_PATH, ATTACH_BODY);
    expect(checkSecret).toHaveBeenCalledWith("secret://my-cert");
    expect(checkSecret.mock.invocationCallOrder[0]).toBeLessThan(
      engine.resolveSecretId.mock.invocationCallOrder[0] as number,
    );
  });

  it("refuses a schema-invalid body before the limiter and the probe (400, no probe row)", async () => {
    const checkSecret = vi.spyOn(limiter, "checkSecret");
    const res = await post(ATTACH_PATH, { chain_pem: CHAIN_PEM });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(checkSecret).toHaveBeenCalledTimes(0);
    expect(engine.resolveSecretId).toHaveBeenCalledTimes(0);
    expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
  });

  it("requires the rotate scope (403, engine untouched)", async () => {
    engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read", "create"] });
    const res = await post(ATTACH_PATH, ATTACH_BODY);
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    expect(engine.resolveSecretId).toHaveBeenCalledTimes(0);
    expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
  });

  it("maps an unknown handle to 404 SECRET_NOT_FOUND (the engine's update untouched)", async () => {
    engine.resolveSecretId.mockRejectedValueOnce(VaultError.secretNotFound("secret://my-cert"));
    const res = await post(ATTACH_PATH, ATTACH_BODY);
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({
      error: ErrorCode.SECRET_NOT_FOUND,
      message: "Secret not found: secret://my-cert",
    });
    expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
  });

  it.each([
    [
      ErrorCode.CERT_INVALID,
      400,
      VaultError.certInvalid("certificate PEM is not parseable"),
      "Certificate invalid: certificate PEM is not parseable",
    ],
    [
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      400,
      VaultError.certPrivateKeyMismatch(),
      "Private key does not match certificate",
    ],
    [
      ErrorCode.CERT_NOT_CONFIGURED,
      400,
      VaultError.certNotConfigured(),
      "Certificate not configured for secret",
    ],
    [ErrorCode.SECRET_REVOKED, 410, VaultError.secretRevoked(), "Secret revoked"],
  ])("maps the engine's %s refusal to %i", async (code, status, refusal, message) => {
    engine.updateCertificate.mockRejectedValueOnce(refusal);
    const res = await post(ATTACH_PATH, ATTACH_BODY);
    expect(res.status).toBe(status);
    expect(await res.json()).toEqual({ error: code, message });
  });

  it.each([
    [
      "a body missing certificate_pem",
      { chain_pem: CHAIN_PEM },
      "certificate_pem: Invalid input: expected string, received undefined",
    ],
    [
      "a non-PEM certificate_pem",
      { certificate_pem: "not-pem" },
      "certificate_pem: Value must be PEM-encoded",
    ],
    [
      "a private_key_pem beside it (the strict body)",
      { certificate_pem: CERTIFICATE_PEM, private_key_pem: PRIVATE_KEY_PEM },
      '<root>: Unrecognized key: "private_key_pem"',
    ],
  ])(
    "refuses %s with 400 SCHEMA_VALIDATION_ERROR (the engine's update untouched)",
    async (_kind, body, message) => {
      const res = await post(ATTACH_PATH, body);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: ErrorCode.SCHEMA_VALIDATION_ERROR, message });
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    },
  );
});

describe("POST /api/v1/certificates/:handle/attach against a real engine", () => {
  silenceAuditLines();

  let dir: string;
  let vault: VaultEngine;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-rest-attach-"));
    vault = new VaultEngine({
      dbPath: join(dir, "test.vault.db"),
      sessionPath: join(dir, "session.json"),
    });
    await vault.initVault("password");
  });

  afterEach(async () => {
    try {
      await vault.destroy();
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("the engine derives on the stand-in", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it.each([
    { held: ["rotate"] as const },
    { held: ["rotate", "list"] as const },
    { held: ["rotate", "read"] as const },
  ])(
    "answers 200 with the status it stored to a holder of $held, with the write's row and none of a status read",
    async ({ held }) => {
      const { secretId } = await vault.importCertificate("web", coreCert("rsa-key.pem"), {
        csrPem: coreCert("rsa-request.pem"),
        subject: "CN=pending.example.com",
      });
      vault.registerAgent({ name: "rotator" });
      vault.grantPolicy(
        {
          secretId,
          principalType: "agent",
          principalId: "rotator",
          permissions: [...held],
        },
        "test-admin",
      );
      const token = vault.createToken("rotator", ["rotate"]);
      const served = createApp(vault, { oauthManager: {} as never, certManager: {} as never });

      const res = await served.request("/api/v1/certificates/web/attach", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          host: "localhost",
        },
        body: JSON.stringify({ certificate_pem: coreCert("rsa-cert.pem") }),
      });

      expect(res.status).toBe(200);
      const answered = ((await res.json()) as DataBody).data;
      expect(
        vault
          .queryAudit({ secretId })
          .filter((row) => row.principal_id === "rotator")
          .map((row) => [row.event_type, row.success]),
      ).toEqual([[AuditEventType.CERT_ISSUE, true]]);
      expect(answered).toEqual(vault.getCertificateStatus(secretId));
      expect((answered as CertificateStatus).subject).toBe("CN=fixture.example.com");
    },
  );

  it("answers 400 INVALID_INPUT for the Harpoc CA's secret to a holder of rotate and read, its stored chain as before", async () => {
    const hosts = ["127.0.0.1"];
    const ca = createCa({ permittedHosts: hosts, validityDays: 30 });
    await vault.createProxyCa({
      certPem: ca.certPem,
      keyPem: ca.keyPem,
      rootPem: ca.rootPem,
      hosts,
    });
    const secretId = await vault.resolveSecretId(PROXY_CA_HANDLE);
    vault.registerAgent({ name: "rotator" });
    vault.grantPolicy(
      {
        secretId,
        principalType: "agent",
        principalId: "rotator",
        permissions: ["rotate", "read"],
      },
      "test-admin",
    );
    const token = vault.createToken("rotator", ["rotate", "read"]);
    const served = createApp(vault, { oauthManager: {} as never, certManager: {} as never });

    const res = await served.request("/api/v1/certificates/harpoc-ca/attach", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        host: "localhost",
      },
      body: JSON.stringify({ certificate_pem: ca.certPem, chain_pem: ca.certPem }),
    });

    expect([res.status, await res.json()]).toEqual([
      400,
      {
        error: ErrorCode.INVALID_INPUT,
        message:
          "The Harpoc CA (secret://harpoc-ca) takes no certificate update; harpoc proxy ca init --force replaces the CA",
      },
    ]);
    expect(vault.getCertificatePem(secretId).chainPem).toBe(ca.rootPem);
  });
});

describe("an import and a status against a real engine, of a key no certificate path can name", () => {
  silenceAuditLines();

  let dir: string;
  let vault: VaultEngine;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-rest-import-"));
    vault = new VaultEngine({
      dbPath: join(dir, "test.vault.db"),
      sessionPath: join(dir, "session.json"),
    });
    await vault.initVault("password");
  });

  afterEach(async () => {
    try {
      await vault.destroy();
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("answers 400 CERT_INVALID for a key whose scalar is longer than its curve, nothing stored, and takes the next one", async () => {
    vault.registerAgent({ name: "importer" });
    const token = vault.createToken("importer", ["create"]);
    const served = createApp(vault, { oauthManager: {} as never });
    const importOf = (name: string, privateKeyPem: string): Response | Promise<Response> =>
      served.request("/api/v1/certificates/import", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          host: "localhost",
        },
        body: JSON.stringify({
          name,
          private_key_pem: privateKeyPem,
          certificate_pem: coreCert("p384-cert.pem"),
        }),
      });

    const res = await importOf("long", longScalarKey(coreCert("p384-key.pem")));

    expect([res.status, await res.json()]).toEqual([
      400,
      {
        error: ErrorCode.CERT_INVALID,
        message: "Certificate invalid: private key PEM is not parseable",
      },
    ]);
    expect(vault.listSecrets()).toEqual([]);
    expect(
      vault
        .queryAudit({ eventType: AuditEventType.CERT_ISSUE })
        .map(({ success, principal_id, detail }) => [success, principal_id, detail?.error]),
    ).toEqual([[false, "importer", ErrorCode.CERT_INVALID]]);
    expect((await importOf("sound", coreCert("p384-key.pem"))).status).toBe(201);
  });

  it("GET :handle/status answers 200 without a label for a stored certificate whose key names the point at infinity, node asked for no details of it", async () => {
    const { secretId } = await vault.importCertificate("odd", coreCert("p384-key.pem"), {
      certificatePem: coreCert("p384-cert.pem"),
    });
    const own = createPublicKey(coreCert("p384-key.pem")).export({ type: "spki", format: "der" });
    storeDbOf<{ prepare(sql: string): { run(...values: string[]): unknown } }>(vault)
      .prepare("UPDATE certificates SET certificate_pem = ? WHERE secret_id = ?")
      .run(overPublicKey(coreCert("p384-cert.pem"), atInfinity(own)), secretId);
    vault.registerAgent({ name: "reader" });
    vault.grantPolicy(
      { secretId, principalType: "agent", principalId: "reader", permissions: ["read"] },
      "test-admin",
    );
    const token = vault.createToken("reader", ["read"]);
    const served = createApp(vault, { oauthManager: {} as never });
    const details = watchKeyDetails();

    try {
      const res = await served.request("/api/v1/certificates/odd/status", {
        headers: { authorization: `Bearer ${token}`, host: "localhost" },
      });

      expect([res.status, await res.json()]).toMatchObject([
        200,
        { data: { subject: "CN=fixture.example.com", key_algorithm: null, key_class: null } },
      ]);
      expect(details).toHaveBeenCalledTimes(0);
    } finally {
      details.mockRestore();
    }
  });
});

describe("createApp certificate wiring", () => {
  silenceAuditLines();

  const WIRED_JSON_HEADERS = { ...JSON_HEADERS, host: "localhost" };

  it("mounts the routes and serves the injected manager from context", async () => {
    const appEngine = createMockEngine();
    const injected = createMockCertManager();
    const wired = createApp(appEngine as never, {
      oauthManager: {} as never,
      certManager: injected as never,
    });

    const res = await wired.request("/api/v1/certificates/import", {
      method: "POST",
      headers: WIRED_JSON_HEADERS,
      body: JSON.stringify(IMPORT_BODY),
    });
    expect(res.status).toBe(201);
    expect(injected.importCertificate).toHaveBeenCalledTimes(1);
  });

  it("requires auth on the mounted certificate routes", async () => {
    const appEngine = createMockEngine();
    const injected = createMockCertManager();
    const wired = createApp(appEngine as never, {
      oauthManager: {} as never,
      certManager: injected as never,
    });

    const status = await wired.request("/api/v1/certificates/my-cert/status", {
      headers: { host: "localhost" },
    });
    expect(status.status).toBe(401);
    expect(((await status.json()) as { error: string }).error).toBe(ErrorCode.INVALID_TOKEN);

    // The `/*` middleware pattern must cover the single-segment import/csr
    // paths too — an unguarded route would read an unset `token` from context.
    const imported = await wired.request("/api/v1/certificates/import", {
      method: "POST",
      headers: { host: "localhost", "content-type": "application/json" },
      body: JSON.stringify(IMPORT_BODY),
    });
    expect(imported.status).toBe(401);
    expect(((await imported.json()) as { error: string }).error).toBe(ErrorCode.INVALID_TOKEN);
    expect(injected.importCertificate).toHaveBeenCalledTimes(0);
  });

  it("constructs its own certificate manager when none is injected", async () => {
    const appEngine = createMockEngine();
    const wired = createApp(appEngine as never);

    const res = await wired.request("/api/v1/certificates/import", {
      method: "POST",
      headers: WIRED_JSON_HEADERS,
      body: JSON.stringify(IMPORT_BODY),
    });

    // The default manager's first engine call. An unset context var would throw
    // a TypeError and answer 500 INTERNAL_ERROR instead of the stub's own code.
    expect(appEngine.importCertificate).toHaveBeenCalled();
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe(ErrorCode.INVALID_INPUT);
  });
});
