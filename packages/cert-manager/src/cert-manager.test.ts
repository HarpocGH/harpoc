import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import type { Mock } from "vitest";
import { ErrorCode, MAX_PEM_TEXT_BYTES, VaultError } from "@harpoc/shared";
import type { CallerContext, CertificateStatus } from "@harpoc/shared";
import { vaultFetch } from "@harpoc/core";
import {
  LETS_ENCRYPT_PRODUCTION as PRODUCTION,
  LETS_ENCRYPT_STAGING as STAGING,
} from "./acme/directory.js";
import { AcmeProblemError } from "./acme/acme-client.js";
import { CertManager } from "./cert-manager.js";
import type { AccountKeyChoice, CertificateEngine, RekeyOptions } from "./cert-manager.js";
import { generateCertKeyPair } from "./key-pair.js";
import type { KeyPairOptions } from "./key-pair.js";
import { parseCertificate } from "./pem-parser.js";
import { RenewalScheduler } from "./renewal-scheduler.js";
import {
  expectAbsent,
  expectVaultError,
  longScalarKey,
  rsaKeyThatCannotSign,
} from "@harpoc/test-utils";

interface ScriptedChallenge {
  type: string;
  url: string;
  token?: string;
}

interface ScriptedAuthorization {
  domain: string;
  status: string;
  challenges: ScriptedChallenge[];
}

interface SolverStart {
  token: string;
  keyAuthorization: string;
  port: number;
}

interface AcmeStub {
  directoryUrl: string;
  accountKeyPem: string;
  fetchImpl: typeof fetch | undefined;
  accountUrl: string | null;
  ensureAccount: Mock;
  newOrder: Mock;
  getAuthorization: Mock;
  respondChallenge: Mock;
  finalize: Mock;
  pollOrder: Mock;
  downloadCertificate: Mock;
  keyAuthorization: Mock;
}

const scenario = vi.hoisted(() => ({
  instances: [] as AcmeStub[],
  /** Has the manager build the client itself in the stub's place, for a row on what the client reads. */
  realClient: false,
  accountUrl: "",
  accountErrors: [] as unknown[],
  orderError: null as unknown,
  order: { orderUrl: "", authorizationUrls: [] as string[], finalizeUrl: "" },
  authorizations: {} as Record<string, ScriptedAuthorization>,
  respondChallengeError: null as unknown,
  orderStatus: { status: "valid" } as { status: string; certificateUrl?: string },
  chainPem: "",
  solverStarts: [] as SolverStart[],
  solverStops: 0,
  sequence: [] as string[],
}));

vi.mock("./acme/acme-client.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./acme/acme-client.js")>();
  class AcmeClient {
    accountUrl: string | null = null;
    directoryUrl: string;
    accountKeyPem: string;
    fetchImpl: typeof fetch | undefined;
    ensureAccount: Mock;
    newOrder: Mock;
    getAuthorization: Mock;
    respondChallenge: Mock;
    finalize: Mock;
    pollOrder: Mock;
    downloadCertificate: Mock;
    keyAuthorization: Mock;

    constructor(options: {
      directoryUrl: string;
      accountKeyPem: string;
      fetchImpl?: typeof fetch;
    }) {
      this.directoryUrl = options.directoryUrl;
      this.accountKeyPem = options.accountKeyPem;
      this.fetchImpl = options.fetchImpl;
      this.ensureAccount = vi.fn(async () => {
        const refusal = scenario.accountErrors.shift();
        if (refusal !== undefined) throw refusal;
        this.accountUrl = scenario.accountUrl;
        return scenario.accountUrl;
      });
      this.newOrder = vi.fn(async () => {
        if (scenario.orderError !== null) throw scenario.orderError;
        return scenario.order;
      });
      this.getAuthorization = vi.fn(async (url: string) => {
        const authorization = scenario.authorizations[url];
        if (authorization === undefined) throw new Error(`unscripted authorization ${url}`);
        return authorization;
      });
      this.respondChallenge = vi.fn(async () => {
        scenario.sequence.push("respond");
        if (scenario.respondChallengeError !== null) throw scenario.respondChallengeError;
      });
      this.finalize = vi.fn(async () => undefined);
      this.pollOrder = vi.fn(async () => scenario.orderStatus);
      this.downloadCertificate = vi.fn(async () => scenario.chainPem);
      this.keyAuthorization = vi.fn((token: string) => `${token}.thumbprint`);
      if (scenario.realClient) return new actual.AcmeClient(options) as unknown as AcmeClient;
      scenario.instances.push(this);
    }
  }
  return { AcmeClient, AcmeProblemError: actual.AcmeProblemError };
});

/** Each call answers a `fetch` of its own, as the factory does. */
vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, vaultFetch: vi.fn(() => vi.fn()) };
});

vi.mock("./acme/challenge-solver.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./acme/challenge-solver.js")>();
  class Http01Solver {
    async start(token: string, keyAuthorization: string, port: number): Promise<number> {
      scenario.solverStarts.push({ token, keyAuthorization, port });
      scenario.sequence.push("start");
      return port;
    }
    async stop(): Promise<void> {
      scenario.solverStops += 1;
      scenario.sequence.push("stop");
    }
  }
  return { ...actual, Http01Solver };
});

vi.mock("./key-pair.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./key-pair.js")>();
  return { generateCertKeyPair: vi.fn(actual.generateCertKeyPair) };
});

vi.mock("./pem-parser.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./pem-parser.js")>();
  return { ...actual, parseCertificate: vi.fn(actual.parseCertificate) };
});

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");

const LEAF = fx("rsa-cert.pem").trim();
const INTERMEDIATE = fx("expired-cert.pem").trim();
const RENEWED_LEAF = fx("rsa-cert-renewed.pem").trim();
const BUNDLE = `${LEAF}\n${INTERMEDIATE}\n`;
const RENEWED_BUNDLE = `${RENEWED_LEAF}\n${INTERMEDIATE}\n`;
const KEY = fx("rsa-key.pem");
const EC_KEY = fx("ec-key.pem");
const CSR_PEM = fx("csr-fixture.pem");
const EMPTY_REQUEST = "-----BEGIN CERTIFICATE REQUEST-----\n-----END CERTIFICATE REQUEST-----\n";

const ACCOUNT_URL = "https://acme-v02.api.letsencrypt.org/acme/acct/1";
/** What Let's Encrypt's directory answers, as far as an order reads it. */
const ACME_DIRECTORY = Object.fromEntries(
  ["newNonce", "newAccount", "newOrder", "revokeCert", "keyChange"].map((name) => [
    name,
    `https://acme-v02.api.letsencrypt.org/acme/${name}`,
  ]),
);
const STAGING_ACCOUNT_URL = "https://acme-staging-v02.api.letsencrypt.org/acme/acct/1";
const ORDER_URL = "https://acme-v02.api.letsencrypt.org/acme/order/1";
const FINALIZE_URL = "https://acme-v02.api.letsencrypt.org/acme/finalize/1";
const CERTIFICATE_URL = "https://acme-v02.api.letsencrypt.org/acme/cert/1";
const AUTHZ_URL = "https://acme-v02.api.letsencrypt.org/acme/authz/1";

const SECRET_ID = "cert-secret-id";
const HANDLE = "secret://web-cert";
const STATUS: CertificateStatus = {
  secret_id: SECRET_ID,
  subject: "CN=fixture.example.com",
  issuer: "CN=fixture.example.com",
  not_before: 1_700_000_000_000,
  not_after: 1_800_000_000_000,
  auto_renew: true,
  renewal_status: "ok",
  key_algorithm: "RSA 2048",
  key_class: "flagged",
};

const CALLER: CallerContext = {
  principal_type: "agent",
  principal_id: "agent-1",
  interface: "cli",
};

const BAD_SIGNATURE_ALGORITHM = "urn:ietf:params:acme:error:badSignatureAlgorithm";
const BAD_PUBLIC_KEY = "urn:ietf:params:acme:error:badPublicKey";

const acmeFailed = expect.objectContaining({ code: ErrorCode.CERT_ACME_FAILED });
const csrFailed = expect.objectContaining({ code: ErrorCode.CERT_CSR_FAILED });
const certInvalid = expect.objectContaining({ code: ErrorCode.CERT_INVALID });

const MARKER = "zq-foreign-text-marker";
const ASKED_DOMAIN = "good.example";
const FOREIGN_DOMAIN = "evil.example";
const SERVER_SPELLING = "GOOD.EXAMPLE";
const KELVIN_ASKED = "work.example";
const KELVIN_SPELLING = "worK.example";
const MARKER_ACCOUNT_ORIGIN = `https://${MARKER}.example`;
const NO_DIRECTORY_FOR_ACCOUNT =
  "ACME operation failed: no ACME directory is known for the stored account's origin — set CertManagerOptions.directoryUrl";
const NOT_ASKED_FOR =
  "ACME operation failed: the server answered an authorization for a domain that was not asked for";
const TOKEN_MISSING = "ACME operation failed: challenge response is missing the token member";

const KEY_MARKER = "MARKER-6b1f0e9a3c5d2874";
const MARKED_KEY_PEM = `-----BEGIN PRIVATE KEY-----\n${KEY_MARKER}\n-----END PRIVATE KEY-----\n`;

/** The refusal's message, its string form and its details all omit the marked key. */
function expectNoKeyMarker(err: unknown): void {
  expect(err).toBeInstanceOf(VaultError);
  const error = err as VaultError;
  expectAbsent(error.message, KEY_MARKER, "the message");
  expectAbsent(String(error), KEY_MARKER, "String(error)");
  expectAbsent(JSON.stringify(error.details ?? {}), KEY_MARKER, "the details");
}

function httpAuthorization(domain: string, status = "pending"): ScriptedAuthorization {
  return {
    domain,
    status,
    challenges: [
      {
        type: "dns-01",
        url: `https://acme-v02.api.letsencrypt.org/c/${domain}/dns`,
        token: `t-dns-${domain}`,
      },
      {
        type: "http-01",
        url: `https://acme-v02.api.letsencrypt.org/c/${domain}/http`,
        token: `t-http-${domain}`,
      },
    ],
  };
}

function dnsOnlyAuthorization(domain: string, status = "pending"): ScriptedAuthorization {
  return {
    domain,
    status,
    challenges: [
      {
        type: "dns-01",
        url: `https://acme-v02.api.letsencrypt.org/c/${domain}/dns`,
        token: `t-dns-${domain}`,
      },
    ],
  };
}

function httpOnlyAuthorization(domain: string): ScriptedAuthorization {
  return {
    domain,
    status: "pending",
    challenges: [
      {
        type: "http-01",
        url: `https://acme-v02.api.letsencrypt.org/c/${domain}/http`,
        token: `t-http-${domain}`,
      },
    ],
  };
}

function withToken(
  authorization: ScriptedAuthorization,
  sent: { token?: string },
  type?: string,
): ScriptedAuthorization {
  return {
    ...authorization,
    challenges: authorization.challenges.map((challenge) =>
      type === undefined || challenge.type === type
        ? { type: challenge.type, url: challenge.url, ...sent }
        : challenge,
    ),
  };
}

function besidePersist(authorization: ScriptedAuthorization): ScriptedAuthorization {
  const persist = {
    type: "dns-persist-01",
    url: `https://acme-v02.api.letsencrypt.org/c/${authorization.domain}/persist`,
  };
  return { ...authorization, challenges: [persist, ...authorization.challenges] };
}

interface ImportOptions {
  certificatePem?: string;
  chainPem?: string;
  csrPem?: string;
  subject?: string;
  autoRenew?: boolean;
  renewBeforeDays?: number;
  acmeIssued?: boolean;
  acmeAccountJson?: string;
  pqKeyExchange?: boolean;
}

interface Rekey {
  privateKeyPem: string;
  csrPem: string;
  acmeAccountJson: string;
}

interface CertificateMaterial {
  certificatePem: string | null;
  chainPem: string | null;
  csrPem: string | null;
  pqKeyExchange: boolean;
}

function makeEngine() {
  return {
    importCertificate: vi.fn<
      (
        name: string,
        privateKeyPem: string,
        opts?: ImportOptions,
        project?: string,
        caller?: CallerContext,
      ) => Promise<{ handle: string; secretId: string }>
    >(async () => ({ handle: HANDLE, secretId: SECRET_ID })),
    updateCertificate: vi.fn<
      (
        secretId: string,
        certificatePem: string,
        chainPem?: string,
        opts?: { renewed?: boolean; handle?: string; rekey?: Rekey },
        caller?: CallerContext,
      ) => Promise<CertificateStatus>
    >(async () => STATUS),
    assertCertificateImportable: vi.fn<
      (
        options: { name: string; project?: string; renewBeforeDays?: number },
        caller?: CallerContext,
      ) => Promise<void>
    >(async () => undefined),
    assertCertificateUpdatable: vi.fn<
      (
        secretId: string,
        options: { rekey?: boolean },
        caller?: CallerContext,
        handle?: string,
      ) => Promise<void>
    >(async () => undefined),
    auditCertificateFailure: vi.fn<CertificateEngine["auditCertificateFailure"]>(() => undefined),
    getCertificatePem: vi.fn<
      (secretId: string, caller?: CallerContext, handle?: string) => CertificateMaterial
    >(() => ({ certificatePem: null, chainPem: null, csrPem: null, pqKeyExchange: false })),
    getCertificateStatus: vi.fn<
      (secretId: string, caller?: CallerContext, handle?: string) => CertificateStatus
    >(() => STATUS),
    getAcmeAccount: vi.fn<
      (secretId: string, caller?: CallerContext, handle?: string) => Promise<string | null>
    >(async () => null),
  };
}

type EngineMock = ReturnType<typeof makeEngine>;

/** Every engine method called, each once per call, in the order of the calls. */
function callsOf(engine: EngineMock): string[] {
  return Object.entries(engine)
    .flatMap(([name, { mock }]) => mock.invocationCallOrder.map((at) => ({ name, at })))
    .sort((a, b) => a.at - b.at)
    .map(({ name }) => name);
}

function managerFor(engine: EngineMock, options?: ConstructorParameters<typeof CertManager>[1]) {
  return new CertManager(engine as unknown as CertificateEngine, options);
}

function issued(): AcmeStub {
  const [instance] = scenario.instances;
  if (instance === undefined) throw new Error("no AcmeClient was constructed");
  return instance;
}

function storedAccount(engine: EngineMock): { privateKeyPem: string; accountUrl: string } {
  const opts = engine.importCertificate.mock.calls[0]?.[2];
  if (opts?.acmeAccountJson === undefined) throw new Error("the import carried no ACME account");
  return JSON.parse(opts.acmeAccountJson) as { privateKeyPem: string; accountUrl: string };
}

/**
 * The generateCertKeyPair arguments in call order. `issueWithAcme` generates
 * the certificate key first and the ACME account key second, so index 0 is the
 * key the certificate's options govern and index 1 the one they must never reach.
 */
function keyPairCalls(): (KeyPairOptions | undefined)[] {
  return vi.mocked(generateCertKeyPair).mock.calls.map((call) => call[0]);
}

function importOptions(engine: EngineMock): ImportOptions {
  const call = engine.importCertificate.mock.calls[0];
  if (call === undefined) throw new Error("importCertificate was not called");
  return call[2] ?? {};
}

describe("CertManager", () => {
  let engine: EngineMock;
  let manager: CertManager;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(vaultFetch).mockReset();
    scenario.instances.length = 0;
    scenario.realClient = false;
    scenario.accountUrl = ACCOUNT_URL;
    scenario.accountErrors = [];
    scenario.orderError = null;
    scenario.order = {
      orderUrl: ORDER_URL,
      authorizationUrls: [AUTHZ_URL],
      finalizeUrl: FINALIZE_URL,
    };
    scenario.authorizations = { [AUTHZ_URL]: httpAuthorization("fixture.example.com") };
    scenario.respondChallengeError = null;
    scenario.orderStatus = { status: "valid", certificateUrl: CERTIFICATE_URL };
    scenario.chainPem = BUNDLE;
    scenario.solverStarts.length = 0;
    scenario.solverStops = 0;
    scenario.sequence.length = 0;
    engine = makeEngine();
    manager = managerFor(engine);
  });

  describe("importCertificate", () => {
    it("splits a bundle and delegates leaf plus chain to the engine", async () => {
      const result = await manager.importCertificate("web", {
        privateKeyPem: KEY,
        certificatePem: BUNDLE,
      });

      expect(result).toEqual({ handle: HANDLE, secretId: SECRET_ID });
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
      expect(engine.importCertificate).toHaveBeenCalledWith(
        "web",
        KEY,
        expect.objectContaining({ certificatePem: LEAF, chainPem: INTERMEDIATE }),
        undefined,
        undefined,
      );
    });

    it("passes no chain when the bundle holds a single certificate", async () => {
      await manager.importCertificate("web", { privateKeyPem: KEY, certificatePem: LEAF });

      expect(importOptions(engine)).toMatchObject({ certificatePem: LEAF, chainPem: undefined });
    });

    it("prefers an explicitly supplied chain over the bundle's own intermediates", async () => {
      await manager.importCertificate("web", {
        privateKeyPem: KEY,
        certificatePem: BUNDLE,
        chainPem: RENEWED_LEAF,
      });

      expect(importOptions(engine)).toMatchObject({
        certificatePem: LEAF,
        chainPem: RENEWED_LEAF,
      });
    });

    it("treats an empty chain string as absent and falls back to the bundle's own chain", async () => {
      await manager.importCertificate("web", {
        privateKeyPem: KEY,
        certificatePem: BUNDLE,
        chainPem: "",
      });

      expect(importOptions(engine)).toMatchObject({
        certificatePem: LEAF,
        chainPem: INTERMEDIATE,
      });
    });

    it("forwards project, autoRenew and renewBeforeDays", async () => {
      await manager.importCertificate("web", {
        privateKeyPem: KEY,
        certificatePem: LEAF,
        project: "edge",
        autoRenew: true,
        renewBeforeDays: 14,
      });

      expect(engine.importCertificate).toHaveBeenCalledWith(
        "web",
        KEY,
        expect.objectContaining({ autoRenew: true, renewBeforeDays: 14 }),
        "edge",
        undefined,
      );
    });

    it("refuses a PEM with no certificate block before touching the engine", async () => {
      await expect(
        manager.importCertificate("web", { privateKeyPem: KEY, certificatePem: "not a pem" }),
      ).rejects.toThrow(certInvalid);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("takes a certificate text of 262144 bytes and refuses one of a byte more in words that name the limit alone, before it is split and before the engine is touched", async () => {
      const atCap = BUNDLE.padEnd(MAX_PEM_TEXT_BYTES);
      const inBytes = "é".repeat(MAX_PEM_TEXT_BYTES / 2);

      for (const certificatePem of [`${atCap} `, `${inBytes} `]) {
        const err = await expectVaultError(
          () => manager.importCertificate("web", { privateKeyPem: KEY, certificatePem }),
          ErrorCode.CERT_INVALID,
        );
        expect(err.message).toBe("Certificate invalid: certificate PEM is over 262144 bytes");
      }
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);

      await manager.importCertificate("web", { privateKeyPem: KEY, certificatePem: atCap });
      expect(importOptions(engine)).toMatchObject({ certificatePem: LEAF, chainPem: INTERMEDIATE });
    });

    it("threads the caller through to the engine for audit attribution", async () => {
      await manager.importCertificate("web", {
        privateKeyPem: KEY,
        certificatePem: LEAF,
        caller: CALLER,
      });

      expect(engine.importCertificate).toHaveBeenCalledWith(
        "web",
        KEY,
        expect.objectContaining({ certificatePem: LEAF }),
        undefined,
        CALLER,
      );
    });

    it("passes no caller on the trusted local path", async () => {
      await manager.importCertificate("web", { privateKeyPem: KEY, certificatePem: LEAF });

      expect(engine.importCertificate.mock.calls[0]?.[4]).toBeUndefined();
    });
  });

  describe("generateCsr", () => {
    it("stores the CSR with a CN subject and returns it", async () => {
      const result = await manager.generateCsr("api", { commonName: "api.example.com" });

      expect(result.csrPem).toContain("-----BEGIN CERTIFICATE REQUEST-----");
      expect(result).toMatchObject({ handle: HANDLE, secretId: SECRET_ID });
      expect(engine.importCertificate).toHaveBeenCalledWith(
        "api",
        expect.stringContaining("-----BEGIN PRIVATE KEY-----"),
        { csrPem: result.csrPem, subject: "CN=api.example.com" },
        undefined,
        undefined,
      );
    });

    it("forwards the project and the requested algorithm", async () => {
      await manager.generateCsr("api", {
        commonName: "api.example.com",
        algorithm: "ec",
        project: "edge",
      });

      expect(vi.mocked(generateCertKeyPair)).toHaveBeenCalledWith({ algorithm: "ec" });
      expect(engine.importCertificate).toHaveBeenCalledWith(
        "api",
        expect.any(String),
        expect.objectContaining({ subject: "CN=api.example.com" }),
        "edge",
        undefined,
      );
    });

    it("threads parameterSet through to the ML-DSA key pair", async () => {
      vi.mocked(generateCertKeyPair).mockReturnValueOnce({ privateKeyPem: KEY, publicKeyPem: "" });
      await manager.generateCsr("api", {
        commonName: "api.example.com",
        algorithm: "ml-dsa",
        parameterSet: 87,
      });

      expect(keyPairCalls()).toEqual([{ algorithm: "ml-dsa", parameterSet: 87 }]);
    });

    it("threads modulusLength through to the RSA key pair", async () => {
      await manager.generateCsr("api", {
        commonName: "api.example.com",
        algorithm: "rsa",
        modulusLength: 4096,
      });

      expect(vi.mocked(generateCertKeyPair)).toHaveBeenCalledWith({
        algorithm: "rsa",
        modulusLength: 4096,
      });
    });

    it("threads namedCurve through to the EC key pair", async () => {
      await manager.generateCsr("api", {
        commonName: "api.example.com",
        algorithm: "ec",
        namedCurve: "P-384",
      });

      expect(vi.mocked(generateCertKeyPair)).toHaveBeenCalledWith({
        algorithm: "ec",
        namedCurve: "P-384",
      });
    });

    it("threads the caller through to the engine for audit attribution", async () => {
      await manager.generateCsr("api", { commonName: "api.example.com", caller: CALLER });

      expect(engine.importCertificate.mock.calls[0]?.[4]).toEqual(CALLER);
    });

    it("carries the SANs into the CSR", async () => {
      const result = await manager.generateCsr("api", {
        commonName: "api.example.com",
        sans: ["api.example.com", "www.example.com"],
        algorithm: "ec",
      });

      const der = Buffer.from(
        result.csrPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""),
        "base64",
      ).toString("latin1");
      expect(der).toContain("www.example.com");
    });

    it("refuses an empty common name", async () => {
      await expect(manager.generateCsr("api", { commonName: "   " })).rejects.toThrow(csrFailed);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("refuses a common name longer than 64 characters", async () => {
      await expect(
        manager.generateCsr("api", { commonName: `${"a".repeat(61)}.example.com` }),
      ).rejects.toThrow(csrFailed);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("refuses a blank SAN entry", async () => {
      await expect(
        manager.generateCsr("api", {
          commonName: "api.example.com",
          sans: ["ok.example.com", " "],
        }),
      ).rejects.toThrow(csrFailed);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("refuses a SAN carrying an IPv6 zone id before any key is generated", async () => {
      await expect(
        manager.generateCsr("api", { commonName: "api.example.com", sans: ["fe80::1%eth0"] }),
      ).rejects.toThrow(csrFailed);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });
  });

  it("generateCsr and issueWithAcme pass no algorithm on where none is given", async () => {
    await manager.generateCsr("api", { commonName: "api.example.com" });
    expect(keyPairCalls()).toEqual([{ algorithm: undefined }]);

    vi.mocked(generateCertKeyPair).mockClear();
    await manager.issueWithAcme("web", {
      domains: ["fixture.example.com"],
      email: "ops@example.com",
    });
    expect(keyPairCalls()).toEqual([
      { algorithm: undefined },
      { algorithm: "ec", namedCurve: "P-384" },
    ]);
  });

  describe("issueWithAcme", () => {
    const issueOptions = { domains: ["fixture.example.com"], email: "ops@example.com" };

    it("issues over http-01 and stores the certificate as ACME-issued", async () => {
      const result = await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      expect(result).toEqual({
        handle: HANDLE,
        secretId: SECRET_ID,
        status: STATUS,
        accountKeyAlgorithm: "EC P-384",
      });
      expect(engine.importCertificate).toHaveBeenCalledWith(
        "web",
        expect.stringContaining("-----BEGIN PRIVATE KEY-----"),
        expect.objectContaining({
          certificatePem: LEAF,
          chainPem: INTERMEDIATE,
          csrPem: expect.stringContaining("-----BEGIN CERTIFICATE REQUEST-----"),
          acmeIssued: true,
        }),
        undefined,
        undefined,
      );
    });

    it("reads a CA's answer as it is, one over the cap of a caller's certificate text too", async () => {
      scenario.chainPem = BUNDLE.padEnd(MAX_PEM_TEXT_BYTES + 1);

      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      expect(importOptions(engine)).toMatchObject({ certificatePem: LEAF, chainPem: INTERMEDIATE });
    });

    it("threads the caller through to the engine for audit attribution", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec", caller: CALLER });

      expect(engine.importCertificate.mock.calls[0]?.[4]).toEqual(CALLER);
      // The closing status read stays on the trusted path: a caller there
      // would be a policy gate, not attribution (see issueWithAcme).
      expect(engine.getCertificateStatus).toHaveBeenCalledWith(SECRET_ID);
    });

    it("asks the engine whether the import can land, ahead of the key, the client and every other call", async () => {
      engine.assertCertificateImportable.mockImplementationOnce(async () => {
        expect(generateCertKeyPair).toHaveBeenCalledTimes(0);
        expect(scenario.instances).toHaveLength(0);
      });

      await manager.issueWithAcme("web", {
        ...issueOptions,
        algorithm: "ec",
        project: "site",
        renewBeforeDays: 14,
        caller: CALLER,
      });

      expect(engine.assertCertificateImportable.mock.calls).toEqual([
        [{ name: "web", project: "site", renewBeforeDays: 14 }, CALLER],
      ]);
      expect(callsOf(engine)).toEqual([
        "assertCertificateImportable",
        "importCertificate",
        "getCertificateStatus",
      ]);
    });

    it("passes the engine's refusal on as it came, no key made and no client built", async () => {
      const refusal = VaultError.duplicateSecret("web");
      engine.assertCertificateImportable.mockRejectedValueOnce(refusal);

      await expect(manager.issueWithAcme("web", issueOptions)).rejects.toBe(refusal);

      expect(generateCertKeyPair).toHaveBeenCalledTimes(0);
      expect(scenario.instances).toHaveLength(0);
      expect(callsOf(engine)).toEqual(["assertCertificateImportable"]);
    });

    it("attributes the stored ACME account to the issuing caller", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec", caller: CALLER });

      expect(engine.importCertificate.mock.calls[0]?.[4]).toEqual(CALLER);
      expect(storedAccount(engine).accountUrl).toBe(ACCOUNT_URL);
    });

    it("orders exactly the requested domains and finalizes with the generated CSR DER", async () => {
      await manager.issueWithAcme("web", {
        domains: ["fixture.example.com", "alt.example.com"],
        email: "ops@example.com",
        algorithm: "ec",
      });

      const client = issued();
      expect(client.newOrder).toHaveBeenCalledWith(["fixture.example.com", "alt.example.com"]);
      const csrPem = importOptions(engine).csrPem as string;
      const expected = new Uint8Array(
        Buffer.from(csrPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"),
      );
      expect(client.finalize).toHaveBeenCalledWith(FINALIZE_URL, expected);
    });

    it("stores the ACME account key and URL inside the certificate import", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      const account = storedAccount(engine);
      expect(account.accountUrl).toBe(ACCOUNT_URL);
      expect(account.privateKeyPem).toBe(issued().accountKeyPem);
      expect(importOptions(engine).acmeIssued).toBe(true);
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
    });

    it("uses a freshly generated EC account key", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "rsa" });

      expect(vi.mocked(generateCertKeyPair)).toHaveBeenCalledWith({
        algorithm: "ec",
        namedCurve: "P-384",
      });
      expect(storedAccount(engine).privateKeyPem).toContain("-----BEGIN PRIVATE KEY-----");
    });

    it("threads modulusLength through to the certificate key pair", async () => {
      await manager.issueWithAcme("web", {
        ...issueOptions,
        algorithm: "rsa",
        modulusLength: 4096,
      });

      const [certificateKey, accountKey] = keyPairCalls();
      expect(certificateKey).toEqual({ algorithm: "rsa", modulusLength: 4096 });
      // The account key is the manager's own material, not the subscriber's:
      // an operator's key-strength request must not follow it (P-384 stays).
      expect(accountKey).toEqual({ algorithm: "ec", namedCurve: "P-384" });
    });

    it("threads namedCurve through to the certificate key pair", async () => {
      await manager.issueWithAcme("web", {
        ...issueOptions,
        algorithm: "ec",
        namedCurve: "P-256",
      });

      const [certificateKey, accountKey] = keyPairCalls();
      expect(certificateKey).toEqual({ algorithm: "ec", namedCurve: "P-256" });
      expect(accountKey).toEqual({ algorithm: "ec", namedCurve: "P-384" });
    });

    it("registers the account exactly once", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      expect(issued().ensureAccount).toHaveBeenCalledTimes(1);
      expect(issued().ensureAccount).toHaveBeenCalledWith("ops@example.com");
    });

    it("targets the production directory by default", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      expect(issued().directoryUrl).toBe(PRODUCTION);
    });

    it("targets the staging directory when asked", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, staging: true, algorithm: "ec" });

      expect(issued().directoryUrl).toBe(STAGING);
    });

    it("lets a configured directory URL override the staging selection", async () => {
      const custom = "https://acme.internal.example.com/directory";
      manager = managerFor(engine, { directoryUrl: custom });

      await manager.issueWithAcme("web", { ...issueOptions, staging: true, algorithm: "ec" });

      expect(issued().directoryUrl).toBe(custom);
    });

    it("serves the challenge on the requested port and stops the solver", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, httpPort: 8080, algorithm: "ec" });

      expect(scenario.solverStarts).toEqual([
        {
          token: "t-http-fixture.example.com",
          keyAuthorization: "t-http-fixture.example.com.thumbprint",
          port: 8080,
        },
      ]);
      expect(scenario.solverStops).toBe(1);
      expect(scenario.sequence).toEqual(["start", "respond", "stop"]);
    });

    it("defaults the challenge port to 80", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      expect(scenario.solverStarts[0]?.port).toBe(80);
    });

    it("stops the solver when the challenge fails", async () => {
      scenario.respondChallengeError = VaultError.certAcmeFailed("challenge failed validation");

      await expect(
        manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" }),
      ).rejects.toThrow(acmeFailed);
      expect(scenario.solverStarts).toHaveLength(1);
      expect(scenario.solverStops).toBe(1);
      expect(scenario.sequence).toEqual(["start", "respond", "stop"]);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("solves every authorization of a multi-domain order", async () => {
      const second = "https://acme-v02.api.letsencrypt.org/acme/authz/2";
      scenario.order = {
        orderUrl: ORDER_URL,
        authorizationUrls: [AUTHZ_URL, second],
        finalizeUrl: FINALIZE_URL,
      };
      scenario.authorizations = {
        [AUTHZ_URL]: httpAuthorization("fixture.example.com"),
        [second]: httpAuthorization("alt.example.com"),
      };

      await manager.issueWithAcme("web", {
        domains: ["fixture.example.com", "alt.example.com"],
        email: "ops@example.com",
        algorithm: "ec",
      });

      expect(scenario.solverStarts.map((s) => s.token)).toEqual([
        "t-http-fixture.example.com",
        "t-http-alt.example.com",
      ]);
      expect(scenario.solverStops).toBe(2);
    });

    it("uses the dns-01 callback with the RFC 8555 TXT value and starts no HTTP solver", async () => {
      const dns01 = vi.fn(async () => {
        scenario.sequence.push("dns01");
      });

      await manager.issueWithAcme("web", { ...issueOptions, dns01, algorithm: "ec" });

      const expected = createHash("sha256")
        .update("t-dns-fixture.example.com.thumbprint")
        .digest("base64url");
      expect(dns01).toHaveBeenCalledWith("fixture.example.com", expected);
      expect(scenario.solverStarts).toHaveLength(0);
      expect(issued().respondChallenge).toHaveBeenCalledWith(
        "https://acme-v02.api.letsencrypt.org/c/fixture.example.com/dns",
      );
      expect(scenario.sequence).toEqual(["dns01", "respond"]);
    });

    it("refuses when the authorization offers no matching challenge", async () => {
      scenario.authorizations = { [AUTHZ_URL]: dnsOnlyAuthorization("fixture.example.com") };

      await expect(
        manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" }),
      ).rejects.toThrow(acmeFailed);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("treats an invalid order as a failure and stores nothing", async () => {
      scenario.orderStatus = { status: "invalid" };

      await expect(
        manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" }),
      ).rejects.toThrow(
        expect.objectContaining({
          code: ErrorCode.CERT_ACME_FAILED,
          message: expect.stringContaining("invalid"),
        }),
      );
      expect(issued().downloadCertificate).toHaveBeenCalledTimes(0);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("refuses a valid order that carries no certificate URL", async () => {
      scenario.orderStatus = { status: "valid" };

      await expect(
        manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" }),
      ).rejects.toThrow(acmeFailed);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it.each([
      { status: MARKER, word: "unknown status" },
      { status: "invalid", word: "invalid" },
    ])("an order that finishes with status $status reads $word", async ({ status, word }) => {
      scenario.orderStatus = { status };

      const err = await expectVaultError(
        () => manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" }),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(`ACME operation failed: order finished with status ${word}`);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it.each([
      { mode: "http-01", status: "pending" },
      { mode: "http-01", status: "valid" },
      { mode: "dns-01", status: "pending" },
    ])(
      "an authorization for a domain that was not asked for ends the issuance, its domain in no text — $mode, $status",
      async ({ mode, status }) => {
        scenario.authorizations = { [AUTHZ_URL]: httpAuthorization(FOREIGN_DOMAIN, status) };
        const dns01 = vi.fn(async () => undefined);

        const err = await expectVaultError(
          () =>
            manager.issueWithAcme("web", {
              domains: [ASKED_DOMAIN],
              email: "ops@example.com",
              algorithm: "ec",
              dns01: mode === "dns-01" ? dns01 : undefined,
            }),
          ErrorCode.CERT_ACME_FAILED,
        );

        expectAbsent(err.message, FOREIGN_DOMAIN);
        expect(err.message).toBe(NOT_ASKED_FOR);
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
        expect(dns01).toHaveBeenCalledTimes(0);
        expect(scenario.solverStarts).toHaveLength(0);
        expect(issued().finalize).toHaveBeenCalledTimes(0);
        expect(engine.importCertificate).toHaveBeenCalledTimes(0);
      },
    );

    it("solves an authorization that spells the asked domain in another case for the asked domain", async () => {
      scenario.authorizations = { [AUTHZ_URL]: dnsOnlyAuthorization(SERVER_SPELLING) };
      const dns01 = vi.fn(async () => undefined);

      await manager.issueWithAcme("web", {
        domains: [ASKED_DOMAIN],
        email: "ops@example.com",
        algorithm: "ec",
        dns01,
      });

      expect(dns01).toHaveBeenCalledWith(ASKED_DOMAIN, expect.any(String));
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
    });

    it("names the asked domain when its authorization offers no dns-01 challenge", async () => {
      scenario.authorizations = { [AUTHZ_URL]: httpOnlyAuthorization(SERVER_SPELLING) };
      const dns01 = vi.fn(async () => undefined);

      const err = await expectVaultError(
        () =>
          manager.issueWithAcme("web", {
            domains: [ASKED_DOMAIN],
            email: "ops@example.com",
            algorithm: "ec",
            dns01,
          }),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, SERVER_SPELLING);
      expect(err.message).toBe(`ACME operation failed: ${ASKED_DOMAIN} offers no dns-01 challenge`);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
      expect(dns01).toHaveBeenCalledTimes(0);
    });

    it("solves a wildcard's authorization, which names the domain without its *., for that domain", async () => {
      scenario.authorizations = { [AUTHZ_URL]: dnsOnlyAuthorization(ASKED_DOMAIN) };
      const dns01 = vi.fn(async () => undefined);

      await manager.issueWithAcme("web", {
        domains: [`*.${ASKED_DOMAIN}`],
        email: "ops@example.com",
        algorithm: "ec",
        dns01,
      });

      expect(dns01).toHaveBeenCalledWith(ASKED_DOMAIN, expect.any(String));
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
    });

    it.each([
      {
        what: "a wildcard order's apex authorization without the flag",
        asked: `*.${ASKED_DOMAIN}`,
        sent: { wildcard: false },
      },
      {
        what: "a plain order's authorization with the flag",
        asked: ASKED_DOMAIN,
        sent: { wildcard: true },
      },
    ])("serves $what, solving it for the asked domain", async ({ asked, sent }) => {
      scenario.authorizations = {
        [AUTHZ_URL]: { ...dnsOnlyAuthorization(ASKED_DOMAIN), ...sent },
      };
      const dns01 = vi.fn(async () => undefined);

      await manager.issueWithAcme("web", {
        domains: [asked],
        email: "ops@example.com",
        algorithm: "ec",
        dns01,
      });

      expect(dns01).toHaveBeenCalledWith(ASKED_DOMAIN, expect.any(String));
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
    });

    it("folds A to Z only: an identifier whose KELVIN SIGN lowercases to k is not the asked domain", async () => {
      scenario.authorizations = { [AUTHZ_URL]: httpAuthorization(KELVIN_SPELLING) };

      const err = await expectVaultError(
        () =>
          manager.issueWithAcme("web", {
            domains: [KELVIN_ASKED],
            email: "ops@example.com",
            algorithm: "ec",
          }),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, KELVIN_SPELLING);
      expect(err.message).toBe(NOT_ASKED_FOR);
      expect(scenario.solverStarts).toHaveLength(0);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("skips solving an authorization the CA already counts as valid", async () => {
      scenario.authorizations = {
        [AUTHZ_URL]: httpAuthorization("fixture.example.com", "valid"),
      };

      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });

      expect(scenario.solverStarts).toHaveLength(0);
      expect(scenario.solverStops).toBe(0);
      expect(issued().respondChallenge).toHaveBeenCalledTimes(0);
      expect(issued().finalize).toHaveBeenCalledTimes(1);
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
    });

    it("skips the dns-01 callback for an already-valid authorization", async () => {
      scenario.authorizations = {
        [AUTHZ_URL]: dnsOnlyAuthorization("fixture.example.com", "valid"),
      };
      const dns01 = vi.fn(async () => undefined);

      await manager.issueWithAcme("web", { ...issueOptions, dns01, algorithm: "ec" });

      expect(dns01).toHaveBeenCalledTimes(0);
      expect(engine.importCertificate).toHaveBeenCalledTimes(1);
    });

    it("generates a distinct ACME account key per issuance", async () => {
      await manager.issueWithAcme("web", { ...issueOptions, algorithm: "ec" });
      const first = storedAccount(engine).privateKeyPem;

      engine = makeEngine();
      manager = managerFor(engine);
      scenario.instances.length = 0;
      await manager.issueWithAcme("web-2", { ...issueOptions, algorithm: "ec" });
      const second = storedAccount(engine).privateKeyPem;

      expect(Object.is(second, first)).toBe(false);
      expect(second).toBe(issued().accountKeyPem);
    });

    it("the retry on P-384 is the only one: its own refusal fails", async () => {
      scenario.accountErrors = [
        new AcmeProblemError(BAD_SIGNATURE_ALGORITHM, 400),
        new AcmeProblemError(BAD_PUBLIC_KEY, 400),
      ];

      const err = await expectVaultError(
        () => manager.issueWithAcme("web", { ...issueOptions, accountKey: "ml-dsa-44" }),
        ErrorCode.CERT_ACME_FAILED,
      );

      expect(err.message).toBe(
        `ACME operation failed: server rejected the request: ${BAD_PUBLIC_KEY} (status 400) — the CA refused the ML-DSA-44 account key first; this is its answer to the EC P-384 one`,
      );
      expect(err).toMatchObject({ problem: BAD_PUBLIC_KEY, problemStatus: 400 });
      expect(keyPairCalls().slice(1)).toEqual([
        { algorithm: "ml-dsa", parameterSet: 44 },
        { algorithm: "ec", namedCurve: "P-384" },
      ]);
      expect(scenario.instances).toHaveLength(2);
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it.each([BAD_SIGNATURE_ALGORITHM, BAD_PUBLIC_KEY])(
      "nothing after newAccount falls back: %s at newOrder fails",
      async (type) => {
        const refusal = new AcmeProblemError(type, 400);
        scenario.orderError = refusal;

        const err = await expectVaultError(
          () => manager.issueWithAcme("web", { ...issueOptions, accountKey: "ml-dsa-44" }),
          ErrorCode.CERT_ACME_FAILED,
        );

        expect(err).toBe(refusal);
        expect(scenario.instances).toHaveLength(1);
        expect(engine.importCertificate).toHaveBeenCalledTimes(0);
      },
    );

    it.each([
      { attempt: "the first attempt", refusals: [] },
      {
        attempt: "the retry",
        refusals: [new AcmeProblemError(BAD_SIGNATURE_ALGORITHM, 400)],
      },
    ])(
      "a failure that is no answer to newAccount is passed on as thrown: $attempt",
      async ({ refusals }) => {
        const failure = VaultError.certAcmeFailed(
          `server rejected the newNonce request: ${BAD_PUBLIC_KEY} (status 400)`,
        );
        scenario.accountErrors = [...refusals, failure];

        const err = await expectVaultError(
          () => manager.issueWithAcme("web", { ...issueOptions, accountKey: "ml-dsa-44" }),
          ErrorCode.CERT_ACME_FAILED,
        );

        expect(err).toBe(failure);
        expect(scenario.instances).toHaveLength(refusals.length + 1);
      },
    );

    it.each([
      { accountKey: "p-521" },
      { accountKey: "ML-DSA-44" },
      { accountKey: "toString" },
      { accountKey: "" },
      { accountKey: null },
      { accountKey: ["p-384"] },
      { accountKey: ["ml-dsa-44"] },
    ])("refuses the account key $accountKey before any network call", async ({ accountKey }) => {
      const err = await expectVaultError(
        () => manager.issueWithAcme("web", { ...issueOptions, accountKey: accountKey as never }),
        ErrorCode.CERT_ACME_FAILED,
      );

      expect(err.message).toBe("ACME operation failed: accountKey must be one of p-384, ml-dsa-44");
      expect(scenario.instances).toHaveLength(0);
    });

    it("refuses an out-of-range http port before any network call", async () => {
      for (const httpPort of [70_000, 0, -1, 8080.5, Number.NaN]) {
        engine = makeEngine();
        manager = managerFor(engine);
        await expect(
          manager.issueWithAcme("web", { ...issueOptions, httpPort, algorithm: "ec" }),
        ).rejects.toThrow(acmeFailed);
        expect(scenario.instances).toHaveLength(0);
        expect(callsOf(engine)).toEqual([]);
      }
    });

    it("refuses an empty domain list", async () => {
      await expect(
        manager.issueWithAcme("web", { domains: [], email: "ops@example.com" }),
      ).rejects.toThrow(acmeFailed);
      expect(scenario.instances).toHaveLength(0);
    });

    it("refuses a blank domain", async () => {
      await expect(
        manager.issueWithAcme("web", { domains: ["  "], email: "ops@example.com" }),
      ).rejects.toThrow(csrFailed);
      expect(scenario.instances).toHaveLength(0);
    });

    it("refuses a blank contact email", async () => {
      await expect(
        manager.issueWithAcme("web", { domains: ["fixture.example.com"], email: " " }),
      ).rejects.toThrow(acmeFailed);
      expect(scenario.instances).toHaveLength(0);
    });
  });

  function primeRenewal(accountUrl = ACCOUNT_URL, pqKeyExchange = false): void {
    engine.getAcmeAccount.mockResolvedValue(
      JSON.stringify({
        privateKeyPem: generateCertKeyPair({ algorithm: "ec" }).privateKeyPem,
        accountUrl,
      }),
    );
    engine.getCertificatePem.mockReturnValue({
      certificatePem: LEAF,
      chainPem: INTERMEDIATE,
      csrPem: CSR_PEM,
      pqKeyExchange,
    });
    scenario.chainPem = RENEWED_BUNDLE;
  }

  describe("the row of an order that ends ahead of its write", () => {
    const ORDERS: {
      operation: string;
      recorded: Parameters<CertificateEngine["auditCertificateFailure"]>[0];
      reads: string[];
      run: (at: CertManager) => Promise<unknown>;
    }[] = [
      {
        operation: "an issuance",
        recorded: { kind: "issue", name: "web", project: "site" },
        reads: ["assertCertificateImportable"],
        run: (at) =>
          at.issueWithAcme("web", {
            domains: ["fixture.example.com"],
            email: "ops@example.com",
            algorithm: "ec",
            project: "site",
            caller: CALLER,
          }),
      },
      {
        operation: "a renewal",
        recorded: { kind: "renew", secretId: SECRET_ID },
        reads: ["assertCertificateUpdatable", "getAcmeAccount", "getCertificatePem"],
        run: (at) => at.renewCertificate(SECRET_ID, { caller: CALLER, handle: HANDLE }),
      },
      {
        operation: "a re-key",
        recorded: { kind: "rekey", secretId: SECRET_ID },
        reads: ["assertCertificateUpdatable", "getAcmeAccount", "getCertificatePem"],
        run: (at) =>
          at.rekeyCertificate(SECRET_ID, {
            caller: CALLER,
            handle: HANDLE,
            email: "ops@example.com",
            algorithm: "ec",
          }),
      },
    ];

    it.each(
      ORDERS.flatMap((order) => [
        { ...order, error: "a VaultError", thrown: VaultError.certAcmeFailed("no order") },
        { ...order, error: "an error of another make", thrown: new Error("no order") },
      ]),
    )(
      "$operation that ends with $error is handed to the engine once, behind its reads and under its caller, and answers that error itself",
      async ({ recorded, reads, run, thrown }) => {
        primeRenewal();
        scenario.orderError = thrown;

        await expect(run(manager)).rejects.toBe(thrown);

        expect(engine.auditCertificateFailure.mock.calls).toEqual([[recorded, thrown, CALLER]]);
        expect(engine.auditCertificateFailure.mock.calls[0]?.[1]).toBe(thrown);
        expect(callsOf(engine)).toEqual([...reads, "auditCertificateFailure"]);
      },
    );

    it.each(ORDERS.filter(({ recorded }) => recorded.kind !== "issue"))(
      "$operation without a stored account is handed to the engine behind that read, and reads no further",
      async ({ recorded, run }) => {
        const err = await expectVaultError(() => run(manager), ErrorCode.CERT_ACME_FAILED);

        expect(engine.auditCertificateFailure.mock.calls).toEqual([[recorded, err, CALLER]]);
        expect(callsOf(engine)).toEqual([
          "assertCertificateUpdatable",
          "getAcmeAccount",
          "auditCertificateFailure",
        ]);
      },
    );

    it.each(ORDERS)(
      "$operation: a vault sealed by then leaves the order's own error standing",
      async ({ run }) => {
        primeRenewal();
        const refusal = VaultError.certAcmeFailed("no order");
        scenario.orderError = refusal;
        engine.auditCertificateFailure.mockImplementation(() => {
          throw VaultError.vaultLocked();
        });

        await expect(run(manager)).rejects.toBe(refusal);

        expect(engine.auditCertificateFailure).toHaveBeenCalledTimes(1);
      },
    );

    it.each(
      ORDERS.flatMap((order) => [
        {
          ...order,
          fault: "another refusal of the engine's",
          fail: (): unknown => {
            const unwritten = VaultError.internalError("the audit write failed unexpectedly");
            engine.auditCertificateFailure.mockImplementation(() => {
              throw unwritten;
            });
            return unwritten;
          },
        },
        {
          ...order,
          fault: "a raw error with the seal's code",
          fail: (): unknown => {
            const raw = Object.assign(new Error("raw"), { code: ErrorCode.VAULT_LOCKED });
            engine.auditCertificateFailure.mockImplementation(() => {
              throw raw;
            });
            return raw;
          },
        },
        {
          ...order,
          fault: "a missing member's TypeError",
          fail: (): unknown => {
            Reflect.deleteProperty(engine, "auditCertificateFailure");
            return expect.any(TypeError);
          },
        },
      ]),
    )("$operation: $fault answers in place of the order's error", async ({ run, fail }) => {
      primeRenewal();
      scenario.orderError = VaultError.certAcmeFailed("no order");
      const answer = fail();

      const thrown: unknown = await run(manager).catch((err: unknown) => err);

      expect(thrown).toEqual(answer);
      expect(thrown).not.toBe(scenario.orderError);
    });

    it.each(
      ORDERS.flatMap((order) =>
        (order.recorded.kind === "issue"
          ? (["assertCertificateImportable", "importCertificate", "getCertificateStatus"] as const)
          : ([
              "assertCertificateUpdatable",
              "getAcmeAccount",
              "getCertificatePem",
              "updateCertificate",
            ] as const)
        ).map((member) => ({ ...order, member })),
      ),
    )(
      "$operation that the engine refuses at $member is handed to it by nobody",
      async ({ member, run }) => {
        primeRenewal();
        const refusal = VaultError.accessDenied("refused");
        engine[member].mockImplementation(() => {
          throw refusal;
        });

        await expect(run(manager)).rejects.toBe(refusal);

        expect(engine[member]).toHaveBeenCalledTimes(1);
        expect(engine.auditCertificateFailure).toHaveBeenCalledTimes(0);
      },
    );
  });

  describe("the requirement of a post-quantum key exchange", () => {
    const contact = { email: "ops@example.com" };
    const PATHS: {
      path: string;
      run: (required: boolean, accountKey?: AccountKeyChoice) => Promise<unknown>;
    }[] = [
      {
        path: "an issuance",
        run: (required, accountKey) =>
          manager.issueWithAcme("web", {
            ...contact,
            domains: ["fixture.example.com"],
            accountKey,
            pqKeyExchange: required,
          }),
      },
      {
        path: "a renewal",
        run: (required) => {
          primeRenewal(ACCOUNT_URL, required);
          return manager.renewCertificate(SECRET_ID);
        },
      },
      {
        path: "a re-key",
        run: (required, accountKey) => {
          primeRenewal(ACCOUNT_URL, required);
          return manager.rekeyCertificate(SECRET_ID, { ...contact, accountKey });
        },
      },
    ];

    function written(): number {
      return (
        engine.importCertificate.mock.calls.length + engine.updateCertificate.mock.calls.length
      );
    }

    it.each(PATHS)("$path hands it to the ACME client's fetch", async ({ run }) => {
      await run(true);

      expect(vi.mocked(vaultFetch).mock.calls).toEqual([[{ pqKeyExchange: true }]]);
      const [made] = vi.mocked(vaultFetch).mock.results;
      expect(scenario.instances).toHaveLength(1);
      expect(Object.is(issued().fetchImpl, made?.value)).toBe(true);
      expect(written()).toBe(1);
    });

    it.each(PATHS)("$path without it leaves the client its default fetch", async ({ run }) => {
      await run(false);

      expect(vaultFetch).toHaveBeenCalledTimes(0);
      expect(scenario.instances.map(({ fetchImpl }) => fetchImpl)).toEqual([undefined]);
      expect(written()).toBe(1);
    });

    it.each(PATHS.filter(({ path }) => path !== "a renewal"))(
      "$path hands it to the second client too, the one behind a refused ML-DSA-44 account key",
      async ({ run }) => {
        scenario.accountErrors = [new AcmeProblemError(BAD_PUBLIC_KEY, 400)];

        await run(true, "ml-dsa-44");

        expect(vi.mocked(vaultFetch).mock.calls).toEqual([
          [{ pqKeyExchange: true }],
          [{ pqKeyExchange: true }],
        ]);
        const made = vi.mocked(vaultFetch).mock.results.map(({ value }) => value as unknown);
        expect(scenario.instances.map(({ fetchImpl }, i) => Object.is(fetchImpl, made[i]))).toEqual(
          [true, true],
        );
      },
    );

    it.each(PATHS)(
      "$path on a Node without the groups leaves with the refusal, no client made and nothing stored",
      async ({ run }) => {
        const refused = VaultError.pqKeyExchangeRequired("node");
        vi.mocked(vaultFetch).mockImplementationOnce(() => {
          throw refused;
        });

        const err = await expectVaultError(() => run(true), ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

        expect(err).toBe(refused);
        expect(scenario.instances).toHaveLength(0);
        expect(written()).toBe(0);
      },
    );

    /** `RekeyOptions` has no such member, but code without the types can hand one. */
    const untyped = (pqKeyExchange: unknown): RekeyOptions =>
      Object.assign({ ...contact }, { pqKeyExchange });

    it.each([true, 1, "true"])(
      "a re-key an untyped caller hands %j runs under it where the stored policy lacks it, and stores nothing of it",
      async (asked) => {
        primeRenewal(ACCOUNT_URL, false);

        await manager.rekeyCertificate(SECRET_ID, untyped(asked));

        expect(vi.mocked(vaultFetch).mock.calls).toEqual([[{ pqKeyExchange: true }]]);
        const [made] = vi.mocked(vaultFetch).mock.results;
        expect(Object.is(issued().fetchImpl, made?.value)).toBe(true);
        expect(JSON.stringify(engine.updateCertificate.mock.calls).includes("pqKeyExchange")).toBe(
          false,
        );
      },
    );

    it.each([false, undefined, null])(
      "a re-key an untyped caller hands %j runs under a stored requirement all the same",
      async (asked) => {
        primeRenewal(ACCOUNT_URL, true);

        await manager.rekeyCertificate(SECRET_ID, untyped(asked));

        expect(vi.mocked(vaultFetch).mock.calls).toEqual([[{ pqKeyExchange: true }]]);
      },
    );

    it.each([false, undefined, null])(
      "a re-key an untyped caller hands %j is without it where the stored policy lacks it",
      async (asked) => {
        primeRenewal(ACCOUNT_URL, false);

        await manager.rekeyCertificate(SECRET_ID, untyped(asked));

        expect(vaultFetch).toHaveBeenCalledTimes(0);
      },
    );

    it("an issuance hands it to the import that stores the certificate", async () => {
      await PATHS[0]?.run(true);

      expect(importOptions(engine)).toMatchObject({ acmeIssued: true, pqKeyExchange: true });
    });
  });

  describe("the challenge an authorization is answered with", () => {
    const DOMAIN = "fixture.example.com";
    const SECOND_DOMAIN = "alt.example.com";
    const SECOND_AUTHZ_URL = "https://acme-v02.api.letsencrypt.org/acme/authz/2";
    const PATHS = [
      { path: "an http-01 issuance", type: "http-01", segment: "http" },
      { path: "a dns-01 issuance", type: "dns-01", segment: "dns" },
      { path: "a renewal", type: "http-01", segment: "http" },
      { path: "an http-01 re-key", type: "http-01", segment: "http" },
      { path: "a dns-01 re-key", type: "dns-01", segment: "dns" },
    ] as const;

    let dns01: Mock<(domain: string, txtValue: string) => Promise<void>>;

    beforeEach(() => {
      dns01 = vi.fn(async () => undefined);
    });

    async function run(path: (typeof PATHS)[number]["path"]): Promise<void> {
      if (path === "a renewal") {
        primeRenewal();
        await manager.renewCertificate(SECRET_ID);
        return;
      }
      if (path === "an http-01 re-key" || path === "a dns-01 re-key") {
        primeRenewal();
        await manager.rekeyCertificate(SECRET_ID, {
          email: "ops@example.com",
          dns01: path === "a dns-01 re-key" ? dns01 : undefined,
        });
        return;
      }
      await manager.issueWithAcme("web", {
        domains: [DOMAIN, SECOND_DOMAIN],
        email: "ops@example.com",
        algorithm: "ec",
        dns01: path === "a dns-01 issuance" ? dns01 : undefined,
      });
    }

    function stored(): number {
      return (
        engine.importCertificate.mock.calls.length + engine.updateCertificate.mock.calls.length
      );
    }

    it.each([
      ...PATHS.map((entry) => ({ ...entry, what: "none", sent: {} })),
      { ...PATHS[0], what: "an empty one", sent: { token: "" } },
    ])(
      "the challenge that is answered needs its token, before anything is formed or sent: $path, $what",
      async ({ path, type, sent }) => {
        scenario.authorizations = { [AUTHZ_URL]: withToken(httpAuthorization(DOMAIN), sent, type) };

        const err = await expectVaultError(() => run(path), ErrorCode.CERT_ACME_FAILED);

        expect(err.message).toBe(TOKEN_MISSING);
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
        expect(issued().keyAuthorization).toHaveBeenCalledTimes(0);
        expect(scenario.solverStarts).toHaveLength(0);
        expect(dns01).toHaveBeenCalledTimes(0);
        expect(issued().respondChallenge).toHaveBeenCalledTimes(0);
        expect(stored()).toBe(0);
      },
    );

    it.each(PATHS)(
      "a challenge of another type without a token is passed by: $path",
      async ({ path, segment }) => {
        scenario.authorizations = { [AUTHZ_URL]: besidePersist(httpAuthorization(DOMAIN)) };

        await run(path);

        expect(issued().respondChallenge.mock.calls).toEqual([
          [`https://acme-v02.api.letsencrypt.org/c/${DOMAIN}/${segment}`],
        ]);
        expect(issued().keyAuthorization.mock.calls).toEqual([[`t-${segment}-${DOMAIN}`]]);
        expect(stored()).toBe(1);
      },
    );

    it.each(PATHS)(
      "an authorization that is valid is skipped, a token or none: $path",
      async ({ path }) => {
        scenario.order = {
          orderUrl: ORDER_URL,
          authorizationUrls: [AUTHZ_URL, SECOND_AUTHZ_URL],
          finalizeUrl: FINALIZE_URL,
        };
        scenario.authorizations = {
          [AUTHZ_URL]: httpAuthorization(DOMAIN, "valid"),
          [SECOND_AUTHZ_URL]: withToken(httpAuthorization(SECOND_DOMAIN, "valid"), {}),
        };

        await run(path);

        expect(issued().getAuthorization).toHaveBeenCalledTimes(2);
        expect(issued().keyAuthorization).toHaveBeenCalledTimes(0);
        expect(scenario.solverStarts).toHaveLength(0);
        expect(dns01).toHaveBeenCalledTimes(0);
        expect(issued().respondChallenge).toHaveBeenCalledTimes(0);
        expect(stored()).toBe(1);
      },
    );
  });

  describe("renewCertificate", () => {
    it("refuses a certificate with no stored ACME account", async () => {
      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(
        expect.objectContaining({
          code: ErrorCode.CERT_ACME_FAILED,
          message: expect.stringContaining("no ACME account for this certificate"),
        }),
      );
      expect(scenario.instances).toHaveLength(0);
    });

    it("refuses a certificate with no stored CSR", async () => {
      primeRenewal();
      engine.getCertificatePem.mockReturnValue({
        certificatePem: LEAF,
        chainPem: null,
        csrPem: null,
        pqKeyExchange: false,
      });

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(
        expect.objectContaining({
          code: ErrorCode.CERT_CSR_FAILED,
          message: expect.stringContaining("no stored CSR"),
        }),
      );
      expect(scenario.instances).toHaveLength(0);
    });

    it("updates the certificate as renewed and returns the refreshed status", async () => {
      primeRenewal();

      const status = await manager.renewCertificate(SECRET_ID);

      expect(engine.updateCertificate).toHaveBeenCalledWith(
        SECRET_ID,
        RENEWED_LEAF,
        INTERMEDIATE,
        { renewed: true },
        undefined,
      );
      expect(status).toEqual(STATUS);
    });

    it.each([
      {
        operation: "a renewal",
        options: {},
        run: (refusing: CertManager) =>
          refusing.renewCertificate(SECRET_ID, { caller: CALLER, handle: HANDLE }),
      },
      {
        operation: "a re-key",
        options: { rekey: true },
        run: (refusing: CertManager) =>
          refusing.rekeyCertificate(SECRET_ID, {
            caller: CALLER,
            handle: HANDLE,
            email: "ops@example.com",
          }),
      },
    ])(
      "$operation asks the engine whether the update can land ahead of every read, and answers the write",
      async ({ options, run }) => {
        primeRenewal();

        await run(manager);

        expect(engine.assertCertificateUpdatable.mock.calls).toEqual([
          [SECRET_ID, options, CALLER, HANDLE],
        ]);
        expect(callsOf(engine)).toEqual([
          "assertCertificateUpdatable",
          "getAcmeAccount",
          "getCertificatePem",
          "updateCertificate",
        ]);

        engine = makeEngine();
        primeRenewal();
        scenario.instances.length = 0;
        const refusal = VaultError.secretRevoked();
        engine.assertCertificateUpdatable.mockRejectedValueOnce(refusal);

        await expect(run(managerFor(engine))).rejects.toBe(refusal);

        expect(callsOf(engine)).toEqual(["assertCertificateUpdatable"]);
        expect(scenario.instances).toHaveLength(0);
      },
    );

    it("restores the stored account instead of registering a new one", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID);

      const client = issued();
      expect(client.ensureAccount).toHaveBeenCalledTimes(0);
      expect(client.accountUrl).toBe(ACCOUNT_URL);
      expect(client.accountKeyPem).toContain("-----BEGIN PRIVATE KEY-----");
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("orders the stored certificate's SANs and finalizes with the stored CSR DER", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID);

      const client = issued();
      expect(client.newOrder).toHaveBeenCalledWith(["fixture.example.com", "alt.example.com"]);
      const expected = new Uint8Array(
        Buffer.from(CSR_PEM.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"),
      );
      expect(client.finalize).toHaveBeenCalledWith(FINALIZE_URL, expected);
    });

    it("renews against the staging directory when the stored account is a staging account", async () => {
      primeRenewal(STAGING_ACCOUNT_URL);

      await manager.renewCertificate(SECRET_ID);

      expect(issued().directoryUrl).toBe(STAGING);
    });

    it("renews against the production directory for a production account", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID);

      expect(issued().directoryUrl).toBe(PRODUCTION);
    });

    it("serves the renewal challenge on the requested port and stops the solver", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID, { httpPort: 8080 });

      expect(scenario.solverStarts[0]?.port).toBe(8080);
      expect(scenario.solverStops).toBe(1);
      expect(scenario.sequence).toEqual(["start", "respond", "stop"]);
    });

    it("stops the solver when the renewal challenge fails", async () => {
      primeRenewal();
      scenario.respondChallengeError = VaultError.certAcmeFailed("challenge failed validation");

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(acmeFailed);
      expect(scenario.solverStops).toBe(1);
      expect(scenario.sequence).toEqual(["start", "respond", "stop"]);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });

    it("refuses a dns-01 only renewal", async () => {
      primeRenewal();
      scenario.authorizations = { [AUTHZ_URL]: dnsOnlyAuthorization("fixture.example.com") };

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(
        expect.objectContaining({
          code: ErrorCode.CERT_ACME_FAILED,
          message: expect.stringContaining("dns-01 renewal requires interactive issuance"),
        }),
      );
      expect(scenario.solverStarts).toHaveLength(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });

    it("refuses to renew a certificate that carries no SANs", async () => {
      primeRenewal();
      engine.getCertificatePem.mockReturnValue({
        certificatePem: fx("ec-cert.pem").trim(),
        chainPem: null,
        csrPem: CSR_PEM,
        pqKeyExchange: false,
      });

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(certInvalid);
      expect(scenario.instances).toHaveLength(0);
    });

    it("refuses a stored ACME account that is not usable JSON", async () => {
      engine.getAcmeAccount.mockResolvedValue("{}");

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(acmeFailed);
      expect(scenario.instances).toHaveLength(0);
    });

    it.each([
      [
        "not valid JSON",
        JSON.stringify({ privateKeyPem: MARKED_KEY_PEM, accountUrl: ACCOUNT_URL }).slice(0, -1),
      ],
      ["not a JSON object", JSON.stringify([MARKED_KEY_PEM, ACCOUNT_URL])],
      ["incomplete", JSON.stringify({ privateKeyPem: MARKED_KEY_PEM })],
    ])("keeps the stored account key out of the %s refusal", async (reason, stored) => {
      engine.getAcmeAccount.mockResolvedValue(stored);

      const err = await expectVaultError(
        () => manager.renewCertificate(SECRET_ID),
        ErrorCode.CERT_ACME_FAILED,
      );
      expectNoKeyMarker(err);
      expect(err.message).toContain(`the stored ACME account is ${reason}`);
      expect(scenario.instances).toHaveLength(0);
    });

    it.each([
      {
        what: "whose scalar is longer than its curve",
        make: () => longScalarKey(EC_KEY),
        says: "private key PEM is not parseable",
        methods: [],
      },
      {
        what: "that cannot sign",
        make: () => rsaKeyThatCannotSign(),
        says: "the private key cannot sign",
        methods: ["GET", "HEAD"],
      },
    ])(
      "a stored account key $what ends the renewal in fixed words, no order sent and the certificate left as it was",
      async ({ make, says, methods }) => {
        scenario.realClient = true;
        primeRenewal();
        engine.getAcmeAccount.mockResolvedValue(
          JSON.stringify({ privateKeyPem: make(), accountUrl: ACCOUNT_URL }),
        );
        const asked: string[] = [];
        const fetchImpl: typeof fetch = async (url, init) => {
          asked.push(init?.method ?? "GET");
          return String(url) === PRODUCTION
            ? Response.json(ACME_DIRECTORY)
            : new Response(null, { headers: { "replay-nonce": "bm9uY2U" } });
        };

        const err = await expectVaultError(
          () => managerFor(engine, { fetchImpl }).renewCertificate(SECRET_ID),
          ErrorCode.CERT_ACME_FAILED,
        );

        expect(err.message).toBe(`ACME operation failed: ${says}`);
        expect(asked).toEqual(methods);
        expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
      },
    );

    it("refuses an account at an unknown CA when no directory URL is configured", async () => {
      primeRenewal("https://acme.other-ca.example.com/acme/acct/9");

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(
        expect.objectContaining({
          code: ErrorCode.CERT_ACME_FAILED,
          message: NO_DIRECTORY_FOR_ACCOUNT,
        }),
      );
      expect(scenario.instances).toHaveLength(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });

    it.each([
      {
        what: "an https account URL at an unknown CA",
        accountUrl: `${MARKER_ACCOUNT_ORIGIN}/acme/acct/9`,
        text: NO_DIRECTORY_FOR_ACCOUNT,
      },
      {
        what: "a plain-http account URL",
        accountUrl: `http://${MARKER}.example/acme/acct/9`,
        text: "ACME operation failed: the stored ACME account URL must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only)",
      },
    ])(
      "names no part of a stored account URL — the marker in the host of $what",
      async ({ accountUrl, text }) => {
        primeRenewal(accountUrl);

        const err = await expectVaultError(
          () => manager.renewCertificate(SECRET_ID),
          ErrorCode.CERT_ACME_FAILED,
        );

        expectAbsent(err.message, MARKER);
        expect(err.message).toBe(text);
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
        expect(scenario.instances).toHaveLength(0);
      },
    );

    it("renews an account at an unknown CA when a directory URL is configured", async () => {
      const custom = "https://acme.other-ca.example.com/directory";
      manager = managerFor(engine, { directoryUrl: custom });
      primeRenewal("https://acme.other-ca.example.com/acme/acct/9");

      await manager.renewCertificate(SECRET_ID);

      expect(issued().directoryUrl).toBe(custom);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(1);
    });

    it("skips solving a renewal authorization the CA already counts as valid", async () => {
      primeRenewal();
      scenario.authorizations = {
        [AUTHZ_URL]: httpAuthorization("fixture.example.com", "valid"),
      };

      await manager.renewCertificate(SECRET_ID);

      expect(scenario.solverStarts).toHaveLength(0);
      expect(scenario.solverStops).toBe(0);
      expect(issued().respondChallenge).toHaveBeenCalledTimes(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(1);
    });

    it("accepts an already-valid dns-01 authorization instead of refusing it", async () => {
      primeRenewal();
      scenario.authorizations = {
        [AUTHZ_URL]: dnsOnlyAuthorization("fixture.example.com", "valid"),
      };

      await manager.renewCertificate(SECRET_ID);

      expect(scenario.solverStarts).toHaveLength(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(1);
    });

    it("threads a caller into every engine read and the write", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID, { caller: CALLER });

      expect(engine.getAcmeAccount).toHaveBeenCalledWith(SECRET_ID, CALLER, undefined);
      expect(engine.getCertificatePem).toHaveBeenCalledWith(SECRET_ID, CALLER, undefined);
      expect(engine.updateCertificate).toHaveBeenCalledWith(
        SECRET_ID,
        RENEWED_LEAF,
        INTERMEDIATE,
        { renewed: true },
        CALLER,
      );
      expect(engine.getCertificateStatus).toHaveBeenCalledTimes(0);
    });

    it("threads the handle into every engine read and the write", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID, {
        caller: CALLER,
        handle: "secret://web",
      });

      expect(engine.getAcmeAccount).toHaveBeenCalledWith(SECRET_ID, CALLER, "secret://web");
      expect(engine.getCertificatePem).toHaveBeenCalledWith(SECRET_ID, CALLER, "secret://web");
      expect(engine.updateCertificate).toHaveBeenCalledWith(
        SECRET_ID,
        expect.any(String),
        expect.anything(),
        expect.objectContaining({ renewed: true, handle: "secret://web" }),
        CALLER,
      );
      expect(engine.getCertificateStatus).toHaveBeenCalledTimes(0);
    });

    it("passes no caller on the trusted local path", async () => {
      primeRenewal();

      await manager.renewCertificate(SECRET_ID);

      expect(engine.getAcmeAccount).toHaveBeenCalledWith(SECRET_ID, undefined, undefined);
      expect(engine.updateCertificate).toHaveBeenCalledWith(
        SECRET_ID,
        RENEWED_LEAF,
        INTERMEDIATE,
        { renewed: true },
        undefined,
      );
    });

    it("refuses an out-of-range http port before reading anything from the engine", async () => {
      primeRenewal();
      engine.getAcmeAccount.mockClear();

      await expect(manager.renewCertificate(SECRET_ID, { httpPort: 70_000 })).rejects.toThrow(
        acmeFailed,
      );
      expect(callsOf(engine)).toEqual([]);
      expect(scenario.instances).toHaveLength(0);
    });

    it("decodes a CRLF CSR PEM with blank lines around the armor", async () => {
      primeRenewal();
      const crlf = `\r\n${CSR_PEM.trim().replace(/\n/g, "\r\n")}\r\n\r\n`;
      engine.getCertificatePem.mockReturnValue({
        certificatePem: LEAF,
        chainPem: null,
        csrPem: crlf,
        pqKeyExchange: false,
      });

      await manager.renewCertificate(SECRET_ID);

      const expected = new Uint8Array(
        Buffer.from(CSR_PEM.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"),
      );
      expect(issued().finalize).toHaveBeenCalledWith(FINALIZE_URL, expected);
    });

    it.each([
      ["text before and behind it", `Certificate Request:\n    Data:\n${CSR_PEM}\nend\n`],
      ["another request behind it", `${CSR_PEM}${CSR_PEM}`],
      ["a certificate before it", `${LEAF}\n${CSR_PEM}`],
      ["the label NEW CERTIFICATE REQUEST", CSR_PEM.replaceAll("CERTIFICATE", "NEW CERTIFICATE")],
      ["no armor", CSR_PEM.replace(/-----[^-]+-----/g, "")],
      ["an empty request block before it", `${EMPTY_REQUEST}${CSR_PEM}`],
      [
        "an empty request block before it, without armor",
        `${EMPTY_REQUEST}${CSR_PEM.replace(/-----[^-]+-----/g, "")}`,
      ],
    ])("finalizes with the first request of the stored text: %s", async (_label, csrPem) => {
      primeRenewal();
      engine.getCertificatePem.mockReturnValue({
        certificatePem: LEAF,
        chainPem: null,
        csrPem,
        pqKeyExchange: false,
      });

      await manager.renewCertificate(SECRET_ID);

      const expected = new Uint8Array(
        Buffer.from(CSR_PEM.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"),
      );
      expect(issued().finalize).toHaveBeenCalledWith(FINALIZE_URL, expected);
    });

    it("refuses a stored CSR that is not valid PEM", async () => {
      primeRenewal();
      engine.getCertificatePem.mockReturnValue({
        certificatePem: LEAF,
        chainPem: null,
        csrPem:
          "-----BEGIN CERTIFICATE REQUEST-----\n!!!not base64!!!\n-----END CERTIFICATE REQUEST-----\n",
        pqKeyExchange: false,
      });

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(
        expect.objectContaining({
          code: ErrorCode.CERT_CSR_FAILED,
          message: expect.stringContaining("the stored CSR is not valid PEM"),
        }),
      );
      expect(scenario.instances).toHaveLength(0);
    });

    it.each(["pending", "valid"])(
      "a renewal authorization for a domain that was not asked for ends the renewal, its domain in no text — %s",
      async (status) => {
        primeRenewal();
        scenario.authorizations = { [AUTHZ_URL]: httpAuthorization(FOREIGN_DOMAIN, status) };

        const err = await expectVaultError(
          () => manager.renewCertificate(SECRET_ID),
          ErrorCode.CERT_ACME_FAILED,
        );

        expectAbsent(err.message, FOREIGN_DOMAIN);
        expect(err.message).toBe(NOT_ASKED_FOR);
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
        expect(scenario.solverStarts).toHaveLength(0);
        expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
      },
    );

    it("treats an invalid renewal order as a failure", async () => {
      primeRenewal();
      scenario.orderStatus = { status: "invalid" };

      await expect(manager.renewCertificate(SECRET_ID)).rejects.toThrow(acmeFailed);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });
  });

  describe("rekeyCertificate", () => {
    const rekeyOptions = { email: "ops@example.com" };

    function rekeyed(): { args: unknown[]; rekey: Rekey } {
      const [call] = engine.updateCertificate.mock.calls;
      const rekey = call?.[3]?.rekey;
      if (call === undefined || rekey === undefined) throw new Error("no re-key was written");
      return { args: call, rekey };
    }

    const requestDerOf = (csrPem: string): Uint8Array =>
      new Uint8Array(
        Buffer.from(csrPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"),
      );
    const requestTextOf = (csrPem: string): string =>
      Buffer.from(requestDerOf(csrPem)).toString("latin1");

    it("hands the engine the certificate with its new key, request and account, and answers its status", async () => {
      primeRenewal();
      scenario.accountUrl = "https://acme-v02.api.letsencrypt.org/acme/acct/2";

      const result = await manager.rekeyCertificate(SECRET_ID, rekeyOptions);

      expect(result).toEqual({ status: STATUS, accountKeyAlgorithm: "EC P-384" });
      expect(engine.updateCertificate).toHaveBeenCalledTimes(1);
      const { args, rekey } = rekeyed();
      expect([args[0], args[1], args[2], args[4]]).toEqual([
        SECRET_ID,
        RENEWED_LEAF,
        INTERMEDIATE,
        undefined,
      ]);
      expect(args[3]).toEqual({ renewed: true, handle: undefined, rekey });
      expect(issued().finalize).toHaveBeenCalledWith(FINALIZE_URL, requestDerOf(rekey.csrPem));
      const account = JSON.parse(rekey.acmeAccountJson) as {
        privateKeyPem: string;
        accountUrl: string;
      };
      expect(account.accountUrl).toBe("https://acme-v02.api.letsencrypt.org/acme/acct/2");
      expect(Object.is(account.privateKeyPem, issued().accountKeyPem)).toBe(true);
      expect(Object.is(rekey.privateKeyPem, account.privateKeyPem)).toBe(false);
      expect(issued().ensureAccount).toHaveBeenCalledWith("ops@example.com");
      expect(engine.importCertificate).toHaveBeenCalledTimes(0);
    });

    it("hands the engine no chain where the answer holds none", async () => {
      primeRenewal();
      scenario.chainPem = RENEWED_LEAF;

      await manager.rekeyCertificate(SECRET_ID, rekeyOptions);

      expect(rekeyed().args.slice(1, 3)).toEqual([RENEWED_LEAF, undefined]);
    });

    it("orders and requests the stored certificate's names, never the stored request's", async () => {
      primeRenewal();
      engine.getCertificatePem.mockReturnValue({
        certificatePem: LEAF,
        chainPem: null,
        csrPem: null,
        pqKeyExchange: false,
      });

      await manager.rekeyCertificate(SECRET_ID, rekeyOptions);

      expect(issued().newOrder).toHaveBeenCalledWith(["fixture.example.com", "alt.example.com"]);
      const request = requestTextOf(rekeyed().rekey.csrPem);
      expect(request).toContain("fixture.example.com");
      expect(request).toContain("alt.example.com");
    });

    it.each([
      {
        label: "the subject's own, listed behind another name",
        certificate: {
          subject: "O=Example\nCN=www.example.com",
          sans: ["api.example.com", "www.example.com"],
        },
        commonName: "www.example.com",
      },
      {
        label: "the first name that fits where the subject is empty",
        certificate: { subject: "", sans: [`${"a".repeat(60)}.example.com`, "api.example.com"] },
        commonName: "api.example.com",
      },
      {
        label: "the first name where the subject's is no name of the certificate",
        certificate: { subject: "CN=Example", sans: ["api.example.com", "www.example.com"] },
        commonName: "api.example.com",
      },
    ])("the request's common name: $label", async ({ certificate, commonName }) => {
      primeRenewal();
      scenario.authorizations = {
        [AUTHZ_URL]: httpAuthorization(certificate.sans[0] as string, "valid"),
      };
      vi.mocked(parseCertificate).mockReturnValueOnce({
        ...parseCertificate(LEAF),
        ...certificate,
      });

      await manager.rekeyCertificate(SECRET_ID, rekeyOptions);

      const utf8String = String.fromCharCode(0x0c, commonName.length);
      expect(requestTextOf(rekeyed().rekey.csrPem)).toContain(`${utf8String}${commonName}`);
      expect(issued().newOrder).toHaveBeenCalledWith(certificate.sans);
    });

    it("refuses a certificate none of whose names fits a common name, before any network call", async () => {
      primeRenewal();
      vi.mocked(parseCertificate).mockReturnValueOnce({
        ...parseCertificate(LEAF),
        subject: "",
        sans: [`${"a".repeat(60)}.example.com`],
      });

      await expect(manager.rekeyCertificate(SECRET_ID, rekeyOptions)).rejects.toThrow(csrFailed);
      expect(scenario.instances).toHaveLength(0);
    });

    it("makes the named certificate key first and the account key second, neither reaching the other", async () => {
      primeRenewal();
      vi.mocked(generateCertKeyPair).mockClear();

      const result = await manager.rekeyCertificate(SECRET_ID, {
        ...rekeyOptions,
        algorithm: "rsa",
        modulusLength: 2048,
        accountKey: "ml-dsa-44",
      });

      expect(keyPairCalls()).toEqual([
        { algorithm: "rsa", modulusLength: 2048, namedCurve: undefined },
        { algorithm: "ml-dsa", parameterSet: 44 },
      ]);
      expect(result.accountKeyAlgorithm).toBe("ML-DSA-44");
    });

    it("registers once more on P-384 where the CA does not take the ML-DSA-44 key", async () => {
      primeRenewal();
      scenario.accountErrors = [new AcmeProblemError(BAD_PUBLIC_KEY, 400)];

      const result = await manager.rekeyCertificate(SECRET_ID, {
        ...rekeyOptions,
        accountKey: "ml-dsa-44",
      });

      expect(result.accountKeyAlgorithm).toBe("EC P-384");
      expect(scenario.instances).toHaveLength(2);
    });

    it.each([
      { account: STAGING_ACCOUNT_URL, directory: STAGING },
      { account: ACCOUNT_URL, directory: PRODUCTION },
    ])(
      "takes the directory from the stored account: $directory",
      async ({ account, directory }) => {
        primeRenewal(account);

        await manager.rekeyCertificate(SECRET_ID, rekeyOptions);

        expect(issued().directoryUrl).toBe(directory);
      },
    );

    it("publishes the TXT record under dns01 and binds no port", async () => {
      primeRenewal();
      const dns01 = vi.fn(async () => undefined);

      await manager.rekeyCertificate(SECRET_ID, { ...rekeyOptions, dns01 });

      const txtValue = createHash("sha256")
        .update("t-dns-fixture.example.com.thumbprint")
        .digest("base64url");
      expect(dns01.mock.calls).toEqual([["fixture.example.com", txtValue]]);
      expect(scenario.solverStarts).toHaveLength(0);
    });

    it("serves the http-01 challenge on the requested port", async () => {
      primeRenewal();

      await manager.rekeyCertificate(SECRET_ID, { ...rekeyOptions, httpPort: 8080 });

      expect(scenario.solverStarts[0]?.port).toBe(8080);
      expect(scenario.sequence).toEqual(["start", "respond", "stop"]);
    });

    it("threads the caller and the handle into every engine read and the write", async () => {
      primeRenewal();
      const handle = "secret://web";

      await manager.rekeyCertificate(SECRET_ID, { ...rekeyOptions, caller: CALLER, handle });

      expect(engine.getAcmeAccount).toHaveBeenCalledWith(SECRET_ID, CALLER, handle);
      expect(engine.getCertificatePem).toHaveBeenCalledWith(SECRET_ID, CALLER, handle);
      const { args } = rekeyed();
      expect(args[3]).toMatchObject({ renewed: true, handle });
      expect(args[4]).toBe(CALLER);
      expect(engine.getCertificateStatus).toHaveBeenCalledTimes(0);
    });

    it.each([
      {
        label: "a blank email",
        given: { email: " " },
        message: "ACME operation failed: an ACME account needs a contact email",
      },
      {
        label: "an out-of-range port",
        given: { httpPort: 70_000 },
        message: "ACME operation failed: http-01 port must be an integer between 1 and 65535",
      },
      {
        label: "an account key that is not listed",
        given: { accountKey: "p-256" as never },
        message: "ACME operation failed: accountKey must be one of p-384, ml-dsa-44",
      },
    ])("refuses $label before it reads anything of the engine", async ({ given, message }) => {
      primeRenewal();

      const err = await expectVaultError(
        () => manager.rekeyCertificate(SECRET_ID, { ...rekeyOptions, ...given }),
        ErrorCode.CERT_ACME_FAILED,
      );

      expect(err.message).toBe(message);
      expect(engine.getAcmeAccount).toHaveBeenCalledTimes(0);
      expect(scenario.instances).toHaveLength(0);
    });

    it.each([
      {
        label: "no stored account",
        prime: () => engine.getAcmeAccount.mockResolvedValue(null),
        message: "ACME operation failed: no ACME account for this certificate",
      },
      {
        label: "an account at an unknown CA",
        prime: () => primeRenewal("https://acme.other-ca.example.com/acme/acct/9"),
        message: NO_DIRECTORY_FOR_ACCOUNT,
      },
      {
        label: "no stored certificate",
        prime: () =>
          engine.getCertificatePem.mockReturnValue({
            certificatePem: null,
            chainPem: null,
            csrPem: CSR_PEM,
            pqKeyExchange: false,
          }),
        message: "Certificate invalid: no stored certificate to renew",
      },
      {
        label: "a certificate without a subject alternative name",
        prime: () =>
          engine.getCertificatePem.mockReturnValue({
            certificatePem: fx("ec-cert.pem").trim(),
            chainPem: null,
            csrPem: CSR_PEM,
            pqKeyExchange: false,
          }),
        message: "Certificate invalid: stored certificate carries no subject alternative name",
      },
    ])("refuses $label before any network call", async ({ prime, message }) => {
      primeRenewal();
      prime();

      let thrown: unknown;
      try {
        await manager.rekeyCertificate(SECRET_ID, rekeyOptions);
      } catch (err) {
        thrown = err;
      }

      expect(thrown).toBeInstanceOf(VaultError);
      expect((thrown as VaultError).message).toBe(message);
      expect(scenario.instances).toHaveLength(0);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });

    it("writes nothing where the order fails", async () => {
      primeRenewal();
      scenario.orderStatus = { status: "invalid", certificateUrl: CERTIFICATE_URL };

      await expect(manager.rekeyCertificate(SECRET_ID, rekeyOptions)).rejects.toThrow(acmeFailed);
      expect(engine.updateCertificate).toHaveBeenCalledTimes(0);
    });
  });

  describe("getCertificateInfo", () => {
    it("returns the engine's certificate status", () => {
      expect(manager.getCertificateInfo(SECRET_ID)).toEqual(STATUS);
      expect(engine.getCertificateStatus).toHaveBeenCalledWith(SECRET_ID, undefined);
    });

    it("threads a caller into the engine read", () => {
      manager.getCertificateInfo(SECRET_ID, CALLER);
      expect(engine.getCertificateStatus).toHaveBeenCalledWith(SECRET_ID, CALLER);
    });
  });

  describe("public surface", () => {
    it("re-exports the mandated members from the barrel", async () => {
      const barrel = await vi.importActual<typeof import("./index.js")>("./index.js");

      for (const member of [
        "CertManager",
        "RenewalScheduler",
        "AcmeClient",
        "AcmeProblemError",
        "Http01Solver",
        "buildCsr",
        "generateCertKeyPair",
        "parseCertificate",
        "splitChain",
        "assertKeyMatchesCert",
        "dns01TxtValue",
        "validateAcmeUrl",
        "LETS_ENCRYPT_PRODUCTION",
        "LETS_ENCRYPT_STAGING",
      ]) {
        expect(barrel).toHaveProperty(member);
      }
      expect(barrel.LETS_ENCRYPT_PRODUCTION).toBe(PRODUCTION);
      expect(barrel.LETS_ENCRYPT_STAGING).toBe(STAGING);
    });
  });

  describe("RenewalScheduler conformance", () => {
    it("satisfies the scheduler's structural renewer contract", () => {
      const _renewerCheck: ConstructorParameters<typeof RenewalScheduler>[1] = manager;
      expect(_renewerCheck).toBe(manager);

      const scheduler = new RenewalScheduler(
        { getExpiringCertificates: vi.fn(() => []) } as never,
        manager,
      );
      expect(scheduler.isRunning).toBe(false);
    });

    /** One tick over a certificate that is due, its three attempts on a faked clock. */
    async function dueTick(): Promise<{
      audited: Mock<(secretId: string, error: unknown) => void>;
      reported: unknown[];
    }> {
      vi.useFakeTimers();
      onTestFinished(() => {
        vi.useRealTimers();
      });
      const audited = vi.fn<(secretId: string, error: unknown) => void>();
      const schedulerEngine = {
        getExpiringCertificates: vi.fn(() => [
          {
            secret_id: SECRET_ID,
            auto_renew: true,
            not_before: Date.now() - 90 * 86_400_000,
            not_after: Date.now(),
            renew_before_days: 30,
          },
        ]),
        auditCertRenewFailure: audited,
      };
      const reported: unknown[] = [];
      const scheduler = new RenewalScheduler(schedulerEngine as never, manager, {
        onRenewError: (_secretId, err) => {
          reported.push(err);
        },
      });

      const tick = scheduler.tick();
      await vi.advanceTimersByTimeAsync(10_000);
      await tick;
      return { audited, reported };
    }

    it("forwards a scheduled renewal's refusal to the audit hook and onRenewError without the stored account key", async () => {
      engine.getAcmeAccount.mockResolvedValue(
        JSON.stringify({ privateKeyPem: MARKED_KEY_PEM, accountUrl: ACCOUNT_URL }).slice(0, -1),
      );

      const { audited, reported } = await dueTick();

      expect(engine.getAcmeAccount).toHaveBeenCalledTimes(3);
      expect(audited).toHaveBeenCalledTimes(1);
      const [, error] = audited.mock.calls[0] as [string, unknown];
      expectNoKeyMarker(error);
      expect(error).toMatchObject({ code: ErrorCode.CERT_ACME_FAILED });
      expect(reported).toHaveLength(1);
      expect(reported[0]).toBe(error);
    });

    it("a scheduled renewal on a Node without the groups reaches the audit hook once, with the refusal", async () => {
      primeRenewal(ACCOUNT_URL, true);
      vi.mocked(vaultFetch).mockImplementation(() => {
        throw VaultError.pqKeyExchangeRequired("node");
      });

      const { audited, reported } = await dueTick();

      expect(vaultFetch).toHaveBeenCalledTimes(3);
      expect(audited.mock.calls).toEqual([
        [SECRET_ID, expect.objectContaining({ code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED })],
      ]);
      expect(reported).toHaveLength(1);
      expect(scenario.instances).toHaveLength(0);
    });
  });
});
