import { createPrivateKey } from "node:crypto";
import {
  ErrorCode,
  keyAlgorithmLabel,
  publicKeyDescriptorOf,
  requestPemBody,
  VaultError,
} from "@harpoc/shared";
/* CallerContext lives in @harpoc/shared; @harpoc/core neither defines nor
 * re-exports it, and the engine imports it from there too. */
import type { CallerContext, CertificateStatus } from "@harpoc/shared";
import { assertCertificatePemFits, vaultFetch } from "@harpoc/core";
import type { VaultEngine } from "@harpoc/core";
import { AcmeClient, AcmeProblemError } from "./acme/acme-client.js";
import type { AcmeAuthorization, AcmeChallenge } from "./acme/acme-client.js";
import { acmeOrderStatusWord } from "./acme/acme-words.js";
import { dns01TxtValue, Http01Solver } from "./acme/challenge-solver.js";
import {
  LETS_ENCRYPT_PRODUCTION,
  LETS_ENCRYPT_STAGING,
  validateAcmeUrl,
  validateDirectoryUrl,
} from "./acme/directory.js";
import { markOwnFetch } from "./acme/user-agent.js";
import { buildCsr } from "./csr-generator.js";
import { generateCertKeyPair } from "./key-pair.js";
import type { KeyPairOptions } from "./key-pair.js";
import { parseCertificate, splitChain } from "./pem-parser.js";
import type { ParsedCertificate } from "./pem-parser.js";

const MAX_COMMON_NAME_CHARS = 64; // X.520 ub-common-name
const DEFAULT_HTTP_PORT = 80;
const MAX_PORT = 65_535;
const HTTP_01 = "http-01";
const DNS_01 = "dns-01";
const AUTHORIZATION_VALID = "valid";
const WILDCARD_PREFIX = "*.";
const BASE64_BODY = /^[A-Za-z0-9+/]+={0,2}$/;
const PEM_ARMOR = /-----(?:BEGIN|END)[^-]*-----/g;

const ACCOUNT_KEYS: Readonly<Record<AccountKeyChoice, KeyPairOptions>> = {
  "p-384": { algorithm: "ec", namedCurve: "P-384" },
  "ml-dsa-44": { algorithm: "ml-dsa", parameterSet: 44 },
};

/** What a CA answers to the key of a new account that it does not take (RFC 8555 § 6.2). */
const ACCOUNT_KEY_REFUSALS: ReadonlySet<string> = new Set([
  "urn:ietf:params:acme:error:badPublicKey",
  "urn:ietf:params:acme:error:badSignatureAlgorithm",
]);

const ML_DSA_ACCOUNT_KEY = " — the account key was ML-DSA-44; the default is EC P-384";
const P384_AFTER_ML_DSA =
  " — the CA refused the ML-DSA-44 account key first; this is its answer to the EC P-384 one";

/** The only directories an account URL alone identifies. */
const DIRECTORY_BY_ACCOUNT_ORIGIN = new Map<string, string>([
  [new URL(LETS_ENCRYPT_PRODUCTION).origin, LETS_ENCRYPT_PRODUCTION],
  [new URL(LETS_ENCRYPT_STAGING).origin, LETS_ENCRYPT_STAGING],
]);

/**
 * The engine surface a certificate manager needs, kept structural like the
 * renewal scheduler's: a full `VaultEngine` satisfies it, and nothing wider is
 * reachable from here.
 */
export type CertificateEngine = Pick<
  VaultEngine,
  | "assertCertificateImportable"
  | "importCertificate"
  | "assertCertificateUpdatable"
  | "updateCertificate"
  | "auditCertificateFailure"
  | "getCertificatePem"
  | "getCertificateStatus"
  | "getAcmeAccount"
>;

type CertificateOperation = Parameters<CertificateEngine["auditCertificateFailure"]>[0];

export interface CertManagerOptions {
  /**
   * In place of `vaultFetch`. The vault cannot hold it to a post-quantum key exchange, so an
   * issuance, a renewal or a re-key that must have one is refused `PQ_KEY_EXCHANGE_REQUIRED`.
   */
  fetchImpl?: typeof fetch;
  /** Overrides the staging/production selection for issuance and renewal. */
  directoryUrl?: string;
}

/**
 * `caller` on the three creation inputs is asked whether it still holds and is
 * attribution besides, the contract `createSecret` carries for every other
 * create: `create` is not grantable per secret, so token scope governs the
 * call, but one whose token has ended by now is refused, and the audit rows
 * must name the principal that made it. `RenewOptions.caller` needs its grants
 * on the secret too. Omitting it is the trusted local path.
 */
export interface ImportCertificateInput {
  privateKeyPem: string;
  certificatePem: string;
  chainPem?: string;
  project?: string;
  autoRenew?: boolean;
  renewBeforeDays?: number;
  caller?: CallerContext;
}

export interface GenerateCsrInput {
  commonName: string;
  sans?: string[];
  algorithm?: KeyPairOptions["algorithm"];
  modulusLength?: KeyPairOptions["modulusLength"];
  namedCurve?: KeyPairOptions["namedCurve"];
  parameterSet?: KeyPairOptions["parameterSet"];
  project?: string;
  caller?: CallerContext;
}

export type AccountKeyChoice = "p-384" | "ml-dsa-44";

export interface IssueOptions {
  domains: string[];
  email: string;
  staging?: boolean;
  httpPort?: number;
  /** Present = dns-01 mode; the callback publishes the TXT record. */
  dns01?: (domain: string, txtValue: string) => Promise<void>;
  project?: string;
  autoRenew?: boolean;
  renewBeforeDays?: number;
  algorithm?: "rsa" | "ec";
  modulusLength?: KeyPairOptions["modulusLength"];
  namedCurve?: KeyPairOptions["namedCurve"];
  /**
   * Default `p-384`, which the account also gets where the CA answers that it does not take an
   * `ml-dsa-44` key; any other refusal of that key fails the issuance.
   */
  accountKey?: AccountKeyChoice;
  /**
   * Every connection to the CA must have a post-quantum key exchange. The secret's injection
   * policy stores it as `pq_key_exchange`, from which each renewal and re-key takes it.
   */
  pqKeyExchange?: boolean;
  caller?: CallerContext;
}

/**
 * Renewal knobs. The caller rides here rather than in a third parameter so the
 * scheduler's one-argument `renewCertificate(secretId)` stays the trusted local
 * path and a token-bearing interface passes exactly one options object.
 */
export interface RenewOptions {
  httpPort?: number;
  caller?: CallerContext;
  /**
   * The handle the interface resolved `secretId` from. Threaded into every
   * engine call that judges the caller, so a policy refusal names it exactly as
   * an unknown handle would.
   */
  handle?: string;
}

/** What an issuance on a new account takes, whichever record it ends in. */
type NewAccountOptions = Pick<
  IssueOptions,
  | "email"
  | "httpPort"
  | "dns01"
  | "algorithm"
  | "modulusLength"
  | "namedCurve"
  | "accountKey"
  | "pqKeyExchange"
>;

export type RekeyOptions = RenewOptions &
  Pick<IssueOptions, "dns01" | "algorithm" | "modulusLength" | "namedCurve" | "accountKey"> & {
    /** The new account's contact; the stored account keeps none. */
    email: string;
  };

export interface CertificateRef {
  handle: string;
  secretId: string;
}

export interface GeneratedCsr extends CertificateRef {
  csrPem: string;
}

export interface IssuedCertificate extends CertificateRef {
  status: CertificateStatus;
  /** The label of the key the account has, `EC P-384` where the CA refused an ML-DSA-44 one. */
  accountKeyAlgorithm: string;
}

export type RekeyedCertificate = Pick<IssuedCertificate, "status" | "accountKeyAlgorithm">;

interface NewIssuance {
  privateKeyPem: string;
  csrPem: string;
  certificatePem: string;
  chainPem: string | undefined;
  acmeAccountJson: string;
  accountKeyAlgorithm: string;
}

interface StoredAccount {
  privateKeyPem: string;
  accountUrl: string;
}

interface TokenChallenge extends AcmeChallenge {
  token: string;
}

export class CertManager {
  private readonly engine: CertificateEngine;
  private readonly fetchImpl: typeof fetch | undefined;
  private readonly directoryUrl: string | undefined;

  constructor(engine: CertificateEngine, options?: CertManagerOptions) {
    if (options?.directoryUrl !== undefined) validateDirectoryUrl(options.directoryUrl);
    this.engine = engine;
    this.fetchImpl = options?.fetchImpl;
    this.directoryUrl = options?.directoryUrl;
  }

  /**
   * Import an externally issued certificate and its key. A bundle is split so
   * the leaf lands on the certificate row and the intermediates on the chain;
   * an explicitly supplied chain wins over whatever the bundle carried.
   */
  async importCertificate(name: string, input: ImportCertificateInput): Promise<CertificateRef> {
    assertCertificatePemFits(input.certificatePem);
    const { leaf, chain } = splitChain(input.certificatePem);
    const explicitChain =
      input.chainPem === undefined || input.chainPem.trim() === "" ? null : input.chainPem;
    return this.engine.importCertificate(
      name,
      input.privateKeyPem,
      {
        certificatePem: leaf,
        chainPem: explicitChain ?? chain ?? undefined,
        autoRenew: input.autoRenew,
        renewBeforeDays: input.renewBeforeDays,
      },
      input.project,
      input.caller,
    );
  }

  /**
   * Generate a key pair and a PKCS#10 request for it. The secret stays PENDING
   * until the issued certificate arrives through `updateCertificate`.
   */
  async generateCsr(name: string, input: GenerateCsrInput): Promise<GeneratedCsr> {
    assertCommonName(input.commonName);
    assertSans(input.sans ?? []);

    const { privateKeyPem } = generateCertKeyPair({
      algorithm: input.algorithm,
      modulusLength: input.modulusLength,
      namedCurve: input.namedCurve,
      parameterSet: input.parameterSet,
    });
    const { pem } = buildCsr({ privateKeyPem, commonName: input.commonName, sans: input.sans });
    const { handle, secretId } = await this.engine.importCertificate(
      name,
      privateKeyPem,
      { csrPem: pem, subject: `CN=${input.commonName}` },
      input.project,
      input.caller,
    );
    return { handle, secretId, csrPem: pem };
  }

  /**
   * Issue a certificate over ACME. The key pair and its CSR never leave this
   * process before the vault holds them.
   *
   * A rate-limited or unavailable CA surfaces as a terminal CERT_ACME_FAILED:
   * backoff belongs to the RenewalScheduler, not to a single issuance. Every
   * issuance registers its own ACME account (one per certificate, kept
   * encrypted beside it), which meets Let's Encrypt's "10 new
   * accounts per IP per 3 hours" limit at the eleventh issuance from one host
   * in that window; a shared, KEK-wrapped account per directory URL is
   * deferred until multi-certificate issuance from one host is a demonstrated
   * use case.
   *
   * The ACME account travels inside the certificate import and commits in the
   * same transaction as the certificate row: a crash, or a session TTL
   * expiring during a long order, leaves either a complete ACME-issued
   * certificate or nothing — never a certificate the renewal daemon can no
   * longer re-order.
   *
   * The engine is asked ahead of the CA whether that import can land, since a
   * refusal behind the order loses the certificate the CA has issued. What ends
   * while the order is held still loses it: a name taken meanwhile, a token.
   */
  async issueWithAcme(name: string, options: IssueOptions): Promise<IssuedCertificate> {
    const [commonName] = options.domains;
    if (commonName === undefined) {
      throw VaultError.certAcmeFailed("an order needs at least one domain");
    }
    assertCommonName(commonName);
    assertSans(options.domains);
    assertNewAccountOptions(options);
    await this.engine.assertCertificateImportable(
      { name, project: options.project, renewBeforeDays: options.renewBeforeDays },
      options.caller,
    );

    const { privateKeyPem, accountKeyAlgorithm, ...issued } = await this.recorded(
      { kind: "issue", name, project: options.project },
      options.caller,
      () =>
        this.issueOnNewAccount(
          this.directoryUrl ??
            (options.staging === true ? LETS_ENCRYPT_STAGING : LETS_ENCRYPT_PRODUCTION),
          commonName,
          options.domains,
          options,
        ),
    );
    const { handle, secretId } = await this.engine.importCertificate(
      name,
      privateKeyPem,
      {
        ...issued,
        autoRenew: options.autoRenew,
        renewBeforeDays: options.renewBeforeDays,
        acmeIssued: true,
        pqKeyExchange: options.pqKeyExchange,
      },
      options.project,
      options.caller,
    );

    // The closing read stays caller-less deliberately: passing a caller to
    // getCertificateStatus is a policy *gate*, not attribution, and gating the
    // issuer out of the status of the certificate it just created would be a
    // behaviour change, not the attribution fix.
    return {
      handle,
      secretId,
      status: this.engine.getCertificateStatus(secretId),
      accountKeyAlgorithm,
    };
  }

  /**
   * Renew an ACME-issued certificate against its stored account, reusing the
   * stored CSR so the key never changes. Unattended by construction: an
   * authorization the CA still counts as valid is not solved again, and one
   * that is not valid and offers no http-01 challenge is refused rather than
   * half-attempted — only http-01 can be solved without an operator.
   *
   * `options.caller` threads a token-derived identity into every engine call,
   * so per-secret access policies apply; omitting it is the trusted local path
   * the scheduler uses. The engine judges the update ahead of the CA, as it
   * judges an issuance's import, and again behind it.
   */
  async renewCertificate(secretId: string, options?: RenewOptions): Promise<CertificateStatus> {
    assertHttpPort(options?.httpPort);
    const caller = options?.caller;
    const handle = options?.handle;
    await this.engine.assertCertificateUpdatable(secretId, {}, caller, handle);

    const operation: CertificateOperation = { kind: "renew", secretId };
    const account = await this.storedAccount(operation, caller, handle);

    const material = this.engine.getCertificatePem(secretId, caller, handle);
    const { leaf, chain } = await this.recorded(operation, caller, () =>
      this.renewOnStoredAccount(account, material, options?.httpPort),
    );
    return this.engine.updateCertificate(
      secretId,
      leaf,
      chain ?? undefined,
      { renewed: true, handle },
      caller,
    );
  }

  /**
   * Renew an ACME-issued certificate on a new key: a new request for the names
   * the stored certificate holds and a new account at the stored account's CA,
   * the four replaced in the engine's one transaction. The new account holds no
   * authorization, so every name is validated again, over http-01 or, with
   * `dns01`, over dns-01. Never the scheduler's: it needs a contact address and
   * the operator's word.
   *
   * The certificate and the account it replaces stay valid at the CA, which is
   * told of neither.
   */
  async rekeyCertificate(secretId: string, options: RekeyOptions): Promise<RekeyedCertificate> {
    assertNewAccountOptions(options);
    const { caller, handle } = options;
    await this.engine.assertCertificateUpdatable(secretId, { rekey: true }, caller, handle);

    const operation: CertificateOperation = { kind: "rekey", secretId };
    const { accountUrl } = await this.storedAccount(operation, caller, handle);
    const { certificatePem: replaced, pqKeyExchange } = this.engine.getCertificatePem(
      secretId,
      caller,
      handle,
    );
    const { privateKeyPem, csrPem, acmeAccountJson, ...issued } = await this.recorded(
      operation,
      caller,
      () => {
        const { subject, sans } = certificateToRenew(replaced);
        const commonName = commonNameAmong(sans, subject);
        assertCommonName(commonName);
        return this.issueOnNewAccount(
          this.directoryUrl ?? directoryForAccount(accountUrl),
          commonName,
          sans,
          { ...options, pqKeyExchange: pqKeyExchange || asksPqKeyExchange(options) },
        );
      },
    );
    const status = await this.engine.updateCertificate(
      secretId,
      issued.certificatePem,
      issued.chainPem,
      { renewed: true, handle, rekey: { privateKeyPem, csrPem, acmeAccountJson } },
      caller,
    );

    return { status, accountKeyAlgorithm: issued.accountKeyAlgorithm };
  }

  getCertificateInfo(secretId: string, caller?: CallerContext): CertificateStatus {
    return this.engine.getCertificateStatus(secretId, caller);
  }

  /**
   * Run a step of the manager's own between the engine's check and its write,
   * and hand its error to the engine, which has no row of it. Told by the place
   * alone, since a code does not say who refused: call nothing of the engine
   * inside, whose refusals have their rows.
   *
   * Where the vault has sealed, the error stands without a row; whatever else
   * keeps the row from being written answers in its place, an engine without
   * the method included.
   */
  private async recorded<T>(
    operation: CertificateOperation,
    caller: CallerContext | undefined,
    step: () => T | Promise<T>,
  ): Promise<T> {
    try {
      return await step();
    } catch (err) {
      try {
        this.engine.auditCertificateFailure(operation, err, caller);
      } catch (unwritten) {
        const sealed = unwritten instanceof VaultError && unwritten.code === ErrorCode.VAULT_LOCKED;
        if (!sealed) throw unwritten;
      }
      throw err;
    }
  }

  private async storedAccount(
    operation: Exclude<CertificateOperation, { kind: "issue" }>,
    caller: CallerContext | undefined,
    handle: string | undefined,
  ): Promise<StoredAccount> {
    const stored = await this.engine.getAcmeAccount(operation.secretId, caller, handle);
    return this.recorded(operation, caller, () => {
      if (stored === null) {
        throw VaultError.certAcmeFailed("no ACME account for this certificate");
      }
      return parseAcmeAccount(stored);
    });
  }

  private async renewOnStoredAccount(
    account: StoredAccount,
    material: ReturnType<CertificateEngine["getCertificatePem"]>,
    httpPort: number | undefined,
  ): Promise<ReturnType<typeof splitChain>> {
    if (material.csrPem === null) throw VaultError.certCsrFailed("no stored CSR");
    const domains = certificateToRenew(material.certificatePem).sans;
    const csrDer = pemToDer(material.csrPem);

    const client = new AcmeClient({
      directoryUrl: this.directoryUrl ?? directoryForAccount(account.accountUrl),
      accountKeyPem: account.privateKeyPem,
      fetchImpl: this.clientFetch(material.pqKeyExchange),
    });
    client.accountUrl = account.accountUrl;

    const order = await client.newOrder(domains);
    for (const authorizationUrl of order.authorizationUrls) {
      const authorization = askedAuthorization(
        await client.getAuthorization(authorizationUrl),
        domains,
      );
      if (authorization.status === AUTHORIZATION_VALID) continue;
      const challenge = challengeOfType(
        authorization,
        HTTP_01,
        "dns-01 renewal requires interactive issuance",
      );
      await solveHttp01(client, challenge, httpPort);
    }

    return splitChain(await finalizeAndDownload(client, order, csrDer));
  }

  private async issueOnNewAccount(
    directoryUrl: string,
    commonName: string,
    domains: string[],
    options: NewAccountOptions,
  ): Promise<NewIssuance> {
    const { privateKeyPem } = generateCertKeyPair({
      algorithm: options.algorithm,
      modulusLength: options.modulusLength,
      namedCurve: options.namedCurve,
    });
    const csr = buildCsr({ privateKeyPem, commonName, sans: domains });
    const { client, accountKeyPem, accountUrl } = await this.registeredClient(
      directoryUrl,
      options.email,
      options.accountKey ?? "p-384",
      options.pqKeyExchange,
    );

    const order = await client.newOrder(domains);
    for (const authorizationUrl of order.authorizationUrls) {
      const authorization = askedAuthorization(
        await client.getAuthorization(authorizationUrl),
        domains,
      );
      if (authorization.status === AUTHORIZATION_VALID) continue;
      if (options.dns01 === undefined) {
        await solveHttp01(client, challengeOfType(authorization, HTTP_01), options.httpPort);
      } else {
        const challenge = challengeOfType(authorization, DNS_01);
        const txtValue = dns01TxtValue(client.keyAuthorization(challenge.token));
        await options.dns01(authorization.domain, txtValue);
        await client.respondChallenge(challenge.url);
      }
    }

    const { leaf, chain } = splitChain(await finalizeAndDownload(client, order, csr.der));
    return {
      privateKeyPem,
      csrPem: csr.pem,
      certificatePem: leaf,
      chainPem: chain ?? undefined,
      acmeAccountJson: JSON.stringify({ privateKeyPem: accountKeyPem, accountUrl }),
      accountKeyAlgorithm: keyAlgorithmLabel(
        publicKeyDescriptorOf(createPrivateKey(accountKeyPem)),
      ),
    };
  }

  private async registeredClient(
    directoryUrl: string,
    email: string,
    choice: AccountKeyChoice,
    pqKeyExchange: boolean | undefined,
  ): Promise<{ client: AcmeClient; accountKeyPem: string; accountUrl: string }> {
    const asked = this.accountClient(directoryUrl, choice, pqKeyExchange);
    try {
      return { ...asked, accountUrl: await asked.client.ensureAccount(email) };
    } catch (err) {
      if (choice === "p-384" || !(err instanceof AcmeProblemError)) throw err;
      if (!ACCOUNT_KEY_REFUSALS.has(err.problem)) throw withNote(err, ML_DSA_ACCOUNT_KEY);
    }
    const fallback = this.accountClient(directoryUrl, "p-384", pqKeyExchange);
    try {
      return { ...fallback, accountUrl: await fallback.client.ensureAccount(email) };
    } catch (err) {
      throw err instanceof AcmeProblemError ? withNote(err, P384_AFTER_ML_DSA) : err;
    }
  }

  private accountClient(
    directoryUrl: string,
    choice: AccountKeyChoice,
    pqKeyExchange: boolean | undefined,
  ): { client: AcmeClient; accountKeyPem: string } {
    const accountKeyPem = generateCertKeyPair(ACCOUNT_KEYS[choice]).privateKeyPem;
    const client = new AcmeClient({
      directoryUrl,
      accountKeyPem,
      fetchImpl: this.clientFetch(pqKeyExchange),
    });
    return { client, accountKeyPem };
  }

  private clientFetch(pqKeyExchange: boolean | undefined): typeof fetch | undefined {
    if (!pqKeyExchange) return this.fetchImpl;
    if (this.fetchImpl !== undefined) throw VaultError.pqKeyExchangeRequired("context");
    return markOwnFetch(vaultFetch({ pqKeyExchange: true }));
  }
}

async function solveHttp01(
  client: AcmeClient,
  challenge: TokenChallenge,
  httpPort: number | undefined,
): Promise<void> {
  const solver = new Http01Solver();
  try {
    await solver.start(
      challenge.token,
      client.keyAuthorization(challenge.token),
      httpPort ?? DEFAULT_HTTP_PORT,
    );
    await client.respondChallenge(challenge.url);
  } finally {
    await solver.stop();
  }
}

async function finalizeAndDownload(
  client: AcmeClient,
  order: { orderUrl: string; finalizeUrl: string },
  csrDer: Uint8Array,
): Promise<string> {
  await client.finalize(order.finalizeUrl, csrDer);
  const status = await client.pollOrder(order.orderUrl);
  if (status.status !== "valid") {
    throw VaultError.certAcmeFailed(
      `order finished with status ${acmeOrderStatusWord(status.status)}`,
    );
  }
  if (status.certificateUrl === undefined) {
    throw VaultError.certAcmeFailed("a valid order carried no certificate URL");
  }
  return client.downloadCertificate(status.certificateUrl);
}

/** A wildcard's authorization names its domain without the `*.` (RFC 8555 § 7.1.4). */
function askedAuthorization(
  authorization: AcmeAuthorization,
  domains: string[],
): AcmeAuthorization {
  const answered = asciiLowerCase(authorization.domain);
  const domain = domains
    .map((asked) =>
      asked.startsWith(WILDCARD_PREFIX) ? asked.slice(WILDCARD_PREFIX.length) : asked,
    )
    .find((asked) => asciiLowerCase(asked) === answered);
  if (domain === undefined) {
    throw VaultError.certAcmeFailed(
      "the server answered an authorization for a domain that was not asked for",
    );
  }
  return { ...authorization, domain };
}

/** `toLowerCase` maps beyond ASCII: U+212A KELVIN SIGN reads `k`. */
function asciiLowerCase(value: string): string {
  return value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function challengeOfType(
  authorization: AcmeAuthorization,
  type: string,
  noneOffered = `${authorization.domain} offers no ${type} challenge`,
): TokenChallenge {
  const challenge = authorization.challenges.find((entry) => entry.type === type);
  if (challenge === undefined) throw VaultError.certAcmeFailed(noneOffered);
  const { token } = challenge;
  if (token === undefined || token === "") {
    throw VaultError.certAcmeFailed("challenge response is missing the token member");
  }
  return { ...challenge, token };
}

function assertCommonName(commonName: string): void {
  if (commonName.trim() === "") throw VaultError.certCsrFailed("common name must not be empty");
  if (commonName.length > MAX_COMMON_NAME_CHARS) {
    throw VaultError.certCsrFailed(`common name exceeds ${MAX_COMMON_NAME_CHARS} characters`);
  }
}

function assertSans(sans: string[]): void {
  if (sans.some((san) => san.trim() === "")) {
    throw VaultError.certCsrFailed("a subject alternative name must not be empty");
  }
  if (sans.some((san) => san.includes("%"))) {
    throw VaultError.certCsrFailed("a subject alternative name must not carry an IPv6 zone id");
  }
}

function assertHttpPort(httpPort: number | undefined): void {
  if (httpPort === undefined) return;
  if (!Number.isInteger(httpPort) || httpPort < 1 || httpPort > MAX_PORT) {
    throw VaultError.certAcmeFailed(`http-01 port must be an integer between 1 and ${MAX_PORT}`);
  }
}

function assertNewAccountOptions(options: NewAccountOptions): void {
  if (options.email.trim() === "") {
    throw VaultError.certAcmeFailed("an ACME account needs a contact email");
  }
  assertHttpPort(options.httpPort);
  if (options.accountKey !== undefined) assertAccountKey(options.accountKey);
}

/** Code without the types can hand a re-key the member that `RekeyOptions` lacks, and is not to lose it in silence. */
function asksPqKeyExchange(options: object): boolean {
  return "pqKeyExchange" in options && Boolean(options.pqKeyExchange);
}

function certificateToRenew(certificatePem: string | null): ParsedCertificate {
  if (certificatePem === null) throw VaultError.certInvalid("no stored certificate to renew");
  const certificate = parseCertificate(certificatePem);
  if (certificate.sans.length === 0) {
    throw VaultError.certInvalid("stored certificate carries no subject alternative name");
  }
  return certificate;
}

/**
 * The subject's own common name, which a CA may list behind other names; a
 * certificate without one gets the first name that fits. RFC 8555 § 7.4 has
 * the request hold no name the order lacks.
 */
function commonNameAmong(names: string[], subject: string): string {
  const attributes = subject.split("\n");
  return (
    names.find((name) => attributes.includes(`CN=${name}`)) ??
    names.find((name) => name.length <= MAX_COMMON_NAME_CHARS) ??
    (names[0] as string)
  );
}

function withNote(refusal: AcmeProblemError, note: string): AcmeProblemError {
  return new AcmeProblemError(refusal.problem, refusal.problemStatus, note);
}

function assertAccountKey(choice: unknown): void {
  if (typeof choice !== "string" || !Object.hasOwn(ACCOUNT_KEYS, choice)) {
    throw VaultError.certAcmeFailed(
      `accountKey must be one of ${Object.keys(ACCOUNT_KEYS).join(", ")}`,
    );
  }
}

function parseAcmeAccount(json: string): StoredAccount {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw VaultError.certAcmeFailed("the stored ACME account is not valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw VaultError.certAcmeFailed("the stored ACME account is not a JSON object");
  }
  const record = parsed as Record<string, unknown>;
  const privateKeyPem = record["privateKeyPem"];
  const accountUrl = record["accountUrl"];
  if (
    typeof privateKeyPem !== "string" ||
    privateKeyPem === "" ||
    typeof accountUrl !== "string" ||
    accountUrl === ""
  ) {
    throw VaultError.certAcmeFailed("the stored ACME account is incomplete");
  }
  validateAcmeUrl(accountUrl, "the stored ACME account URL");
  return { privateKeyPem, accountUrl };
}

/**
 * A renewal has no `staging` flag to go on — the stored account URL names the
 * CA that issued it. Only the two pinned Let's Encrypt origins map to a known
 * directory; any other CA is refused rather than silently retargeted at Let's
 * Encrypt production, because the directory URL is not derivable from an
 * account URL. Configuring `CertManagerOptions.directoryUrl` names it instead.
 */
function directoryForAccount(accountUrl: string): string {
  const directory = DIRECTORY_BY_ACCOUNT_ORIGIN.get(new URL(accountUrl).origin);
  if (directory === undefined) {
    throw VaultError.certAcmeFailed(
      "no ACME directory is known for the stored account's origin — set CertManagerOptions.directoryUrl",
    );
  }
  return directory;
}

/**
 * A text without a request's block, or whose first one is empty, is read whole, its armor left
 * out: an embedder could store one before an import judged the request, and its renewal is not
 * refused for it.
 */
function pemToDer(pem: string): Uint8Array {
  const base64 = (text: string): string => text.replace(/\s+/g, "");
  const body = base64(requestPemBody(pem) ?? "") || base64(pem.replace(PEM_ARMOR, ""));
  if (body === "" || !BASE64_BODY.test(body)) {
    throw VaultError.certCsrFailed("the stored CSR is not valid PEM");
  }
  const der = new Uint8Array(Buffer.from(body, "base64"));
  if (der.length === 0) throw VaultError.certCsrFailed("the stored CSR is not valid PEM");
  return der;
}
